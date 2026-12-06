//go:build linux

package loader

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/CosminMilica/ariguard/agent/internal/hooks"
	"github.com/CosminMilica/ariguard/agent/internal/telemetry"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// Maps are the contract maps of a loaded object.
type Maps struct {
	State       *ebpf.Map
	Transitions *ebpf.Map
	Bindings    *ebpf.Map
	Rules       *ebpf.Map
	Policy      *ebpf.Map
	Audit       *ebpf.Map
	AuditPrio   *ebpf.Map
	Scratch     *ebpf.Map
	Pods        *ebpf.Map
	Metrics     *ebpf.Map
	Ppid        *ebpf.Map
	ConnDst     *ebpf.Map
	Path        *ebpf.Map
	Argv        *ebpf.Map
	Learn       *ebpf.Map
	LearnPods   *ebpf.Map
}

// Object is a loaded ariguard collection and its attached links.
type Object struct {
	Maps        Maps
	coll        *ebpf.Collection
	links       []link.Link
	fds         []int
	lsmPrograms []string
	recheck     map[string]string // hook name -> Coverage* level, set by Attach
	log         *slog.Logger
}

// Load loads the object at path into the kernel without attaching it. The BPF LSM programs (the
// -EPERM deny programs and the S.2 re-check) are kept when BPF LSM is active and the hook's BTF
// is present; whether they may refuse a syscall is Policy.Deny (--deny), not whether they load.
// A re-check program whose kernel struct offsets do not resolve is dropped: its hook stays on
// the sys_enter decision (CoverageUser).
func Load(path string, log *slog.Logger, opts ...Option) (*Object, error) {
	var o loadOptions
	for _, opt := range opts {
		opt(&o)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return nil, fmt.Errorf("parse object %s: %w", path, err)
	}
	if o.stateCapacity > 0 {
		if m, ok := spec.Maps[MapState]; ok {
			m.MaxEntries = o.stateCapacity
		}
	}
	lsmNames := prepareSpec(spec)
	if len(lsmNames) > 0 {
		if o.withoutLSM || !bpfLSMActive() {
			log.Warn("BPF LSM not active: -EPERM deny and the TOCTOU re-check disabled; falling back to kill")
			for _, name := range lsmNames {
				delete(spec.Programs, name)
			}
		} else {
			for name, hook := range dropMissingLSM(spec, lsmNames) {
				log.Warn("LSM hook unavailable on this kernel, program not loaded", "program", name, "hook", hook)
			}
			for name, err := range setRecheckOffsets(spec) {
				log.Warn("kernel struct offsets unresolved, TOCTOU re-check not loaded", "program", name, "err", err)
			}
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			return nil, fmt.Errorf("load object %s: %+v", path, verr)
		}
		return nil, fmt.Errorf("load object %s: %w", path, err)
	}

	obj := &Object{coll: coll, log: log}
	for _, name := range lsmNames {
		if _, ok := coll.Programs[name]; ok {
			obj.lsmPrograms = append(obj.lsmPrograms, name)
		}
	}
	refs := []struct {
		name string
		dst  **ebpf.Map
	}{
		{MapState, &obj.Maps.State},
		{MapTransitions, &obj.Maps.Transitions},
		{MapBindings, &obj.Maps.Bindings},
		{MapRules, &obj.Maps.Rules},
		{MapPolicy, &obj.Maps.Policy},
		{MapAudit, &obj.Maps.Audit},
		{MapAuditPrio, &obj.Maps.AuditPrio},
		{MapScratch, &obj.Maps.Scratch},
		{MapPods, &obj.Maps.Pods},
		{MapMetrics, &obj.Maps.Metrics},
		{MapPpid, &obj.Maps.Ppid},
		{MapConnDst, &obj.Maps.ConnDst},
		{MapPath, &obj.Maps.Path},
		{MapArgv, &obj.Maps.Argv},
		{MapLearn, &obj.Maps.Learn},
		{MapLearnPods, &obj.Maps.LearnPods},
	}
	for _, r := range refs {
		m, ok := coll.Maps[r.name]
		if !ok {
			coll.Close()
			return nil, fmt.Errorf("object %s: required map %s not found (have %s)", path, r.name, mapNames(coll))
		}
		*r.dst = m
	}
	return obj, nil
}

// prepareSpec retypes the sw_ programs as tracepoints and returns the lsm_ program names.
func prepareSpec(spec *ebpf.CollectionSpec) []string {
	var lsmNames []string
	for name, p := range spec.Programs {
		if strings.HasPrefix(name, ProgramPrefix) {
			p.Type = ebpf.TracePoint
		}
		if strings.HasPrefix(name, LSMProgramPrefix) {
			lsmNames = append(lsmNames, name)
		}
	}
	return lsmNames
}

// dropMissingLSM deletes the lsm_ programs whose bpf_lsm_<hook> BTF this kernel lacks
// and returns the dropped program names mapped to their hooks.
func dropMissingLSM(spec *ebpf.CollectionSpec, lsmNames []string) map[string]string {
	dropped := map[string]string{}
	kspec, kerr := btf.LoadKernelSpec()
	for _, name := range lsmNames {
		p := spec.Programs[name]
		var fn *btf.Func
		if kerr != nil || kspec.TypeByName("bpf_lsm_"+p.AttachTo, &fn) != nil {
			dropped[name] = p.AttachTo
			delete(spec.Programs, name)
		}
	}
	return dropped
}

// Option tunes Load.
type Option func(*loadOptions)

type loadOptions struct {
	withoutLSM    bool
	stateCapacity uint32
}

// WithStateCapacity sizes AG_STATE, the FSM state map, to n entries; 0 keeps the object's size.
func WithStateCapacity(n uint32) Option {
	return func(o *loadOptions) { o.stateCapacity = n }
}

// WithoutLSM loads no BPF LSM program, as on a kernel without BPF LSM: no -EPERM deny and no
// TOCTOU re-check (every hook at CoverageUser). The integration tests use it for that path.
func WithoutLSM() Option {
	return func(o *loadOptions) { o.withoutLSM = true }
}

// setRecheckOffsets writes the AG_OFF_* offsets resolved from the running kernel's BTF into the
// spec's .rodata and drops every re-check program missing one; it returns the dropped programs
// with the reason.
func setRecheckOffsets(spec *ebpf.CollectionSpec) map[string]error {
	offs := map[string]uint32{}
	var rerr error
	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		rerr = err
	} else {
		offs, rerr = telemetry.Resolve(telemetry.KernelStructs(kspec), RecheckFields)
	}
	for name, off := range offs {
		if v, ok := spec.Variables[name]; ok {
			if err := v.Set(off); err != nil {
				delete(offs, name)
			}
		}
	}
	dropped := map[string]error{}
	for prog, needs := range recheckNeeds {
		if _, ok := spec.Programs[prog]; !ok {
			continue
		}
		for _, v := range needs {
			if _, ok := offs[v]; !ok {
				dropped[prog] = errors.Join(fmt.Errorf("%s unresolved", v), rerr)
				delete(spec.Programs, prog)
				break
			}
		}
	}
	return dropped
}

// VerifierStats loads each program of the object at path on its own, with the same spec
// fix-ups and kernel struct offsets as Load and every lsm_ program the kernel has BTF for, and
// returns what the verifier reports. A program that fails to load is returned with Error set.
func VerifierStats(path string) ([]ProgramStats, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return nil, fmt.Errorf("parse object %s: %w", path, err)
	}
	var stats []ProgramStats
	for name, hook := range dropMissingLSM(spec, prepareSpec(spec)) {
		stats = append(stats, ProgramStats{Program: name, Skipped: "no bpf_lsm_" + hook + " BTF"})
	}
	for name := range setRecheckOffsets(spec) {
		stats = append(stats, ProgramStats{Program: name, Skipped: "kernel struct offsets unresolved"})
	}
	for name := range spec.Programs {
		stats = append(stats, programStats(spec, name))
	}
	slices.SortFunc(stats, func(a, b ProgramStats) int { return strings.Compare(a.Program, b.Program) })
	return stats, nil
}

func programStats(spec *ebpf.CollectionSpec, name string) ProgramStats {
	one := spec.Copy()
	for n := range one.Programs {
		if n != name {
			delete(one.Programs, n)
		}
	}
	coll, err := ebpf.NewCollectionWithOptions(one, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats},
	})
	if err != nil {
		return ProgramStats{Program: name, Error: err.Error()}
	}
	defer coll.Close()
	insns, peak, err := ParseVerifierStats(coll.Programs[name].VerifierLog)
	if err != nil {
		return ProgramStats{Program: name, Error: err.Error()}
	}
	return ProgramStats{Program: name, Insns: insns, PeakStates: peak}
}

// Attach attaches every sw_<hook> program to syscalls/sys_enter_<hook>.
// Missing programs and tracepoints the kernel lacks (E14) are skipped with a warning.
func (o *Object) Attach() error {
	consumers := map[string]bool{}
	for _, name := range o.lsmPrograms {
		consumers[name] = true
	}
	recordAttached := map[uint32]bool{}
	for h := uint32(0); h < fsm.NumHooks; h++ {
		name := hooks.Program(h)
		prog, ok := o.coll.Programs[name]
		if !ok {
			o.log.Warn("program missing, hook not attached", "program", name)
			continue
		}
		// S.2: the re-check record must be written before sw_<hook> runs, so its program goes
		// first in the tracepoint's program list (the kernel runs them in attach order).
		if rp, ok := o.coll.Programs[RecheckPrograms[h]]; ok && anyOf(consumers, RecheckConsumers[h]) {
			l, err := link.Tracepoint("syscalls", hooks.Tracepoint(h), rp, nil)
			switch {
			case err == nil:
				o.links = append(o.links, l)
				recordAttached[h] = true
			case !errors.Is(err, os.ErrNotExist):
				o.log.Warn("re-check record not attached, TOCTOU re-check off for hook", "program", RecheckPrograms[h], "err", err)
			}
		}
		l, err := link.Tracepoint("syscalls", hooks.Tracepoint(h), prog, nil)
		if errors.Is(err, os.ErrNotExist) {
			o.log.Warn("tracepoint missing on this kernel, hook not attached", "program", name, "tracepoint", "syscalls/"+hooks.Tracepoint(h))
			continue
		}
		if err != nil {
			return fmt.Errorf("attach %s to syscalls/%s: %w", name, hooks.Tracepoint(h), err)
		}
		o.links = append(o.links, l)
		if err := o.armAllCPUs(hooks.Tracepoint(h)); err != nil {
			return fmt.Errorf("arm syscalls/%s on all CPUs: %w", hooks.Tracepoint(h), err)
		}
		o.log.Info("attached", "program", name, "tracepoint", "syscalls/"+hooks.Tracepoint(h))
	}
	if prog, ok := o.coll.Programs[ForkProgram]; ok {
		if l, err := link.Tracepoint("sched", "sched_process_fork", prog, nil); err != nil {
			o.log.Warn("fork tracepoint not attached, process ancestry disabled", "err", err)
		} else {
			o.links = append(o.links, l)
			o.log.Info("attached", "program", ForkProgram, "tracepoint", "sched/sched_process_fork")
		}
	}
	for name, tp := range ArgvPrograms {
		prog, ok := o.coll.Programs[name]
		if !ok {
			continue
		}
		l, err := link.Tracepoint("syscalls", tp, prog, nil)
		if err != nil {
			o.log.Warn("argv tracepoint not attached, command line disabled", "program", name, "err", err)
			continue
		}
		o.links = append(o.links, l)
		if err := o.armAllCPUs(tp); err != nil {
			return fmt.Errorf("arm syscalls/%s on all CPUs: %w", tp, err)
		}
		o.log.Info("attached", "program", name, "tracepoint", "syscalls/"+tp)
	}
	lsmAttached := map[string]bool{}
	for _, name := range o.lsmPrograms {
		prog := o.coll.Programs[name]
		if prog == nil {
			continue
		}
		hook := strings.TrimPrefix(name, LSMProgramPrefix)
		l, err := link.AttachLSM(link.LSMOptions{Program: prog})
		if err != nil {
			o.log.Warn("attach lsm failed", "program", name, "hook", hook, "err", err)
			continue
		}
		o.links = append(o.links, l)
		lsmAttached[name] = true
		o.log.Info("attached lsm", "program", name, "hook", hook)
	}
	o.recheck = RecheckCoverage(recordAttached, lsmAttached)
	args := make([]any, 0, 2*len(o.recheck))
	for _, h := range slices.Sorted(maps.Keys(o.recheck)) {
		args = append(args, h, o.recheck[h])
	}
	o.log.Info("TOCTOU re-check coverage", args...)
	return nil
}

// Recheck reports the S.2 re-check coverage level per hook name (Coverage*), set by Attach.
func (o *Object) Recheck() map[string]string { return o.recheck }

func anyOf(set map[string]bool, names []string) bool {
	for _, n := range names {
		if set[n] {
			return true
		}
	}
	return false
}

// AttachLearn attaches the dedicated learn-mode emitters (one extra program per sys_enter_<hook>
// tracepoint, F11). Called only when learn-mode is on, so the kernel pays nothing for them otherwise.
// Missing programs or tracepoints are skipped with a warning, like the other optional programs.
func (o *Object) AttachLearn() error {
	for name, tp := range LearnPrograms {
		prog, ok := o.coll.Programs[name]
		if !ok {
			continue
		}
		l, err := link.Tracepoint("syscalls", tp, prog, nil)
		if err != nil {
			o.log.Warn("learn tracepoint not attached", "program", name, "err", err)
			continue
		}
		o.links = append(o.links, l)
		if err := o.armAllCPUs(tp); err != nil {
			return fmt.Errorf("arm syscalls/%s on all CPUs: %w", tp, err)
		}
		o.log.Info("attached", "program", name, "tracepoint", "syscalls/"+tp)
	}
	return nil
}

// HooksAttached returns the number of attached hook programs.
func (o *Object) HooksAttached() int { return len(o.links) }

// Programs returns the loaded ariguard programs (sw_/lsm_ prefixes) keyed by name.
func (o *Object) Programs() map[string]*ebpf.Program {
	out := map[string]*ebpf.Program{}
	for name, p := range o.coll.Programs {
		if strings.HasPrefix(name, ProgramPrefix) || strings.HasPrefix(name, LSMProgramPrefix) {
			out[name] = p
		}
	}
	return out
}

// Close detaches all links and releases the collection.
func (o *Object) Close() error {
	var errs []error
	for _, l := range o.links {
		errs = append(errs, l.Close())
	}
	o.links = nil
	for _, fd := range o.fds {
		errs = append(errs, unix.Close(fd))
	}
	o.fds = nil
	o.coll.Close()
	return errors.Join(errs...)
}

// armAllCPUs opens a bare perf event for the tracepoint on every online CPU.
// Some kernels (seen on 7.0-azure) run syscall tracepoint programs only on CPUs
// that have a perf event open; link.Tracepoint opens one on CPU 0 only.
func (o *Object) armAllCPUs(tracepoint string) error {
	id, err := tracepointID("syscalls", tracepoint)
	if err != nil {
		return err
	}
	cpus, err := onlineCPUs()
	if err != nil {
		return err
	}
	attr := unix.PerfEventAttr{
		Type:   unix.PERF_TYPE_TRACEPOINT,
		Config: id,
		Size:   uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
	}
	for _, cpu := range cpus {
		fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, unix.PERF_FLAG_FD_CLOEXEC)
		if err != nil {
			return fmt.Errorf("perf_event_open cpu %d: %w", cpu, err)
		}
		o.fds = append(o.fds, fd)
	}
	return nil
}

// bpfLSMActive reports whether BPF LSM looks usable. It returns false only when the
// active LSM list is readable and explicitly lacks "bpf" (a clear negative). securityfs
// is often not mounted inside containers (e.g. kind nodes), so an unreadable list is
// treated as "unknown" and the attach is attempted — a per-hook BTF check still drops
// hooks the kernel lacks, and AttachLSM fails gracefully to the kill fallback if BPF LSM
// is actually off.
func bpfLSMActive() bool {
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return true
	}
	for _, tok := range strings.Split(string(data), ",") {
		if strings.TrimSpace(tok) == "bpf" {
			return true
		}
	}
	return false
}

func tracepointID(group, name string) (uint64, error) {
	for _, root := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		data, err := os.ReadFile(filepath.Join(root, "events", group, name, "id"))
		if err == nil {
			return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
		}
	}
	return 0, fmt.Errorf("tracepoint %s/%s: id not found in tracefs", group, name)
}

// onlineCPUs parses /sys/devices/system/cpu/online ("0-3,5").
func onlineCPUs() ([]int, error) {
	data, err := os.ReadFile("/sys/devices/system/cpu/online")
	if err != nil {
		return nil, err
	}
	var cpus []int
	for _, part := range strings.Split(strings.TrimSpace(string(data)), ",") {
		lo, hi, found := strings.Cut(part, "-")
		first, err := strconv.Atoi(lo)
		if err != nil {
			return nil, fmt.Errorf("parse online CPUs %q: %w", data, err)
		}
		last := first
		if found {
			if last, err = strconv.Atoi(hi); err != nil {
				return nil, fmt.Errorf("parse online CPUs %q: %w", data, err)
			}
		}
		for c := first; c <= last; c++ {
			cpus = append(cpus, c)
		}
	}
	return cpus, nil
}

func mapNames(coll *ebpf.Collection) string {
	names := make([]string, 0, len(coll.Maps))
	for n := range coll.Maps {
		names = append(names, n)
	}
	return strings.Join(names, ", ")
}
