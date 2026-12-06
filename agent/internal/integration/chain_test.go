//go:build integration && linux

// Package integration loads the real BPF object into the running kernel and
// drives syscall chains from a child process in its own cgroup. Needs root.
package integration

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/CosminMilica/ariguard/agent/internal/audit"
	"github.com/CosminMilica/ariguard/agent/internal/loader"
	"github.com/CosminMilica/ariguard/agent/internal/podmeta"
	"github.com/CosminMilica/ariguard/agent/internal/policy"
	"github.com/CosminMilica/ariguard/agent/internal/policy/kmap"
	"github.com/CosminMilica/ariguard/agent/internal/seqgap"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

const (
	stepsEnv    = "ARIGUARD_CHAIN_STEPS"
	cpuEnv      = "ARIGUARD_CHAIN_CPU"
	mountDirEnv = "ARIGUARD_MOUNT_DIR"
)

const (
	exitMountDenied  = 13
	exitMountAllowed = 20
	exitMountOther   = 21
)

func TestMain(m *testing.M) {
	if steps := os.Getenv(stepsEnv); steps != "" {
		pinToCPU(os.Getenv(cpuEnv))
		runSteps(strings.Split(steps, ","))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const runtimeSocket = "/var/run/docker.sock"

// pinToCPU keeps every step on one thread bound to cpu ("" = no pinning).
func pinToCPU(cpu string) {
	if cpu == "" {
		return
	}
	n, err := strconv.Atoi(cpu)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad %s %q\n", cpuEnv, cpu)
		os.Exit(2)
	}
	runtime.LockOSThread()
	var set unix.CPUSet
	set.Set(n)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		fmt.Fprintf(os.Stderr, "pin to cpu %d: %v\n", n, err)
		os.Exit(2)
	}
}

// runSteps issues the syscalls the hooks observe. A step is either a bare name
// or "name:arg" (split with strings.Cut). Results do not matter: sys_enter_*
// fires on syscall entry, before the kernel validates arguments, so a step may
// fail (bad fd, missing path, EPERM, ENOSYS) and still drive its tracepoint.
// The vocabulary covers all 16 hooks so a driver can express any chain.
func runSteps(steps []string) {
	for _, s := range steps {
		name, arg, _ := strings.Cut(s, ":")
		switch name {
		// --- fixed steps (original vocabulary, unchanged) ---
		case "socket": // openat on the runtime socket -> HookOpenat, path matches
			_, _ = unix.Open(runtimeSocket, unix.O_RDONLY, 0)
		case "connect": // AF_UNIX connect to the runtime socket -> HookConnect
			connectUnix(runtimeSocket)
		case "other-open": // openat on an unrelated path -> HookOpenat, no path match
			_, _ = unix.Open("/etc/hostname", unix.O_RDONLY, 0)
		case "setns": // -> HookSetns
			_ = unix.Setns(-1, 0)
		case "mount": // host mount -> HookMount, no propagation flag
			_ = unix.Mount("none", "/nonexistent-ariguard", "ariguard-none", 0, "")
		case "private-mount": // propagation-only mount -> HookMount, MS_PRIVATE set
			_ = unix.Mount("none", "/nonexistent-ariguard", "", unix.MS_PRIVATE, "")
		case "memfd": // -> HookMemfdCreate
			_, _ = unix.MemfdCreate("ariguard", 0)
		case "memfd-flood": // memfd-flood:<n> -> n short-lived processes, one memfd_create each
			memfdFlood(int(parseNum(arg)))
		case "execve": // -> HookExecve; see execStep for shell/no-arg forms
			execStep(arg)
		case "sleep": // let a detection window expire
			time.Sleep(200 * time.Millisecond)

		// --- parameterized steps (name:arg) ---
		case "openat": // openat:/some/path -> HookOpenat with that path (read-only)
			_, _ = unix.Open(arg, unix.O_RDONLY, 0)
		case "openat-w": // openat-w:/some/path -> HookOpenat with write flags (O_WRONLY|O_CREAT)
			_, _ = unix.Open(arg, unix.O_WRONLY|unix.O_CREAT|unix.O_APPEND, 0o644)
		case "openat-trunc": // openat-trunc:/some/path -> HookOpenat with O_TRUNC (log/history tamper)
			_, _ = unix.Open(arg, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC, 0o644)
		case "execve-probe": // execve-probe:/path -> sys_enter_execve fires with that path, then EFAULTs
			// (bad argv) so the driver process survives -- drives a non-terminal execve step (e.g. a
			// shell that then writes a persistence file in the same pid).
			if p, err := unix.BytePtrFromString(arg); err == nil {
				_, _, _ = unix.Syscall(unix.SYS_EXECVE, uintptr(unsafe.Pointer(p)), uintptr(1), 0)
			}
		case "connect-unix": // connect-unix:/sun/path -> HookConnect to that sun_path
			connectUnix(arg)
		case "openat-unfaulted": // openat-unfaulted:/path -> HookOpenat, path in a page not faulted in yet
			p := unfaultedBytes(append([]byte(arg), 0))
			atFDCWD := unix.AT_FDCWD
			_, _, errno := unix.Syscall6(unix.SYS_OPENAT, uintptr(atFDCWD), p, unix.O_RDONLY, 0, 0, 0)
			kernelRead(errno)
		case "connect-unfaulted": // connect-unfaulted:/sun/path -> HookConnect, sockaddr_un not faulted in
			connectUnfaulted(arg)
		case "openat-dirfd": // openat-dirfd:<dir>:<name> -> HookOpenat with a relative name and a dirfd
			dir, name, _ := strings.Cut(arg, ":")
			if dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0); err == nil {
				_, _ = unix.Openat(dfd, name, unix.O_RDONLY, 0)
				_ = unix.Close(dfd)
			}
		case "chdir": // chdir:<dir> -> later relative paths resolve there
			_ = unix.Chdir(arg)
		case "openat-probe": // openat-probe:<path> -> prints "eperm" if the open is refused, else "open"
			if fd, err := unix.Open(arg, unix.O_RDONLY, 0); err == nil {
				_ = unix.Close(fd)
				fmt.Println("open")
			} else if errors.Is(err, unix.EPERM) {
				fmt.Println("eperm")
			}
		case "race-open": // race-open:<benign>|<protected>|<n>: see raceOpen
			raceOpen(arg)
		case "toggle": // toggle:<a>|<b>|<n>: opens a then b, n times (S.3 audit flood)
			a, rest, _ := strings.Cut(arg, "|")
			b, n, _ := strings.Cut(rest, "|")
			for range parseNum(n) {
				_, _ = unix.Open(a, unix.O_RDONLY, 0)
				_, _ = unix.Open(b, unix.O_RDONLY, 0)
			}
		case "exec-loop": // exec-loop:<path>|<n>: runs path n times (S.3 exec flood)
			path, n, _ := strings.Cut(arg, "|")
			for range parseNum(n) {
				_ = exec.Command(path).Run()
			}
		case "unshare": // unshare:0x<hex> -> HookUnshare with those clone flags
			_ = unix.Unshare(int(parseNum(arg)))
		case "execveat": // -> HookExecveat; best-effort, the call itself may fail
			_, _, _ = unix.Syscall6(unix.SYS_EXECVEAT, 0, 0, 0, 0, 0, 0)
		case "ptrace": // ptrace:<req> -> HookPtrace; best-effort
			_, _, _ = unix.Syscall(unix.SYS_PTRACE, uintptr(parseNum(arg)), 0, 0)
		case "dup2": // dup2:<fd> -> HookDup2; newfd = arg (use <=2 for le:2 predicates)
			_ = unix.Dup2(0, int(parseNum(arg)))
		case "dup3": // dup3:<fd> -> HookDup3; newfd = arg
			_ = unix.Dup3(0, int(parseNum(arg)), 0)
		case "fsmount": // -> HookFsmount; best-effort (fd -1, will fail, tracepoint fires)
			_, _, _ = unix.Syscall(unix.SYS_FSMOUNT, ^uintptr(0), 0, 0)
		case "move_mount": // -> HookMoveMount; best-effort
			_, _, _ = unix.Syscall6(unix.SYS_MOVE_MOUNT, 0, 0, 0, 0, 0, 0)
		case "finit_module": // -> HookFinitModule; best-effort (will fail, tracepoint fires)
			_, _, _ = unix.Syscall(unix.SYS_FINIT_MODULE, ^uintptr(0), 0, 0)
		case "init_module": // -> HookInitModule; best-effort (will fail, tracepoint fires)
			_, _, _ = unix.Syscall(unix.SYS_INIT_MODULE, 0, 0, 0)
		case "bpf": // bpf:<cmd> -> HookBPF; best-effort
			_, _, _ = unix.Syscall(unix.SYS_BPF, uintptr(parseNum(arg)), 0, 0)

		// --- host probe (unchanged) ---
		case "host-mount-probe":
			dir := os.Getenv(mountDirEnv)
			err := unix.Mount("tmpfs", dir, "tmpfs", 0, "")
			if err == nil {
				_ = unix.Unmount(dir, 0)
				os.Exit(exitMountAllowed)
			}
			if errors.Is(err, unix.EPERM) {
				os.Exit(exitMountDenied)
			}
			os.Exit(exitMountOther)
		default:
			fmt.Fprintf(os.Stderr, "unknown step %q\n", s)
			os.Exit(2)
		}
	}
}

// raceOpen opens one path buffer n times while a second thread keeps flipping it between benign
// and protected (TOCTOU): sys_enter may read one path while the kernel copies the other. Every
// open that reaches the protected file (by inode) prints "protected" at once, before a kill could
// hide it; at the end it prints "eperm=<count>".
func raceOpen(arg string) {
	parts := strings.Split(arg, "|")
	if len(parts) != 3 {
		os.Exit(2)
	}
	benign, protected, n := parts[0], parts[1], parseNum(parts[2])
	var pst unix.Stat_t
	if err := unix.Stat(protected, &pst); err != nil {
		os.Exit(2)
	}
	buf := make([]byte, 128)
	copy(buf, benign)
	bp, pp := append([]byte(benign), 0), append([]byte(protected), 0)
	stop := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		for {
			select {
			case <-stop:
				return
			default:
			}
			copy(buf, pp)
			copy(buf, bp)
		}
	}()
	runtime.LockOSThread()
	fdcwd := unix.AT_FDCWD
	atFDCWD := uintptr(fdcwd) // a variable: a negative constant does not convert to uintptr
	eperm := 0
	for i := uint64(0); i < n; i++ {
		fd, _, errno := unix.Syscall6(unix.SYS_OPENAT, atFDCWD, uintptr(unsafe.Pointer(&buf[0])), unix.O_RDONLY, 0, 0, 0)
		switch errno {
		case 0:
			var st unix.Stat_t
			if unix.Fstat(int(fd), &st) == nil && st.Ino == pst.Ino && st.Dev == pst.Dev {
				_, _ = unix.Write(1, []byte("protected\n"))
			}
			_ = unix.Close(int(fd))
		case unix.EPERM:
			eperm++
		}
	}
	close(stop)
	_, _ = unix.Write(1, []byte(fmt.Sprintf("eperm=%d\n", eperm)))
}

// connectUnix issues an AF_UNIX connect so sys_enter_connect sees a sockaddr_un
// whose sun_path is path. The connect itself usually fails (no listener).
// memfdFlood forks n children that each call memfd_create and exit, so every child is a new tgid
// advancing a process-scoped rule (S.4). A raw clone with signals blocked keeps it fast; the child
// makes only raw syscalls.
func memfdFlood(n int) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var all, old unix.Sigset_t
	for i := range all.Val {
		all.Val[i] = ^all.Val[i]
	}
	_ = unix.PthreadSigmask(unix.SIG_BLOCK, &all, &old)
	defer func() { _ = unix.PthreadSigmask(unix.SIG_SETMASK, &old, nil) }()
	name, _ := unix.BytePtrFromString("flood")
	for range n {
		pid, _, errno := syscall.RawSyscall6(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
		if errno != 0 {
			fmt.Fprintln(os.Stderr, "clone:", errno)
			os.Exit(2)
		}
		if pid == 0 {
			_, _, _ = syscall.RawSyscall(unix.SYS_MEMFD_CREATE, uintptr(unsafe.Pointer(name)), 0, 0)
			_, _, _ = syscall.RawSyscall(unix.SYS_EXIT_GROUP, 0, 0, 0)
		}
		var ws unix.WaitStatus
		_, _ = unix.Wait4(int(pid), &ws, 0, nil)
	}
}

func connectUnix(path string) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return
	}
	_ = unix.Connect(fd, &unix.SockaddrUnix{Name: path})
	_ = unix.Close(fd)
}

// unfaultedBytes writes b to a temp file and maps it without touching the mapping, so the page has
// no PTE yet: an eBPF read of it fails (page faults are disabled there), while the syscall itself
// faults it in and reads b. Returns the address of b.
func unfaultedBytes(b []byte) uintptr {
	f, err := os.CreateTemp("", "ariguard-unfaulted-*")
	if err != nil {
		os.Exit(3)
	}
	defer func() { _ = os.Remove(f.Name()); _ = f.Close() }()
	if _, err := f.Write(b); err != nil {
		os.Exit(3)
	}
	m, err := unix.Mmap(int(f.Fd()), 0, os.Getpagesize(), unix.PROT_READ, unix.MAP_PRIVATE)
	if err != nil {
		os.Exit(3)
	}
	return uintptr(unsafe.Pointer(unsafe.SliceData(m)))
}

// connectUnfaulted issues an AF_UNIX connect whose sockaddr_un lives in an unfaulted page.
func connectUnfaulted(path string) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return
	}
	sa := append([]byte{unix.AF_UNIX, 0}, path...)
	sa = append(sa, 0)
	_, _, errno := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), unfaultedBytes(sa), uintptr(len(sa)))
	_ = unix.Close(fd)
	kernelRead(errno)
}

// kernelRead fails the step (exit 2) when the kernel could not read the unfaulted argument either,
// which would make the step prove nothing.
func kernelRead(errno unix.Errno) {
	if errno == unix.EFAULT {
		fmt.Fprintln(os.Stderr, "kernel got EFAULT on the unfaulted argument")
		os.Exit(2)
	}
}

// parseNum parses a decimal or 0x-prefixed step argument; an empty or
// unparseable argument is 0 (the concrete value does not matter to sys_enter).
func parseNum(s string) uint64 {
	n, err := strconv.ParseUint(s, 0, 64)
	if err != nil {
		return 0
	}
	return n
}

// execStep drives sys_enter_execve with arg as the pathname argument. For a
// shell it passes "-c :" so the exec'd program exits immediately instead of
// reading stdin and hanging; the pathname register still holds arg, so a
// path-prefix predicate (e.g. /bin/sh) matches. With no arg it keeps the
// original non-existent-path probe. A successful exec replaces this process,
// so execve is only ever the terminal step of a chain.
func execStep(path string) {
	if path == "" {
		_ = unix.Exec("/nonexistent-ariguard", []string{"x"}, nil)
		return
	}
	base := filepath.Base(path)
	argv := []string{base}
	if isShell(base) {
		argv = []string{base, "-c", ":"}
	}
	_ = unix.Exec(path, argv, nil)
}

func isShell(base string) bool {
	switch base {
	case "sh", "bash", "dash", "zsh", "ash", "ksh":
		return true
	}
	return false
}

// chain is a linear rule: states[i] --events[i]--> states[i+1]; every other cell stays put.
type chain struct {
	meta    fsm.RuleMeta
	scope   uint32
	actions []uint32
}

var (
	escape = chain{
		meta: fsm.RuleMeta{
			Name:   "container-escape",
			Scope:  "cgroup",
			States: []string{"normal", "suspicious", "escalating", "breakout_imminent", "compromised"},
			Events: []string{"runtime_socket_open", "namespace_manipulation", "host_mount", "critical_execve"},
		},
		scope:   fsm.ScopeCgroup,
		actions: []uint32{fsm.ActionObserve, fsm.ActionThrottle, fsm.ActionDeny, fsm.ActionKill},
	}
	fileless = chain{
		meta: fsm.RuleMeta{
			Name:   "fileless-exec",
			Scope:  "process",
			States: []string{"normal", "memfd_created", "compromised"},
			Events: []string{"memfd_create", "exec"},
		},
		scope:   fsm.ScopeProcess,
		actions: []uint32{fsm.ActionObserve, fsm.ActionObserve},
	}
)

const (
	ruleEscape uint32 = iota
	ruleFileless
)

func anyBinding(hook, rule, event uint32) fsm.Binding {
	return fsm.Binding{Hook: hook, Rule: rule, Event: event, PathArg: fsm.NoArg, ArgIndex: fsm.NoArg}
}

func pathBinding(hook, rule, event, arg, kind uint32, pattern string) fsm.Binding {
	b := anyBinding(hook, rule, event)
	b.PathArg, b.PathKind, b.PathLen = arg, kind, uint32(len(pattern))
	copy(b.Pattern[:], pattern)
	return b
}

// testBundle builds the container-escape and fileless-exec rules with the given window.
func testBundle(window time.Duration) *fsm.Bundle {
	b := &fsm.Bundle{}
	for _, c := range []chain{escape, fileless} {
		ns, ne := uint32(len(c.meta.States)), uint32(len(c.meta.Events))
		b.Rules = append(b.Rules, fsm.Rule{
			NumStates: ns, NumEvents: ne, TransBase: uint32(len(b.Transitions)),
			Scope: c.scope, TerminalFrom: ns - 1, WindowNs: uint64(window),
		})
		for s := uint32(0); s < ns; s++ {
			for e := uint32(0); e < ne; e++ {
				t := fsm.Transition{NextState: s}
				if e == s {
					t = fsm.Transition{NextState: s + 1, Action: c.actions[e]}
				}
				b.Transitions = append(b.Transitions, t)
			}
		}
		b.Meta.Rules = append(b.Meta.Rules, c.meta)
	}
	mount := anyBinding(fsm.HookMount, ruleEscape, 2)
	mount.ArgIndex, mount.ArgOp = 3, fsm.ArgMaskNone
	mount.ArgValue = unix.MS_SHARED | unix.MS_PRIVATE | unix.MS_SLAVE | unix.MS_UNBINDABLE
	b.Bindings = []fsm.Binding{
		pathBinding(fsm.HookOpenat, ruleEscape, 0, 1, fsm.PathPrefix, runtimeSocket),
		pathBinding(fsm.HookConnect, ruleEscape, 0, 1, fsm.PathSunPrefix, runtimeSocket),
		anyBinding(fsm.HookSetns, ruleEscape, 1),
		anyBinding(fsm.HookUnshare, ruleEscape, 1),
		mount,
		anyBinding(fsm.HookFsmount, ruleEscape, 2),
		anyBinding(fsm.HookMoveMount, ruleEscape, 2),
		anyBinding(fsm.HookExecve, ruleEscape, 3),
		anyBinding(fsm.HookMemfdCreate, ruleFileless, 0),
		anyBinding(fsm.HookExecve, ruleFileless, 1),
		anyBinding(fsm.HookExecveat, ruleFileless, 1),
	}
	return b
}

type harness struct {
	obj   *loader.Object
	maps  kmap.KernelMaps
	rings []*harnessRing // AG_AUDIT, AG_AUDIT_PRIO
	meta  fsm.Meta
}

// harnessRing is one audit ring with the tracker of its sequence numbers (S.3).
type harnessRing struct {
	rd    *ringbuf.Reader
	gaps  *seqgap.Tracker
	err   error
	recs  []fsm.AuditRecord
	found []seqgap.Gap // every gap declared so far
}

func setup(t *testing.T) *harness {
	t.Helper()
	return newHarness(t, loadObject(t), testBundle(30*time.Second))
}

// loadObject skips (or fails under ARIGUARD_REQUIRE_OBJECT) without root, then
// loads the BPF object. Shared by setup() and the behavioral gate.
func loadObject(t *testing.T, opts ...loader.Option) *loader.Object {
	t.Helper()
	requireRoot(t)
	root := repoRoot(t)
	objPath := envOr("ARIGUARD_OBJECT", filepath.Join(root, "bin", "ariguard.bpf.o"))
	obj, err := loader.Load(objPath, slog.New(slog.NewTextHandler(io.Discard, nil)), opts...)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	t.Cleanup(func() { _ = obj.Close() })
	return obj
}

// newHarness applies b into obj's maps (detect-only), attaches the programs and
// opens a ring buffer reader. It is the shared tail of setup() and the gate.
func newHarness(t *testing.T, obj *loader.Object, b *fsm.Bundle) *harness {
	t.Helper()
	h := &harness{obj: obj, maps: kmap.KernelMaps{
		Policy:      obj.Maps.Policy,
		Rules:       obj.Maps.Rules,
		Transitions: obj.Maps.Transitions,
		Bindings:    obj.Maps.Bindings,
	}}
	h.apply(t, b)
	if err := obj.Attach(); err != nil {
		t.Fatalf("attach: %v", err)
	}
	if stats, err := ebpf.EnableStats(uint32(unix.BPF_STATS_RUN_TIME)); err == nil {
		t.Cleanup(func() { _ = stats.Close() })
	}
	for _, r := range []struct {
		m    *ebpf.Map
		name string
	}{{obj.Maps.Audit, seqgap.RingAudit}, {obj.Maps.AuditPrio, seqgap.RingPriority}} {
		rd, err := ringbuf.NewReader(r.m)
		if err != nil {
			t.Fatalf("ring buffer %s: %v", r.name, err)
		}
		t.Cleanup(func() { _ = rd.Close() })
		h.rings = append(h.rings, &harnessRing{rd: rd, gaps: seqgap.New(r.name)})
	}
	return h
}

// drain reads both audit rings until each is idle for a second and returns cgID's records in
// timestamp order. Every record, whatever its cgroup, feeds its ring's gap tracker.
func (h *harness) drain(t *testing.T, cgID uint64) []fsm.AuditRecord {
	t.Helper()
	var wg sync.WaitGroup
	for _, r := range h.rings {
		r.err, r.recs = nil, nil
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.rd.SetDeadline(time.Now().Add(time.Second))
			for {
				rec, err := r.rd.Read()
				if errors.Is(err, os.ErrDeadlineExceeded) {
					return
				}
				if err == nil {
					var a fsm.AuditRecord
					if a, err = audit.Decode(rec.RawSample); err == nil {
						r.found = append(r.found, r.gaps.Observe(a.CPU, a.Seq, a.TsNs, time.Now())...)
						if a.CgroupID == cgID {
							r.recs = append(r.recs, a)
						}
						continue
					}
				}
				r.err = err
				return
			}
		}()
	}
	wg.Wait()
	var out []fsm.AuditRecord
	for _, r := range h.rings {
		if r.err != nil {
			t.Fatalf("read ring buffer: %v", r.err)
		}
		out = append(out, r.recs...)
	}
	slices.SortStableFunc(out, func(a, b fsm.AuditRecord) int { return cmp.Compare(a.TsNs, b.TsNs) })
	return out
}

func (h *harness) apply(t *testing.T, b *fsm.Bundle) {
	t.Helper()
	if err := policy.Apply(h.maps, b, policy.WithDeny(true)); err != nil {
		t.Fatalf("apply bundle: %v", err)
	}
	h.meta = b.Meta
}

// run executes steps in a fresh cgroup and returns the audit events it produced.
func (h *harness) run(t *testing.T, steps ...string) []audit.Event {
	t.Helper()
	cgID, cgFD := newCgroup(t)
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), stepsEnv+"="+strings.Join(steps, ","))
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgFD}
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() == 2 {
			t.Fatalf("child: %v", err)
		}
	}

	var events []audit.Event
	for _, r := range h.drain(t, cgID) {
		events = append(events, audit.NewEvent(r, &h.meta, podmeta.Info{}))
	}
	return events
}

// states returns the states rule reached, in order.
func states(events []audit.Event, rule string) []string {
	var out []string
	for _, e := range events {
		if e.Rule == rule {
			out = append(out, e.To)
		}
	}
	return out
}

func TestChain(t *testing.T) {
	h := setup(t)
	escapeName := escape.meta.Name

	t.Run("full chain reaches compromised", func(t *testing.T) {
		events := h.run(t, "socket", "setns", "mount", "execve")
		got := states(events, escapeName)
		want := []string{"suspicious", "escalating", "breakout_imminent", "compromised"}
		if !slices.Equal(got, want) {
			logRunCounts(t)
			t.Fatalf("states = %v, want %v", got, want)
		}
		if comm := events[0].Comm; comm == "" {
			t.Errorf("audit record without comm: %+v", events[0])
		}
	})

	t.Run("connect to the runtime socket starts the chain", func(t *testing.T) {
		got := states(h.run(t, "connect", "setns", "mount", "execve"), escapeName)
		if !reached(escape, got, "compromised") {
			t.Fatalf("states = %v, want compromised", got)
		}
	})

	t.Run("detected on every CPU", func(t *testing.T) {
		var set unix.CPUSet
		if err := unix.SchedGetaffinity(0, &set); err != nil {
			t.Fatalf("sched_getaffinity: %v", err)
		}
		for cpu := 0; cpu < 1024; cpu++ {
			if !set.IsSet(cpu) {
				continue
			}
			t.Setenv(cpuEnv, strconv.Itoa(cpu))
			got := states(h.run(t, "socket", "setns", "mount", "execve"), escapeName)
			if !reached(escape, got, "compromised") {
				logRunCounts(t)
				t.Errorf("cpu %d: states = %v, want compromised", cpu, got)
			}
		}
	})

	t.Run("fragments without socket stay normal", func(t *testing.T) {
		if got := h.run(t, "other-open", "setns", "mount", "execve"); len(got) != 0 {
			t.Fatalf("events = %+v, want none", got)
		}
	})

	t.Run("out of order does not escalate", func(t *testing.T) {
		got := states(h.run(t, "mount", "execve", "setns", "socket"), escapeName)
		if reached(escape, got, "escalating") {
			t.Fatalf("states = %v, want nothing past suspicious", got)
		}
	})

	t.Run("propagation-only mount is not a host mount", func(t *testing.T) {
		got := states(h.run(t, "socket", "setns", "private-mount", "execve"), escapeName)
		if !reached(escape, got, "escalating") || reached(escape, got, "breakout_imminent") {
			t.Fatalf("states = %v, want escalating and nothing past it", got)
		}
	})

	t.Run("two rules evaluate together", func(t *testing.T) {
		events := h.run(t, "memfd", "execve")
		want := []string{"memfd_created", "compromised"}
		if got := states(events, fileless.meta.Name); !slices.Equal(got, want) {
			t.Fatalf("fileless states = %v, want %v", got, want)
		}
		if got := states(events, escapeName); len(got) != 0 {
			t.Fatalf("container-escape states = %v, want none", got)
		}
	})

	t.Run("expired chain does not escalate", func(t *testing.T) {
		h.apply(t, testBundle(50*time.Millisecond))
		t.Cleanup(func() { h.apply(t, testBundle(30*time.Second)) })
		got := states(h.run(t, "socket", "sleep", "setns", "mount", "execve"), escapeName)
		if reached(escape, got, "escalating") {
			t.Fatalf("states = %v, want reset after the window", got)
		}
	})

	t.Run("hot swap keeps detection", func(t *testing.T) {
		h.apply(t, testBundle(30*time.Second))
		got := states(h.run(t, "socket", "setns", "mount", "execve"), escapeName)
		if !reached(escape, got, "compromised") {
			logRunCounts(t)
			t.Fatalf("states = %v, want compromised after re-apply", got)
		}
	})
}

// setEnforce flips Policy.enforce in the live AG_POLICY, keeping NumRules.
func (h *harness) setEnforce(t *testing.T, on uint32) {
	t.Helper()
	var p fsm.Policy
	if err := h.obj.Maps.Policy.Lookup(uint32(0), &p); err != nil {
		t.Fatalf("policy lookup: %v", err)
	}
	p.Enforce = on
	if err := h.obj.Maps.Policy.Put(uint32(0), p); err != nil {
		t.Fatalf("policy put: %v", err)
	}
}

// runEnforce runs steps in a fresh cgroup, registering it in AG_PODS when pod is true.
// It reports whether the child died from SIGKILL and the raw audit records for the cgroup.
func (h *harness) runEnforce(t *testing.T, pod bool, steps ...string) (bool, []fsm.AuditRecord) {
	t.Helper()
	killed, _, records := h.runOut(t, pod, steps...)
	return killed, records
}

// runOut is runEnforce plus the child's stdout.
func (h *harness) runOut(t *testing.T, pod bool, steps ...string) (bool, string, []fsm.AuditRecord) {
	t.Helper()
	cgID, cgFD := newCgroup(t)
	if pod {
		if err := h.obj.Maps.Pods.Put(cgID, uint8(1)); err != nil {
			t.Fatalf("AG_PODS put: %v", err)
		}
		t.Cleanup(func() { _ = h.obj.Maps.Pods.Delete(cgID) })
	}
	var stdout bytes.Buffer
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), stepsEnv+"="+strings.Join(steps, ","))
	cmd.Stdout = &stdout
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgFD}

	killed := false
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("child: %v", err)
		}
		ws, ok := exitErr.Sys().(syscall.WaitStatus)
		if ok && ws.Signaled() && ws.Signal() == syscall.SIGKILL {
			killed = true
		} else if !ok || exitErr.ExitCode() == 2 {
			t.Fatalf("child: %v", err)
		}
	}

	return killed, stdout.String(), h.drain(t, cgID)
}

// killRecord returns the first audit record whose action is kill.
func killRecord(records []fsm.AuditRecord) (fsm.AuditRecord, bool) {
	for _, r := range records {
		if r.Action == fsm.ActionKill {
			return r, true
		}
	}
	return fsm.AuditRecord{}, false
}

// TestEnforcement covers the Phase 2 kill path: the escape chain's terminal transition
// carries action=kill, so a pod cgroup under enforcement is SIGKILLed at the execve step,
// while a dry run (enforce=0) or a non-pod cgroup is only audited.
func TestEnforcement(t *testing.T) {
	h := setup(t)
	chain := []string{"socket", "setns", "mount", "execve"}

	t.Run("enforce and pod: child killed, Enforced=1", func(t *testing.T) {
		h.setEnforce(t, 1)
		killed, records := h.runEnforce(t, true, chain...)
		if !killed {
			t.Fatalf("child was not killed by SIGKILL; records=%+v", records)
		}
		r, ok := killRecord(records)
		if !ok {
			t.Fatalf("no kill-action audit record; records=%+v", records)
		}
		if r.Enforced != 1 {
			t.Errorf("terminal record Enforced=%d, want 1 (%+v)", r.Enforced, r)
		}
	})

	t.Run("dry run (enforce=0): not killed, Enforced=0", func(t *testing.T) {
		h.setEnforce(t, 0)
		killed, records := h.runEnforce(t, true, chain...)
		if killed {
			t.Fatal("child killed with enforce=0")
		}
		r, ok := killRecord(records)
		if !ok {
			t.Fatalf("no kill-action audit record; records=%+v", records)
		}
		if r.Enforced != 0 {
			t.Errorf("terminal record Enforced=%d, want 0 (%+v)", r.Enforced, r)
		}
	})

	t.Run("non-pod cgroup: not killed, Enforced=0", func(t *testing.T) {
		h.setEnforce(t, 1)
		killed, records := h.runEnforce(t, false, chain...)
		if killed {
			t.Fatal("non-pod child killed")
		}
		r, ok := killRecord(records)
		if !ok {
			t.Fatalf("no kill-action audit record; records=%+v", records)
		}
		if r.Enforced != 0 {
			t.Errorf("terminal record Enforced=%d, want 0 (%+v)", r.Enforced, r)
		}
	})
}

// bpfLSMActive reports whether the kernel has the bpf LSM enabled.
func bpfLSMActive() bool {
	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	for _, tok := range strings.Split(string(data), ",") {
		if strings.TrimSpace(tok) == "bpf" {
			return true
		}
	}
	return false
}

// runProbe runs steps in a fresh cgroup under the given enforce setting, registering
// it in AG_PODS when pod is true, and returns the child's exit code with the cgroup's
// audit records. The child reads its mount target from mountDir.
func (h *harness) runProbe(t *testing.T, enforce uint32, pod bool, mountDir string, steps ...string) (int, []fsm.AuditRecord) {
	t.Helper()
	h.setEnforce(t, enforce)
	cgID, cgFD := newCgroup(t)
	if pod {
		if err := h.obj.Maps.Pods.Put(cgID, uint8(1)); err != nil {
			t.Fatalf("AG_PODS put: %v", err)
		}
		t.Cleanup(func() { _ = h.obj.Maps.Pods.Delete(cgID) })
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), stepsEnv+"="+strings.Join(steps, ","), mountDirEnv+"="+mountDir)
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgFD}

	code := 0
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("child: %v", err)
		}
		code = exitErr.ExitCode()
		if code == 2 {
			t.Fatalf("child: %v", err)
		}
	}

	return code, h.drain(t, cgID)
}

// TestDeny covers the Phase 2b deny path: the escape chain's host_mount transition
// carries action=deny, so a pod cgroup under enforcement has its mount syscall refused
// with EPERM by the LSM program, while a dry run (enforce=0) or a non-pod cgroup mounts.
func TestDeny(t *testing.T) {
	if !bpfLSMActive() {
		t.Skip("BPF LSM not active (needs lsm=bpf on the kernel cmdline)")
	}
	h := setup(t)
	dir := t.TempDir()
	t.Cleanup(func() { h.setEnforce(t, 0) })

	enforcedDeny := func(records []fsm.AuditRecord) bool {
		for _, r := range records {
			if r.Action == fsm.ActionDeny && r.Enforced == 1 {
				return true
			}
		}
		return false
	}

	t.Run("enforce + pod: mount refused with EPERM, Enforced deny recorded", func(t *testing.T) {
		code, records := h.runProbe(t, 1, true, dir, "socket", "setns", "host-mount-probe")
		if code != exitMountDenied {
			t.Fatalf("exit code = %d, want %d (EPERM); records=%+v", code, exitMountDenied, records)
		}
		if !enforcedDeny(records) {
			t.Fatalf("no enforced-deny audit record; records=%+v", records)
		}
	})

	t.Run("dry run (enforce=0): mount allowed, no enforced deny", func(t *testing.T) {
		code, records := h.runProbe(t, 0, true, dir, "socket", "setns", "host-mount-probe")
		if code == exitMountDenied {
			t.Fatalf("mount refused with enforce=0; records=%+v", records)
		}
		if enforcedDeny(records) {
			t.Fatalf("enforced-deny record with enforce=0; records=%+v", records)
		}
	})

	t.Run("non-pod cgroup: mount allowed, no enforced deny", func(t *testing.T) {
		code, records := h.runProbe(t, 1, false, dir, "socket", "setns", "host-mount-probe")
		if code == exitMountDenied {
			t.Fatalf("non-pod mount refused; records=%+v", records)
		}
		if enforcedDeny(records) {
			t.Fatalf("enforced-deny record for non-pod cgroup; records=%+v", records)
		}
	})
}

// logRunCounts reports how often each ariguard program ran, to tell a hook
// that never fires from one that fires without matching.
func logRunCounts(t *testing.T) {
	t.Helper()
	var id ebpf.ProgramID
	for {
		next, err := ebpf.ProgramGetNextID(id)
		if err != nil {
			return
		}
		id = next
		p, err := ebpf.NewProgramFromID(id)
		if err != nil {
			continue
		}
		info, err := p.Info()
		if err != nil || !strings.HasPrefix(info.Name, loader.ProgramPrefix) {
			_ = p.Close()
			continue
		}
		stats, err := p.Stats()
		_ = p.Close()
		if err != nil {
			t.Logf("program %s (id %d): stats: %v", info.Name, id, err)
			continue
		}
		t.Logf("program %s (id %d): runs=%d recursion_misses=%d", info.Name, id, stats.RunCount, stats.RecursionMisses)
	}
}

func newCgroup(t *testing.T) (uint64, int) {
	t.Helper()
	base := "/sys/fs/cgroup"
	if _, err := os.Stat(filepath.Join(base, "cgroup.controllers")); err != nil {
		if err := unix.Mount("cgroup2", base, "cgroup2", 0, ""); err != nil {
			t.Fatalf("mount cgroup2: %v", err)
		}
	}
	dir, err := os.MkdirTemp(base, "ariguard-it-")
	if err != nil {
		t.Fatalf("create cgroup: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	var st unix.Stat_t
	if err := unix.Stat(dir, &st); err != nil {
		t.Fatalf("stat cgroup: %v", err)
	}
	fd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("open cgroup: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return st.Ino, fd
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// reached reports whether any state in states is s or later in c's chain.
func reached(c chain, states []string, s string) bool {
	min := slices.Index(c.meta.States, s)
	for _, got := range states {
		if slices.Index(c.meta.States, got) >= min {
			return true
		}
	}
	return false
}
