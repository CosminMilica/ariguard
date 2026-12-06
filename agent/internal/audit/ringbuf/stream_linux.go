//go:build linux

package ringbuf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	cringbuf "github.com/cilium/ebpf/ringbuf"

	"github.com/CosminMilica/ariguard/agent/internal/audit"
	"github.com/CosminMilica/ariguard/agent/internal/podmeta"
	"github.com/CosminMilica/ariguard/agent/internal/seqgap"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// Ring is one audit ring buffer and the tracker of its per-CPU sequence numbers (S.3).
type Ring struct {
	M    *ebpf.Map
	Gaps *seqgap.Tracker
}

// Stream reads the audit rings (AG_AUDIT and AG_AUDIT_PRIO) and writes one JSON line per record to w
// until ctx is done, plus one events_lost line per gap in a ring's sequence numbers.
// Names are read per record, so a reload takes effect on the next line; pods may be nil.
// markThreat, if non-nil, is called with the cgroup of every non-observe event so learn-mode can
// label that cgroup's traces as attack (F11). beat, if non-nil, is called at least once a second
// while the drain runs, events or not (liveness probe).
func Stream(ctx context.Context, rings []Ring, ppid, conndst, path, argv *ebpf.Map, w io.Writer, names *audit.Names, pods audit.Pods, reactor audit.Reactor, markThreat func(cgroup uint64), beat func(), log *slog.Logger) error {
	var mu sync.Mutex // one writer for every ring
	record := func(r fsm.AuditRecord) {
		mu.Lock()
		defer mu.Unlock()
		writeRecord(ctx, r, ppid, conndst, path, argv, w, names, pods, reactor, markThreat, log)
	}
	gaps := func(gs []seqgap.Gap) {
		if len(gs) == 0 {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, g := range gs {
			log.Warn("audit records lost", "ring", g.Ring, "cpu", g.CPU, "lost", g.Lost)
			if err := writeJSON(w, g); err != nil {
				log.Warn("drop events_lost line: write error", "err", err)
			}
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, len(rings))
	for i, ring := range rings {
		b := beat
		if i > 0 {
			b = nil
		}
		go func() { errs <- drain(ctx, ring, b, record, gaps, log) }()
	}
	var first error
	for range rings {
		if err := <-errs; err != nil && first == nil {
			first = err
			cancel()
		}
	}
	return first
}

// drain reads one ring until ctx is done, feeding its records to record and its gaps to gaps.
func drain(ctx context.Context, ring Ring, beat func(), record func(fsm.AuditRecord), gaps func([]seqgap.Gap), log *slog.Logger) error {
	rd, err := cringbuf.NewReader(ring.M)
	if err != nil {
		return fmt.Errorf("open audit ring buffer %s: %w", ring.M, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = rd.Close() })
	defer stop()
	defer func() { _ = rd.Close() }()

	for {
		if beat != nil {
			beat()
		}
		rd.SetDeadline(time.Now().Add(time.Second))
		rec, err := rd.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			gaps(ring.Gaps.Flush(time.Now()))
			continue
		}
		if err != nil {
			if errors.Is(err, cringbuf.ErrClosed) {
				return nil
			}
			return fmt.Errorf("read audit ring buffer: %w", err)
		}
		r, err := audit.Decode(rec.RawSample)
		if err != nil {
			log.Warn("drop audit sample", "err", err)
			continue
		}
		gaps(ring.Gaps.Observe(r.CPU, r.Seq, r.TsNs, time.Now()))
		record(r)
	}
}

func writeRecord(ctx context.Context, r fsm.AuditRecord, ppid, conndst, path, argv *ebpf.Map, w io.Writer, names *audit.Names, pods audit.Pods, reactor audit.Reactor, markThreat func(cgroup uint64), log *slog.Logger) {
	// Detection is global, but the audit stream reports workloads only: the node's
	// own runtime and system cgroups (e.g. containerd managing containers) perform
	// escape-like syscalls legitimately and are not mitigation candidates (F2), so
	// their records are dropped here rather than surfaced as false positives.
	var pod podmeta.Info
	if pods != nil {
		if !pods.IsPod(r.CgroupID) {
			return
		}
		pod = pods.Lookup(ctx, r.CgroupID)
	}
	ev := audit.NewEvent(r, names.Load(), pod)
	ev.Ppid = lookupPpid(ppid, ev.Pid) // process ancestry, from the fork-populated AG_PPID map
	if r.Hook == fsm.HookConnect {     // observed connect destination (B3), from AG_CONNDST
		if c, ok := lookupConnDst(conndst, ev.Pid); ok {
			ev.DstIP, ev.DstPort = audit.ConnDstFields(c)
			if ev.DstIP != "" && pods != nil { // resolve the destination to a target pod (F2)
				if dst := pods.LookupIP(ctx, ev.DstIP); dst.Pod != "" {
					ev.DstPod, ev.DstNs = dst.Pod, dst.Namespace
				}
			}
		}
	} else if hookHasPath(r.Hook) { // observed path IOC (B3), from AG_PATH
		if p, ok := lookupPath(path, ev.Pid); ok {
			ev.Path = audit.PathString(p)
		}
		if r.Hook == fsm.HookExecve || r.Hook == fsm.HookExecveat { // command line (B3), from AG_ARGV
			if a, ok := lookupArgv(argv, ev.Pid); ok {
				ev.Argv = audit.ArgvString(a)
			}
		}
	}
	names.SetComm(ev.CgroupID, ev.Comm)
	if markThreat != nil && ev.Action != "observe" {
		markThreat(ev.CgroupID)
	}
	if err := audit.WriteLine(w, ev); err != nil {
		// A single output/sink write error must not tear down the whole agent (M7): that
		// would stop podsync, mute refresh, quarantine release and policy sync while the
		// kernel keeps enforcing on a frozen pod set. Log this event and keep streaming.
		log.Warn("drop audit event: write error", "err", err)
		return
	}
	if reactor != nil {
		reactor.React(ctx, ev) // autonomous isolation on a confirmed terminal; non-blocking
	}
}

func writeJSON(w io.Writer, v any) error {
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(line, '\n'))
	return err
}

// lookupPpid returns the parent tgid recorded for pid in AG_PPID (populated on fork), or 0
// if unknown. Synchronous capture at fork time, so it works for short-lived processes too.
func lookupPpid(m *ebpf.Map, pid uint32) uint32 {
	if m == nil {
		return 0
	}
	var parent uint32
	if err := m.Lookup(pid, &parent); err != nil {
		return 0
	}
	return parent
}

// hookHasPath reports whether the kernel captures a path for this hook into AG_PATH
// (execve/execveat/memfd_create — see stash_path). Other hooks either carry no path or are hot-path
// (openat), so their AG_PATH entry would be stale or absent and must not be attached.
func hookHasPath(hook uint32) bool {
	switch hook {
	case fsm.HookExecve, fsm.HookExecveat, fsm.HookMemfdCreate:
		return true
	}
	return false
}

// lookupPath returns the observed path recorded for pid in AG_PATH (written by handle() on a
// path-matching emit), or ok=false if none. Keyed by tgid, like AG_CONNDST.
func lookupPath(m *ebpf.Map, pid uint32) (fsm.PathVal, bool) {
	if m == nil {
		return fsm.PathVal{}, false
	}
	var p fsm.PathVal
	if err := m.Lookup(pid, &p); err != nil {
		return fsm.PathVal{}, false
	}
	return p, true
}

// lookupArgv returns the exec argv recorded for pid in AG_ARGV (written by the argv programs), or
// ok=false if none. Keyed by tgid, like AG_PATH.
func lookupArgv(m *ebpf.Map, pid uint32) (fsm.ArgvVal, bool) {
	if m == nil {
		return fsm.ArgvVal{}, false
	}
	var a fsm.ArgvVal
	if err := m.Lookup(pid, &a); err != nil {
		return fsm.ArgvVal{}, false
	}
	return a, true
}

// lookupConnDst returns the connect destination recorded for pid in AG_CONNDST (written by
// sw_connect), or ok=false if none. Keyed by tgid, so a later connect on the same tgid can
// overwrite it — acceptable for an IOC, matching the AG_PPID tradeoff.
func lookupConnDst(m *ebpf.Map, pid uint32) (fsm.ConnDst, bool) {
	if m == nil {
		return fsm.ConnDst{}, false
	}
	var c fsm.ConnDst
	if err := m.Lookup(pid, &c); err != nil {
		return fsm.ConnDst{}, false
	}
	return c, true
}
