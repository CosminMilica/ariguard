//go:build integration && linux

package integration

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/CosminMilica/ariguard/agent/internal/seqgap"
	"github.com/CosminMilica/ariguard/agent/internal/telemetry"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// S.3: a flood that overflows a ring must leave gaps in its per-CPU sequence numbers that add up to
// the kernel's drop counter, and must not cost the kill record. The child is pinned to CPU 0 and
// nothing reads the ring during the flood. Drops at the end of a sequence only show as a gap once
// that CPU sends its next record, so each test sends one more record afterwards.

const (
	auditFlood = 3000 // toggles, two AG_AUDIT records each: ~2x the ring
	execFlood  = 2200 // execs: ~1.3x AG_EVENTS
)

// floodBundle: rule "flood" flips between normal and on at every open of dir/a and dir/b (observe,
// one record each); rule "secret" kills at an open of dir/key.
func floodBundle(dir string) *fsm.Bundle {
	return &fsm.Bundle{
		Rules: []fsm.Rule{
			{NumStates: 2, NumEvents: 2, TransBase: 0, Scope: fsm.ScopeProcess, TerminalFrom: 2},
			{NumStates: 2, NumEvents: 1, TransBase: 4, Scope: fsm.ScopeProcess, TerminalFrom: 1},
		},
		Transitions: []fsm.Transition{
			{NextState: 1}, {NextState: 0}, {NextState: 1}, {NextState: 0},
			{NextState: 1, Action: fsm.ActionKill}, {NextState: 1},
		},
		Bindings: []fsm.Binding{
			pathBinding(fsm.HookOpenat, 0, 0, 1, fsm.PathPrefix, dir+"/a"),
			pathBinding(fsm.HookOpenat, 0, 1, 1, fsm.PathPrefix, dir+"/b"),
			pathBinding(fsm.HookOpenat, 1, 0, 1, fsm.PathPrefix, dir+"/key"),
		},
		Meta: fsm.Meta{Rules: []fsm.RuleMeta{
			{Name: "flood", Scope: "process", States: []string{"normal", "on"}, Events: []string{"open_a", "open_b"}},
			{Name: "secret", Scope: "process", States: []string{"normal", "hit"}, Events: []string{"secret_access"}},
		}},
	}
}

func TestAuditEventLoss(t *testing.T) {
	dir := secretDir(t)
	h := newHarness(t, loadObject(t), floodBundle(dir))
	h.setEnforce(t, 1)
	t.Cleanup(func() { h.setEnforce(t, 0) })
	t.Setenv(cpuEnv, "0")
	auditRing, prioRing := h.rings[0], h.rings[1]

	toggle := func(n int) string { return fmt.Sprintf("toggle:%s/a|%s/b|%d", dir, dir, n) }
	killed, records := h.runEnforce(t, true, toggle(auditFlood), "openat:"+dir+"/key")
	if !killed || countAction(records, fsm.ActionKill, true) != 1 {
		t.Fatalf("kill record lost in the flood (killed=%v, %d records)", killed, len(records))
	}
	dropped := metricPerCPU(t, h.obj.Maps.Metrics, fsm.MetricAuditDropped)
	if dropped[0] == 0 {
		t.Fatalf("the flood did not overflow AG_AUDIT (%d records read)", len(records))
	}

	h.runEnforce(t, true, toggle(1))
	t.Logf("AG_AUDIT: dropped per CPU %v, lost %d, gaps %+v", dropped, auditRing.gaps.Lost(), auditRing.found)
	if got := auditRing.gaps.Lost(); got != sum(dropped) || len(auditRing.found) != 1 || auditRing.found[0].CPU != 0 {
		t.Fatalf("lost %d, gaps %+v; want one gap on CPU 0 of %d", got, auditRing.found, sum(dropped))
	}
	if d := sum(metricPerCPU(t, h.obj.Maps.Metrics, fsm.MetricPrioDropped)); d != 0 || prioRing.gaps.Lost() != 0 {
		t.Fatalf("AG_AUDIT_PRIO dropped %d, lost %d", d, prioRing.gaps.Lost())
	}
}

func TestExecEventLoss(t *testing.T) {
	s, _ := openSensor(t, ebpf.CollectionOptions{})
	t.Setenv(cpuEnv, "0")
	runChild(t, fmt.Sprintf("exec-loop:/bin/true|%d", execFlood))
	st, err := s.RingStat()
	if err != nil {
		t.Fatal(err)
	}
	if st.Dropped == 0 {
		t.Fatal("the flood did not overflow AG_EVENTS")
	}

	var mu sync.Mutex
	var gaps []seqgap.Gap
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- s.Read(ctx, func(telemetry.Exec) {}, func(g seqgap.Gap) {
			mu.Lock()
			gaps = append(gaps, g)
			mu.Unlock()
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	// Any exec in the system can hit the full ring, on any CPU: one more exec per CPU shows them all.
	for cpu := range runtime.NumCPU() {
		t.Setenv(cpuEnv, strconv.Itoa(cpu))
		runChild(t, "exec-loop:/bin/true|1")
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if st, err = s.RingStat(); err != nil {
			t.Fatal(err)
		}
		if st.Lost >= st.Dropped {
			break
		}
	}
	mu.Lock()
	defer mu.Unlock()
	t.Logf("AG_EVENTS: dropped %d, lost %d, gaps %+v", st.Dropped, st.Lost, gaps)
	if st.Lost != st.Dropped || !slices.ContainsFunc(gaps, func(g seqgap.Gap) bool { return g.CPU == 0 }) {
		t.Fatalf("lost %d, gaps %+v; want %d with a gap on CPU 0", st.Lost, gaps, st.Dropped)
	}
}

// runChild runs steps in a child of the test binary (no cgroup, no harness).
func runChild(t *testing.T, steps ...string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), stepsEnv+"="+strings.Join(steps, ","))
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("child: %v", err)
	}
}

func metricPerCPU(t *testing.T, m *ebpf.Map, index uint32) []uint64 {
	t.Helper()
	var perCPU []uint64
	if err := m.Lookup(index, &perCPU); err != nil {
		t.Fatal(err)
	}
	return perCPU
}

func sum(vs []uint64) uint64 {
	var n uint64
	for _, v := range vs {
		n += v
	}
	return n
}
