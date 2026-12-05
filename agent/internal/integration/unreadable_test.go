//go:build integration && linux

package integration

import (
	"slices"
	"testing"

	"github.com/CosminMilica/ariguard/agent/internal/audit"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// TestUnreadablePath drives the escape rule's first step with the runtime-socket path in a page
// that is not faulted in yet: the eBPF read fails while the syscall itself reads the real path
// (S.1, Trail of Bits "page faults"). Before S.1 this produced no event at all. The invariant is
// that the step is never silently missed: it either matches or is audited as unreadable.
func TestUnreadablePath(t *testing.T) {
	h := setup(t)
	name := escape.meta.Name
	for _, s := range []struct{ normal, unfaulted, hook string }{
		{"socket", "openat-unfaulted:" + runtimeSocket, "openat"},
		{"connect", "connect-unfaulted:" + runtimeSocket, "connect"},
	} {
		t.Run(s.hook, func(t *testing.T) {
			if got := transitions(h.run(t, s.normal), name); !slices.Equal(got, []string{"suspicious"}) {
				t.Fatalf("readable path: states = %v, want [suspicious]", got)
			}
			before := h.readFailures(t)
			events := h.run(t, s.unfaulted)
			got, n := transitions(events, name), unreadable(events, s.hook)
			switch {
			case n == 1 && len(got) == 0:
				if after := h.readFailures(t); after <= before {
					t.Errorf("read-failure metric did not move: %d -> %d", before, after)
				}
			case n == 0 && slices.Equal(got, []string{"suspicious"}):
				// Some kernels (seen on 7.0) fault the string argument in before the programs run,
				// so the read succeeds and the rule matches: no evasion to audit.
				t.Logf("argument was readable on this kernel; the rule matched")
			case n == 1 && slices.Equal(got, []string{"suspicious"}):
				// S.2: the LSM re-check read the kernel's copy and caught the rule up.
				t.Logf("unreadable at sys_enter, matched on the kernel's copy (S.2)")
			default:
				t.Errorf("step neither matched nor audited as unreadable: states %v, unreadable %d (events %+v)", got, n, events)
			}
		})
	}
}

// transitions returns the states rule reached, ignoring unreadable and toctou_mismatch records.
func transitions(events []audit.Event, rule string) []string {
	var out []string
	for _, e := range events {
		if e.Rule == rule && e.Event != audit.EventUnreadable && e.Action != "toctou_mismatch" {
			out = append(out, e.To)
		}
	}
	return out
}

func unreadable(events []audit.Event, hook string) int {
	n := 0
	for _, e := range events {
		if e.Hook == hook && e.Event == audit.EventUnreadable && e.Rule == "" {
			n++
		}
	}
	return n
}

// readFailures sums the per-CPU read-failure counter.
func (h *harness) readFailures(t *testing.T) uint64 {
	t.Helper()
	var perCPU []uint64
	if err := h.obj.Maps.Metrics.Lookup(fsm.MetricReadFailed, &perCPU); err != nil {
		t.Fatal(err)
	}
	var sum uint64
	for _, v := range perCPU {
		sum += v
	}
	return sum
}
