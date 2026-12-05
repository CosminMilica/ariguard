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
// (S.1, Trail of Bits "page faults"). Before S.1 this produced no event at all.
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
			if got := transitions(events, name); len(got) != 0 {
				t.Errorf("unreadable path advanced the rule: %v", got)
			}
			if n := unreadable(events, s.hook); n != 1 {
				t.Errorf("unreadable %s records = %d, want 1 (events %+v)", s.hook, n, events)
			}
			if after := h.readFailures(t); after <= before {
				t.Errorf("read-failure metric did not move: %d -> %d", before, after)
			}
		})
	}
}

// transitions returns the states rule reached, ignoring unreadable records.
func transitions(events []audit.Event, rule string) []string {
	var out []string
	for _, e := range events {
		if e.Rule == rule && e.Event != audit.EventUnreadable {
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
