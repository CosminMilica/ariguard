//go:build integration && linux

package integration

import (
	"fmt"
	"testing"
	"time"

	"github.com/CosminMilica/ariguard/agent/internal/fsmgc"
	"github.com/CosminMilica/ariguard/agent/internal/fsmgc/statemap"
	"github.com/CosminMilica/ariguard/agent/internal/loader"
)

// floodCapacity shrinks AG_STATE so the flood stays fast. With the LRU map of before S.4, a flood
// of 4x the capacity evicted the chain on every kernel tested (at the default 16,384, 65,536
// processes in about 13 s).
const floodCapacity = 1024

// TestStateFlood starts the container-escape chain, floods AG_STATE with 8x its capacity of
// short-lived processes that each advance the process-scoped fileless rule, then finishes the
// chain (S.4, Trail of Bits "event overload"). The chain is read from the map, not the audit
// ring, which the flood overflows.
func TestStateFlood(t *testing.T) {
	obj := loadObject(t, loader.WithStateCapacity(floodCapacity))
	h := newHarness(t, obj, testBundle(2*time.Minute))
	m := statemap.Map{State: obj.Maps.State, RuleMap: obj.Maps.Rules}

	h.run(t, "socket", fmt.Sprintf("memfd-flood:%d", 8*floodCapacity), "setns", "mount", "execve")

	escapeStates, process := scan(t, m)
	if len(escapeStates) != 1 || escapeStates[0] != uint32(len(escape.meta.States)-1) {
		t.Fatalf("escape chain after the flood: states %v, want [%d] (compromised)", escapeStates, len(escape.meta.States)-1)
	}

	s := &fsmgc.Sweeper{M: m, Now: statemap.Now, Alive: statemap.Alive}
	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	st := s.Stats()
	if !st.Full {
		t.Errorf("sweep after the flood did not report a full map: %+v", st)
	}
	if left, _ := scan(t, m); st.Swept[fsmgc.ReasonExited] < uint64(process) || st.Entries["process"] != 0 || len(left) != 1 {
		t.Errorf("sweep: swept %v, entries %v, escape %v; want every exited flood process swept and the chain kept", st.Swept, st.Entries, left)
	}
	if got := states(h.run(t, "memfd", "execve"), fileless.meta.Name); len(got) == 0 {
		t.Errorf("no fileless chain tracked after the sweep freed the map")
	}
}

// scan returns the states of the escape entries and the number of process-scoped entries.
func scan(t *testing.T, m statemap.Map) (escapeStates []uint32, process int) {
	t.Helper()
	entries, err := m.Entries()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		switch e.Key.Rule {
		case ruleEscape:
			escapeStates = append(escapeStates, e.State.State)
		case ruleFileless:
			process++
		}
	}
	return escapeStates, process
}
