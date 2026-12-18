// Package fsmgc reclaims AG_STATE entries the kernel never deletes (S.4). AG_STATE is a plain hash
// map, so a flood of processes cannot evict an in-progress chain; the agent frees the entries of
// exited processes and of chains whose detection window expired.
package fsmgc

import (
	"errors"
	"log/slog"
	"maps"
	"math"
	"sync"

	"github.com/CosminMilica/ariguard/agent/internal/metrics"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// Why an entry was removed.
const (
	ReasonExited  = "exited"
	ReasonExpired = "expired"
)

// Entry is one AG_STATE key and value.
type Entry struct {
	Key   fsm.FsmKey
	State fsm.FsmState
}

// StateMap is AG_STATE plus the AG_RULES it is evaluated against.
type StateMap interface {
	Entries() ([]Entry, error)
	Rules() ([]fsm.Rule, error)
	// DeleteIfUnchanged deletes e unless the kernel changed it since it was read, and reports
	// whether it did.
	DeleteIfUnchanged(e Entry) (bool, error)
	Capacity() uint32
}

// Reason returns why e can be removed, or "" to keep it. now is CLOCK_MONOTONIC in ns, the clock of
// bpf_ktime_get_ns; alive reports whether a tgid exists, or is nil when that cannot be known.
func Reason(e Entry, rules []fsm.Rule, now uint64, alive func(uint32) bool) string {
	if int(e.Key.Rule) >= len(rules) {
		return ""
	}
	r := rules[e.Key.Rule]
	if r.Scope == fsm.ScopeProcess && alive != nil && e.Key.ID <= math.MaxUint32 && !alive(uint32(e.Key.ID)) {
		return ReasonExited
	}
	if r.WindowNs > 0 && e.State.State < r.TerminalFrom && now-e.State.UpdatedNs > r.WindowNs {
		return ReasonExpired
	}
	return ""
}

func scope(e Entry, rules []fsm.Rule) string {
	if int(e.Key.Rule) < len(rules) && rules[e.Key.Rule].Scope == fsm.ScopeProcess {
		return "process"
	}
	return "cgroup"
}

// Sweeper removes reclaimable entries from M and keeps the occupancy for the metrics.
type Sweeper struct {
	M     StateMap
	Now   func() uint64
	Alive func(uint32) bool // nil: exited processes are not detected (no host PID namespace)
	Log   *slog.Logger      // optional: warns when the map becomes full

	mu      sync.Mutex
	full    bool
	entries map[string]uint64
	swept   map[string]uint64
}

// Sweep makes one pass over M.
func (s *Sweeper) Sweep() error {
	entries, err := s.M.Entries()
	if err != nil {
		return err
	}
	rules, err := s.M.Rules()
	if err != nil {
		return err
	}
	now := s.Now()
	full := uint64(len(entries)) >= uint64(s.M.Capacity())
	live := map[string]uint64{"cgroup": 0, "process": 0}
	swept := map[string]uint64{}
	var errs []error
	for _, e := range entries {
		if reason := Reason(e, rules, now, s.Alive); reason != "" {
			ok, err := s.M.DeleteIfUnchanged(e)
			if err != nil {
				errs = append(errs, err)
			}
			if ok {
				swept[reason]++
				continue
			}
		}
		live[scope(e, rules)]++
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if full && !s.full && s.Log != nil {
		s.Log.Warn("FSM state map full: new chains are not tracked until entries are swept",
			"capacity", s.M.Capacity(), "swept", swept)
	}
	s.full = full
	s.entries = live
	if s.swept == nil {
		s.swept = map[string]uint64{ReasonExited: 0, ReasonExpired: 0}
	}
	for r, n := range swept {
		s.swept[r] += n
	}
	return errors.Join(errs...)
}

// Stats returns the occupancy seen by the last sweep and the entries swept so far.
func (s *Sweeper) Stats() metrics.StateStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return metrics.StateStats{Capacity: s.M.Capacity(), Full: s.full, Entries: maps.Clone(s.entries), Swept: maps.Clone(s.swept)}
}
