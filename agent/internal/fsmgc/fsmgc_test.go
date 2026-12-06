package fsmgc

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/CosminMilica/ariguard/pkg/fsm"
)

const (
	ruleCgroup  = 0
	ruleProcess = 1
	window      = 10
)

var rules = []fsm.Rule{
	{NumStates: 5, Scope: fsm.ScopeCgroup, TerminalFrom: 4, WindowNs: window},
	{NumStates: 3, Scope: fsm.ScopeProcess, TerminalFrom: 2, WindowNs: window},
	{NumStates: 2, Scope: fsm.ScopeProcess, TerminalFrom: 1},
}

func entry(id uint64, rule, state uint32, updated uint64) Entry {
	return Entry{Key: fsm.FsmKey{ID: id, Rule: rule}, State: fsm.FsmState{State: state, UpdatedNs: updated}}
}

func alive(ids ...uint32) func(uint32) bool {
	return func(id uint32) bool {
		for _, a := range ids {
			if a == id {
				return true
			}
		}
		return false
	}
}

func TestReason(t *testing.T) {
	const now = 100
	for _, c := range []struct {
		name  string
		e     Entry
		alive func(uint32) bool
		want  string
	}{
		{"process alive in window", entry(7, ruleProcess, 1, 95), alive(7), ""},
		{"process exited", entry(7, ruleProcess, 1, 95), alive(), ReasonExited},
		{"process exited, pid namespace unknown", entry(7, ruleProcess, 1, 95), nil, ""},
		{"process alive, window expired", entry(7, ruleProcess, 1, 50), alive(7), ReasonExpired},
		{"process terminal never expires", entry(7, ruleProcess, 2, 50), alive(7), ""},
		{"cgroup in window", entry(99, ruleCgroup, 2, 95), alive(), ""},
		{"cgroup window expired", entry(99, ruleCgroup, 2, 50), alive(), ReasonExpired},
		{"cgroup terminal never expires", entry(99, ruleCgroup, 4, 0), alive(), ""},
		{"no window", entry(7, 2, 0, 0), alive(7), ""},
		{"rule outside the table", entry(7, 9, 1, 0), alive(), ""},
	} {
		if got := Reason(c.e, rules, now, c.alive); got != c.want {
			t.Errorf("%s: Reason = %q, want %q", c.name, got, c.want)
		}
	}
}

type fakeMap struct {
	entries []Entry
	changed map[fsm.FsmKey]bool // the kernel updated it after Entries
	deleted []fsm.FsmKey
	err     error
	delErr  error
	cap     uint32
}

func (f *fakeMap) Entries() ([]Entry, error)  { return f.entries, f.err }
func (f *fakeMap) Rules() ([]fsm.Rule, error) { return rules, nil }
func (f *fakeMap) Capacity() uint32 {
	if f.cap == 0 {
		return 64
	}
	return f.cap
}
func (f *fakeMap) DeleteIfUnchanged(e Entry) (bool, error) {
	if f.delErr != nil {
		return false, f.delErr
	}
	if f.changed[e.Key] {
		return false, nil
	}
	f.deleted = append(f.deleted, e.Key)
	return true, nil
}

func TestSweep(t *testing.T) {
	raced := entry(8, ruleProcess, 1, 95)
	m := &fakeMap{
		entries: []Entry{
			entry(7, ruleProcess, 1, 95), // alive, kept
			raced,                        // exited, but the kernel moved it: kept
			entry(9, ruleProcess, 1, 95), // exited
			entry(99, ruleCgroup, 2, 50), // expired
			entry(98, ruleCgroup, 4, 0),  // terminal, kept
		},
		changed: map[fsm.FsmKey]bool{raced.Key: true},
	}
	s := &Sweeper{M: m, Now: func() uint64 { return 100 }, Alive: alive(7)}
	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	st := s.Stats()
	if st.Capacity != 64 || st.Entries["process"] != 2 || st.Entries["cgroup"] != 1 {
		t.Errorf("entries = %v capacity %d, want process 2 cgroup 1 capacity 64", st.Entries, st.Capacity)
	}
	if st.Swept[ReasonExited] != 1 || st.Swept[ReasonExpired] != 1 || len(m.deleted) != 2 {
		t.Errorf("swept = %v deleted %v, want exited 1 expired 1", st.Swept, m.deleted)
	}

	m.entries = []Entry{entry(10, ruleProcess, 1, 95)}
	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.Swept[ReasonExited] != 2 || st.Entries["process"] != 0 {
		t.Errorf("second sweep: swept %v entries %v, want exited 2 (cumulative) and no process entry", st.Swept, st.Entries)
	}
}

func TestSweepErrors(t *testing.T) {
	boom := errors.New("boom")
	s := &Sweeper{M: &fakeMap{err: boom}, Now: func() uint64 { return 0 }}
	if err := s.Sweep(); !errors.Is(err, boom) {
		t.Errorf("Sweep = %v, want %v", err, boom)
	}
	m := &fakeMap{entries: []Entry{entry(9, ruleProcess, 1, 95)}, delErr: boom}
	s = &Sweeper{M: m, Now: func() uint64 { return 100 }, Alive: alive()}
	if err := s.Sweep(); !errors.Is(err, boom) {
		t.Errorf("Sweep = %v, want the delete error", err)
	}
	if st := s.Stats(); st.Entries["process"] != 1 {
		t.Errorf("an entry that failed to delete is still live: %v", st.Entries)
	}
}

func TestSweepFull(t *testing.T) {
	var logs bytes.Buffer
	m := &fakeMap{cap: 2, entries: []Entry{entry(7, ruleProcess, 1, 95), entry(9, ruleProcess, 1, 95)}}
	s := &Sweeper{M: m, Now: func() uint64 { return 100 }, Alive: alive(7), Log: slog.New(slog.NewTextHandler(&logs, nil))}
	for range 2 {
		if err := s.Sweep(); err != nil {
			t.Fatal(err)
		}
	}
	if !s.Stats().Full || strings.Count(logs.String(), "state map full") != 1 {
		t.Errorf("full = %v, logs %q; want full and one warning while it stays full", s.Stats().Full, logs.String())
	}
	m.entries = m.entries[:1]
	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if s.Stats().Full {
		t.Error("still full with one entry of two")
	}
}
