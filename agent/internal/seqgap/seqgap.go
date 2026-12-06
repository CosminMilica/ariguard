// Package seqgap finds records missing from a kernel ring buffer (S.3). The kernel numbers every
// record per CPU before it reserves ring space, so each dropped record leaves one gap in that CPU's
// sequence. Records of one CPU can arrive slightly out of order (a preempted program), so a gap is
// declared lost only once the sequence has moved Window records past it or after MaxAge.
package seqgap

import (
	"sync/atomic"
	"time"
)

// EventLost is the Event value of a Gap line.
const EventLost = "events_lost"

// Ring names, as in the ring label of the loss metrics.
const (
	RingAudit    = "audit"    // AG_AUDIT
	RingPriority = "priority" // AG_AUDIT_PRIO
	RingExec     = "exec"     // AG_EVENTS
)

const (
	// Window is how far the sequence may run ahead of a gap before it is declared lost.
	Window = 64
	// MaxAge is how long a gap may stay open before it is declared lost.
	MaxAge = time.Second
)

// Gap is one run of records missing from a CPU's sequence, written as a JSON line next to the
// records. TsNs is the timestamp of the first record after the gap, AfterTsNs of the last one
// before it (0 when the gap starts the sequence).
type Gap struct {
	Event     string `json:"event"`
	TsNs      uint64 `json:"ts_ns"`
	Ring      string `json:"ring"`
	CPU       uint32 `json:"cpu"`
	FirstSeq  uint64 `json:"first_seq"`
	Lost      uint64 `json:"lost"`
	AfterTsNs uint64 `json:"after_ts_ns,omitempty"`
}

// Tracker follows the per-CPU sequences of one ring. Observe and Flush must be called from one
// goroutine; Lost and Late are safe to read concurrently.
type Tracker struct {
	ring string
	cpus map[uint32]*cpuSeq
	lost atomic.Uint64
	late atomic.Uint64
}

type cpuSeq struct {
	next   uint64            // next sequence number expected in order
	lastTs uint64            // timestamp of record next-1
	ahead  map[uint64]uint64 // received out of order: seq -> ts, all > next
	max    uint64            // highest seq in ahead
	since  time.Time         // when the open gap at next was first seen
}

// New returns a Tracker for the named ring.
func New(ring string) *Tracker {
	return &Tracker{ring: ring, cpus: map[uint32]*cpuSeq{}}
}

// Lost returns the number of records declared lost so far; 0 for a nil Tracker.
func (t *Tracker) Lost() uint64 {
	if t == nil {
		return 0
	}
	return t.lost.Load()
}

// Late returns the number of records that arrived after their gap was declared lost.
func (t *Tracker) Late() uint64 {
	if t == nil {
		return 0
	}
	return t.late.Load()
}

// Observe records seq from cpu and returns the gaps it lets the tracker declare.
func (t *Tracker) Observe(cpu uint32, seq, ts uint64, now time.Time) []Gap {
	s := t.cpus[cpu]
	if s == nil {
		s = &cpuSeq{ahead: map[uint64]uint64{}}
		t.cpus[cpu] = s
	}
	switch {
	case seq < s.next:
		t.late.Add(1)
		return nil
	case seq == s.next:
		s.next, s.lastTs = seq+1, ts
		s.drain()
	default:
		if len(s.ahead) == 0 {
			s.since = now
		}
		s.ahead[seq] = ts
		s.max = max(s.max, seq)
	}
	return t.declare(cpu, s, now)
}

// Flush declares the gaps that stayed open for MaxAge; call it when the ring is idle.
func (t *Tracker) Flush(now time.Time) []Gap {
	var gaps []Gap
	for cpu, s := range t.cpus {
		gaps = append(gaps, t.declare(cpu, s, now)...)
	}
	return gaps
}

func (t *Tracker) declare(cpu uint32, s *cpuSeq, now time.Time) []Gap {
	var gaps []Gap
	for len(s.ahead) > 0 && (s.max-s.next >= Window || now.Sub(s.since) >= MaxAge) {
		end := s.max
		for seq := range s.ahead {
			end = min(end, seq)
		}
		g := Gap{
			Event: EventLost, TsNs: s.ahead[end], Ring: t.ring, CPU: cpu,
			FirstSeq: s.next, Lost: end - s.next, AfterTsNs: s.lastTs,
		}
		t.lost.Add(g.Lost)
		gaps = append(gaps, g)
		s.next = end
		s.drain()
		s.since = now
	}
	return gaps
}

// drain moves next past the records already received out of order.
func (s *cpuSeq) drain() {
	for {
		ts, ok := s.ahead[s.next]
		if !ok {
			return
		}
		delete(s.ahead, s.next)
		s.next, s.lastTs = s.next+1, ts
	}
}
