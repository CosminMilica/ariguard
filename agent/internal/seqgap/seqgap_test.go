package seqgap

import (
	"reflect"
	"testing"
	"time"
)

var t0 = time.Unix(1000, 0)

func observe(tr *Tracker, cpu uint32, now time.Time, seqs ...uint64) []Gap {
	var gaps []Gap
	for _, s := range seqs {
		gaps = append(gaps, tr.Observe(cpu, s, 100+s, now)...)
	}
	return gaps
}

func seqs(from, to uint64) []uint64 {
	var out []uint64
	for s := from; s < to; s++ {
		out = append(out, s)
	}
	return out
}

func TestInOrder(t *testing.T) {
	tr := New("audit")
	if gaps := observe(tr, 0, t0, seqs(0, 500)...); len(gaps) != 0 || tr.Lost() != 0 {
		t.Fatalf("gaps %v lost %d", gaps, tr.Lost())
	}
	if gaps := tr.Flush(t0.Add(time.Hour)); len(gaps) != 0 {
		t.Fatalf("flush: %v", gaps)
	}
}

func TestGapDeclaredAfterWindow(t *testing.T) {
	tr := New("audit")
	observe(tr, 2, t0, 0, 1, 2)
	// 3..9 dropped; the gap stays open until the sequence is Window past it.
	if gaps := observe(tr, 2, t0, seqs(10, 3+Window)...); len(gaps) != 0 {
		t.Fatalf("declared early: %v", gaps)
	}
	gaps := observe(tr, 2, t0, 3+Window)
	want := []Gap{{Event: EventLost, TsNs: 110, Ring: "audit", CPU: 2, FirstSeq: 3, Lost: 7, AfterTsNs: 102}}
	if !reflect.DeepEqual(gaps, want) {
		t.Fatalf("gaps = %+v, want %+v", gaps, want)
	}
	if tr.Lost() != 7 {
		t.Fatalf("lost = %d", tr.Lost())
	}
}

func TestReorderWithinWindowIsNotLoss(t *testing.T) {
	tr := New("audit")
	gaps := observe(tr, 0, t0, 0, 2, 3, 1, 5, 4, 6)
	gaps = append(gaps, tr.Flush(t0.Add(time.Hour))...)
	if len(gaps) != 0 || tr.Lost() != 0 || tr.Late() != 0 {
		t.Fatalf("gaps %v lost %d late %d", gaps, tr.Lost(), tr.Late())
	}
}

func TestFlushDeclaresOldGap(t *testing.T) {
	tr := New("priority")
	observe(tr, 1, t0, 0, 4)
	if gaps := tr.Flush(t0.Add(MaxAge / 2)); len(gaps) != 0 {
		t.Fatalf("declared before MaxAge: %v", gaps)
	}
	gaps := tr.Flush(t0.Add(MaxAge))
	if len(gaps) != 1 || gaps[0].FirstSeq != 1 || gaps[0].Lost != 3 || gaps[0].Ring != "priority" {
		t.Fatalf("gaps = %+v", gaps)
	}
	// 2 arrives after its gap was declared: counted late, not lost again.
	if gaps := observe(tr, 1, t0.Add(MaxAge), 2, 5); len(gaps) != 0 || tr.Late() != 1 || tr.Lost() != 3 {
		t.Fatalf("gaps %v late %d lost %d", gaps, tr.Late(), tr.Lost())
	}
}

func TestLossBeforeFirstRecord(t *testing.T) {
	tr := New("audit")
	gaps := observe(tr, 0, t0, 1000)
	if len(gaps) != 1 || gaps[0].FirstSeq != 0 || gaps[0].Lost != 1000 || gaps[0].AfterTsNs != 0 {
		t.Fatalf("gaps = %+v", gaps)
	}
}

func TestSeveralGapsAtOnce(t *testing.T) {
	tr := New("audit")
	observe(tr, 0, t0, 0, 5, 9)
	gaps := tr.Flush(t0.Add(MaxAge))
	gaps = append(gaps, tr.Flush(t0.Add(2*MaxAge))...)
	if len(gaps) != 2 || gaps[0].Lost != 4 || gaps[1].FirstSeq != 6 || gaps[1].Lost != 3 || tr.Lost() != 7 {
		t.Fatalf("gaps = %+v lost %d", gaps, tr.Lost())
	}
}

func TestCPUsAreIndependent(t *testing.T) {
	tr := New("audit")
	observe(tr, 0, t0, 0, 1, 2)
	observe(tr, 1, t0, 0, 1)
	if gaps := observe(tr, 1, t0, 2); len(gaps) != 0 {
		t.Fatalf("cpu 1: %v", gaps)
	}
	if gaps := observe(tr, 0, t0, 100); len(gaps) != 1 || gaps[0].CPU != 0 || gaps[0].Lost != 97 {
		t.Fatalf("cpu 0: %+v", gaps)
	}
}

func TestNilTracker(t *testing.T) {
	var tr *Tracker
	if tr.Lost() != 0 || tr.Late() != 0 {
		t.Fatal("nil tracker")
	}
}
