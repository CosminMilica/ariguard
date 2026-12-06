package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type countingSweeper struct{ n atomic.Int32 }

func (c *countingSweeper) Sweep() error {
	c.n.Add(1)
	return errors.New("map busy")
}

func TestSweepRunsUntilCancelled(t *testing.T) {
	var r runner
	s := &countingSweeper{}
	ctx, cancel := context.WithCancel(context.Background())
	if err := r.Start(ctx, &sweepComponent{sweeper: s, every: time.Millisecond, track: r.Go, log: quietLog()}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for s.n.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	r.Wait()
	if s.n.Load() < 3 {
		t.Fatalf("swept %d times, want a sweep per tick despite errors", s.n.Load())
	}
}
