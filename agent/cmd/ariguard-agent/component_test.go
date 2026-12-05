package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type fakeComponent struct {
	name    string
	err     error
	started *[]string
}

func (f fakeComponent) Start(context.Context) error {
	*f.started = append(*f.started, f.name)
	return f.err
}

func TestRunnerStartsInOrderAndStopsAtFirstError(t *testing.T) {
	var started []string
	boom := errors.New("boom")
	var r runner
	err := r.Start(context.Background(),
		fakeComponent{name: "a", started: &started},
		fakeComponent{name: "b", err: boom, started: &started},
		fakeComponent{name: "c", started: &started},
	)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
	if got := len(started); got != 2 || started[0] != "a" || started[1] != "b" {
		t.Errorf("started %v, want [a b]", started)
	}
}

func TestRunnerWaitWaitsForGoroutines(t *testing.T) {
	var r runner
	var done atomic.Int32
	release := make(chan struct{})
	for range 3 {
		r.Go(func() {
			<-release
			done.Add(1)
		})
	}
	waited := make(chan struct{})
	go func() {
		r.Wait()
		close(waited)
	}()
	select {
	case <-waited:
		t.Fatal("Wait returned before the goroutines finished")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-waited:
	case <-time.After(time.Second):
		t.Fatal("Wait did not return")
	}
	if done.Load() != 3 {
		t.Errorf("done = %d, want 3", done.Load())
	}
}

type stoppingComponent struct {
	name    string
	stopped *[]string
}

func (s stoppingComponent) Start(context.Context) error { return nil }
func (s stoppingComponent) Stop()                       { *s.stopped = append(*s.stopped, s.name) }

func TestRunnerStopsInReverse(t *testing.T) {
	var stopped, started []string
	var r runner
	if err := r.Start(context.Background(),
		stoppingComponent{name: "a", stopped: &stopped},
		fakeComponent{name: "no-stop", started: &started},
		stoppingComponent{name: "b", stopped: &stopped},
	); err != nil {
		t.Fatal(err)
	}
	r.Stop()
	if len(stopped) != 2 || stopped[0] != "b" || stopped[1] != "a" {
		t.Errorf("stopped %v, want [b a]", stopped)
	}
}
