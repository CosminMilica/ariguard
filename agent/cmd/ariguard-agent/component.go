package main

import (
	"context"
	"sync"
)

// component is one part of the agent. Start sets it up, launches its background work and
// returns only a setup error; the work stops when ctx is done.
type component interface {
	Start(ctx context.Context) error
}

// stopper is a component with work to undo on shutdown.
type stopper interface {
	Stop()
}

// runner starts components in order, stops them in reverse and tracks the goroutines the agent
// waits for on shutdown.
type runner struct {
	wg      sync.WaitGroup
	started []component
}

// Go runs f in a goroutine that Wait waits for.
func (r *runner) Go(f func()) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		f()
	}()
}

// Start starts comps in order and stops at the first setup error.
func (r *runner) Start(ctx context.Context, comps ...component) error {
	for _, c := range comps {
		if err := c.Start(ctx); err != nil {
			return err
		}
		r.started = append(r.started, c)
	}
	return nil
}

// Stop calls Stop on every started component that has one, in reverse start order.
func (r *runner) Stop() {
	for i := len(r.started) - 1; i >= 0; i-- {
		if s, ok := r.started[i].(stopper); ok {
			s.Stop()
		}
	}
}

// Wait blocks until every goroutine started with Go has returned.
func (r *runner) Wait() { r.wg.Wait() }
