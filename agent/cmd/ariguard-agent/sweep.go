package main

import (
	"context"
	"log/slog"
	"time"
)

// sweepInterval is how often the agent reclaims FSM state entries (S.4).
const sweepInterval = 5 * time.Second

// sweepComponent periodically removes the AG_STATE entries of exited processes and expired chains.
type sweepComponent struct {
	sweeper interface{ Sweep() error }
	every   time.Duration
	track   func(func())
	log     *slog.Logger
}

// Start sweeps once, then every m.every until ctx is done.
func (m *sweepComponent) Start(ctx context.Context) error {
	m.track(func() {
		t := time.NewTicker(m.every)
		defer t.Stop()
		for {
			if err := m.sweeper.Sweep(); err != nil {
				m.log.Warn("sweep FSM state", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
	return nil
}
