package main

import (
	"context"
	"log/slog"

	"github.com/CosminMilica/ariguard/agent/internal/metrics"
)

// metricsComponent serves Prometheus metrics on addr; an empty addr disables it.
type metricsComponent struct {
	addr   string
	reader metrics.Reader
	health *metrics.Health // /healthz and /readyz; nil serves /metrics only
	track  func(func())
	log    *slog.Logger
}

// Start serves metrics until ctx is done.
func (m *metricsComponent) Start(ctx context.Context) error {
	if m.addr == "" {
		return nil
	}
	m.track(func() {
		m.log.Info("serving metrics", "addr", m.addr)
		if err := metrics.Serve(ctx, m.addr, m.reader, m.health); err != nil {
			// A metrics-endpoint failure must not shut down the whole agent (M7): losing
			// observability is not a reason to stop detection/enforcement. Log and carry on;
			// the other workers (and the kernel dataplane) keep running.
			m.log.Error("metrics server", "err", err)
		}
	})
	return nil
}
