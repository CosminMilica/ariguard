//go:build linux

package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/CosminMilica/ariguard/agent/internal/metrics"
	"github.com/CosminMilica/ariguard/agent/internal/telemetry/sensor"
)

// telemetryComponent loads the ev_* telemetry object next to the FSM and streams its events to
// stdout (E0.3, experimental). It never fails the agent: a kernel without the needed BTF members
// only loses telemetry. An empty path disables it.
type telemetryComponent struct {
	path string
	log  *slog.Logger
	s    *sensor.Sensor
}

func (t *telemetryComponent) Start(ctx context.Context) error {
	if t.path == "" {
		return nil
	}
	s, err := sensor.Load(t.path)
	if err != nil {
		t.log.Warn("telemetry disabled", "object", t.path, "err", err)
		return nil
	}
	t.log.Info("telemetry streaming", "object", t.path, "out", "stdout")
	t.s = s
	go func() {
		defer func() { _ = s.Close() }()
		if err := s.Stream(ctx, os.Stdout, t.log); err != nil {
			t.log.Warn("telemetry stopped", "err", err)
		}
	}()
	return nil
}

// rings returns the exec ring's loss reader when telemetry is running (S.3).
func (t *telemetryComponent) rings() []metrics.RingReader {
	if t.s == nil {
		return nil
	}
	return []metrics.RingReader{t.s}
}
