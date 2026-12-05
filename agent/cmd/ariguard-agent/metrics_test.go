package main

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/CosminMilica/ariguard/agent/internal/metrics"
)

type fakeReader struct{}

func (fakeReader) Read() (metrics.Counters, error) { return metrics.Counters{}, nil }

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestMetricsDisabled(t *testing.T) {
	tracked := 0
	m := &metricsComponent{track: func(func()) { tracked++ }, log: quietLog()}
	if err := m.Start(context.Background()); err != nil || tracked != 0 {
		t.Errorf("err=%v tracked=%d, want nil 0", err, tracked)
	}
}

func TestMetricsServesUntilCancelled(t *testing.T) {
	var r runner
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	m := &metricsComponent{addr: addr, reader: fakeReader{}, track: r.Go, log: quietLog()}
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "metrics endpoint", func() bool {
		resp, err := http.Get("http://" + addr + "/metrics")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	cancel()
	done := make(chan struct{})
	go func() { r.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("metrics server did not stop with ctx")
	}
}

func TestMetricsFailureIsNotFatal(t *testing.T) {
	var r runner
	var logs bytes.Buffer
	m := &metricsComponent{addr: "256.0.0.1:bad", reader: fakeReader{}, track: r.Go, log: slog.New(slog.NewTextHandler(&logs, nil))}
	if err := m.Start(context.Background()); err != nil {
		t.Fatalf("Start returned %v, want nil (M7)", err)
	}
	r.Wait()
	if !strings.Contains(logs.String(), "metrics server") {
		t.Errorf("listen failure not logged: %q", logs.String())
	}
}
