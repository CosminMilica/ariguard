package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CosminMilica/ariguard/agent/internal/sink"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestConsoleDisabled(t *testing.T) {
	tracked := 0
	c := newConsole(config{}, sink.Registration{}, nil, nil, func(func()) { tracked++ }, quietLog())
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if c.snk != nil || tracked != 0 || c.writer(&out) != io.Writer(&out) {
		t.Errorf("disabled console: snk=%v tracked=%d, writer wrapped", c.snk, tracked)
	}
	if !c.muted.Empty() || !c.observe.Empty() {
		t.Error("disabled console has mutes")
	}
}

func TestConsoleStart(t *testing.T) {
	var registered atomic.Int32
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/register":
			if r.Header.Get("Authorization") == "Bearer tok" {
				registered.Add(1)
			}
		case "/api/v1/mutes":
			_, _ = io.WriteString(w, `["ns/muted-pod"]`)
		case "/api/v1/observe-namespaces":
			_, _ = io.WriteString(w, `["honeypot"]`)
		}
	}))
	defer console.Close()

	var r runner
	c := newConsole(config{sinkURL: console.URL, authToken: "tok"}, sink.Registration{Node: "n1"}, nil, nil, r.Go, quietLog())
	ctx, cancel := context.WithCancel(context.Background())
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if registered.Load() != 1 {
		t.Errorf("registered %d times with the token, want 1", registered.Load())
	}
	waitFor(t, "mute and observe lists", func() bool {
		return c.muted.Has("ns/muted-pod") && c.observe.Has("honeypot")
	})
	var out bytes.Buffer
	w := c.writer(&out)
	_, _ = w.Write([]byte("{}\n"))
	if w == io.Writer(&out) || out.String() != "{}\n" {
		t.Errorf("writer must tee into the console and keep the audit output (got %q)", out.String())
	}
	cancel()
	done := make(chan struct{})
	go func() { r.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("console push did not stop with ctx")
	}
}
