package metrics

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHealth(t *testing.T) {
	now := time.Unix(1000, 0)
	h := &Health{now: func() time.Time { return now }}
	if h.Live() == nil || h.Ready() == nil {
		t.Fatal("healthy before the drain started")
	}
	h.Beat()
	if err := h.Live(); err != nil {
		t.Fatalf("live after a beat: %v", err)
	}
	if err := h.Ready(); err == nil || !strings.Contains(err.Error(), "attached") {
		t.Fatalf("ready without programs: %v", err)
	}
	h.SetAttached(16)
	if err := h.Ready(); err != nil {
		t.Fatalf("ready: %v", err)
	}
	now = now.Add(DrainStale + time.Second)
	if h.Live() == nil || h.Ready() == nil {
		t.Fatal("healthy with a stale drain")
	}
}

func TestServeProbes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := NewHealth()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, ln, fakeReader{}, h) }()
	get := func(path string) (int, string) {
		resp, err := http.Get("http://" + ln.Addr().String() + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	if code, body := get("/healthz"); code != http.StatusServiceUnavailable || !strings.Contains(body, "not started") {
		t.Errorf("/healthz before start = %d %q", code, body)
	}
	h.Beat()
	if code, _ := get("/healthz"); code != http.StatusOK {
		t.Errorf("/healthz = %d", code)
	}
	if code, _ := get("/readyz"); code != http.StatusServiceUnavailable {
		t.Errorf("/readyz without programs = %d", code)
	}
	h.SetAttached(1)
	if code, _ := get("/readyz"); code != http.StatusOK {
		t.Errorf("/readyz = %d", code)
	}
	cancel()
	if err := <-errc; err != nil {
		t.Fatalf("serve: %v", err)
	}
}
