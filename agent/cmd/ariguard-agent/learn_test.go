package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/CosminMilica/ariguard/agent/internal/learn"
	"github.com/CosminMilica/ariguard/agent/internal/sink"
)

func TestLearnCgroups(t *testing.T) {
	idx := fakeIndex{1: {Namespace: "dev", Pod: "a"}, 2: {Namespace: "prod", Pod: "b"}, 3: {}}
	if got := (learnCgroups{pods: idx, learn: setOf()}).PodCgroups(); len(got) != 0 {
		t.Errorf("empty opt-in set yields %v, want none", got)
	}
	if got := (learnCgroups{pods: idx, learn: setOf("dev")}).PodCgroups(); !slices.Equal(got, []uint64{1}) {
		t.Errorf("got %v, want [1]", got)
	}
}

func TestLearnOff(t *testing.T) {
	var logs bytes.Buffer
	attached := 0
	attach := func() error { attached++; return nil }
	con := newConsole(config{}, sink.Registration{}, nil, nil, func(func()) {}, quietLog())
	withConsole := newConsole(config{sinkURL: "http://127.0.0.1:1"}, sink.Registration{}, nil, nil, func(func()) {}, quietLog())
	log := slog.New(slog.NewTextHandler(&logs, nil))
	for name, l := range map[string]*learnComponent{
		"disabled":   {k8s: true, con: con, attach: attach, log: quietLog()},
		"no console": {enabled: true, k8s: true, con: con, attach: attach, log: log},
		"k8s off":    {enabled: true, con: withConsole, attach: attach, log: log},
	} {
		if err := l.Start(context.Background()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if l.markThreat() != nil {
			t.Errorf("%s: markThreat set", name)
		}
	}
	if attached != 0 {
		t.Errorf("learn programs attached %d times, want 0", attached)
	}
	for _, want := range []string{"needs --sink-url", "needs the Kubernetes integration"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("missing --learn warning %q: %q", want, logs.String())
		}
	}
}

func TestLearnOn(t *testing.T) {
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/learn-namespaces" {
			_, _ = io.WriteString(w, `["dev"]`)
		}
	}))
	defer console.Close()

	var r runner
	con := newConsole(config{sinkURL: console.URL}, sink.Registration{}, nil, nil, r.Go, quietLog())
	gate := newFakeSet()
	var drained atomic.Bool
	l := &learnComponent{
		enabled: true, k8s: true, con: con, gate: gate, node: "n1", track: r.Go, log: quietLog(),
		pods:   fakeIndex{1: {Namespace: "dev", Pod: "a"}, 2: {Namespace: "prod", Pod: "b"}},
		attach: func() error { return nil },
		drain: func(ctx context.Context, a *learn.Assembler) error {
			drained.Store(a != nil)
			<-ctx.Done()
			return nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := l.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if l.markThreat() == nil {
		t.Error("markThreat not set with learn-mode on")
	}
	waitFor(t, "AG_LEARN_PODS = opt-in pods, drain running", func() bool {
		keys, _ := gate.Keys()
		return slices.Equal(keys, []uint64{1}) && drained.Load()
	})
	cancel()
	r.Wait()
}

func TestLearnAttachFailure(t *testing.T) {
	con := newConsole(config{sinkURL: "http://127.0.0.1:1"}, sink.Registration{}, nil, nil, func(func()) {}, quietLog())
	l := &learnComponent{enabled: true, k8s: true, con: con, attach: func() error { return errors.New("no tracepoint") }, log: quietLog()}
	if err := l.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "attach learn programs") {
		t.Errorf("err = %v, want an attach error", err)
	}
}

var _ podIndex = fakeIndex{}
