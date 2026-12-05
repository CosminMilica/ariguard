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
	"sync"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/CosminMilica/ariguard/agent/internal/mutes"
	"github.com/CosminMilica/ariguard/agent/internal/podmeta"
	"github.com/CosminMilica/ariguard/agent/internal/responder"
	"github.com/CosminMilica/ariguard/agent/internal/sink"
)

// fakeIndex maps cgroup ids to pods; a zero Info is an unresolved cgroup.
type fakeIndex map[uint64]podmeta.Info

func (f fakeIndex) PodCgroups() []uint64 {
	ids := make([]uint64, 0, len(f))
	for id := range f {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func (f fakeIndex) Lookup(_ context.Context, id uint64) podmeta.Info { return f[id] }

// fakeSet is an in-memory podsync.PodSet.
type fakeSet struct {
	mu  sync.Mutex
	ids map[uint64]bool
}

func newFakeSet() *fakeSet { return &fakeSet{ids: map[uint64]bool{}} }

func (s *fakeSet) Put(id uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ids[id] = true
	return nil
}

func (s *fakeSet) Delete(id uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.ids, id)
	return nil
}

func (s *fakeSet) Keys() ([]uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]uint64, 0, len(s.ids))
	for id := range s.ids {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids, nil
}

func setOf(items ...string) *mutes.Set {
	s := mutes.New()
	s.Replace(items)
	return s
}

func TestMutedCgroups(t *testing.T) {
	idx := fakeIndex{
		1: {Namespace: "app", Pod: "a"},
		2: {Namespace: "app", Pod: "b"},
		3: {Namespace: "honeypot", Pod: "h"},
		4: {}, // unresolved
	}
	for name, tc := range map[string]struct {
		muted, observe *mutes.Set
		want           []uint64
	}{
		"nothing muted keeps unresolved": {muted: setOf(), observe: setOf(), want: []uint64{1, 2, 3, 4}},
		"muted pod, unresolved dropped":  {muted: setOf("app/a"), observe: setOf(), want: []uint64{2, 3}},
		"observe-only namespace":         {muted: setOf(), observe: setOf("honeypot"), want: []uint64{1, 2}},
		"same pod name, other namespace": {muted: setOf("other/a"), observe: setOf(), want: []uint64{1, 2, 3}},
	} {
		t.Run(name, func(t *testing.T) {
			got := mutedCgroups{pods: idx, muted: tc.muted, observe: tc.observe}.PodCgroups()
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// syncBuffer is a log sink that background goroutines and the test can share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func noAPI(string) (kubernetes.Interface, error) { return nil, errors.New("no cluster") }

func TestPodsWithoutKubernetes(t *testing.T) {
	var logs syncBuffer
	var r runner
	gate := newFakeSet()
	con := newConsole(config{}, sink.Registration{}, nil, nil, r.Go, quietLog())
	p := newPods(config{isolate: responder.ModeOn}, "n1", con, gate, noAPI, r.Go, slog.New(slog.NewTextHandler(&logs, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if p.reactor != nil {
		t.Error("responder enabled without a Kubernetes API")
	}
	if !strings.Contains(logs.String(), "no Kubernetes API") {
		t.Errorf("missing API warning: %q", logs.String())
	}
	cancel()
	r.Wait()
}

func TestPodsIsolationAndPodIPReport(t *testing.T) {
	var podIPs atomic.Int32
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/pods":
			podIPs.Add(1)
		case "/api/v1/mutes", "/api/v1/observe-namespaces":
			_, _ = io.WriteString(w, "[]")
		}
	}))
	defer console.Close()
	client := fake.NewSimpleClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "app"},
		Spec:       corev1.PodSpec{NodeName: "n1"},
		Status:     corev1.PodStatus{PodIP: "10.0.0.5"},
	})

	var logs syncBuffer
	var r runner
	log := slog.New(slog.NewTextHandler(&logs, nil))
	con := newConsole(config{sinkURL: console.URL}, sink.Registration{}, nil, nil, r.Go, quietLog())
	p := newPods(config{isolate: responder.ModeDryRun}, "n1", con, newFakeSet(),
		func(string) (kubernetes.Interface, error) { return client, nil }, r.Go, log)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); r.Wait() }()
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if p.reactor == nil || !strings.Contains(logs.String(), "autonomous workload isolation enabled") {
		t.Fatalf("responder not enabled with an API and --isolate=dryrun: %q", logs.String())
	}
	waitFor(t, "pod-IP report", func() bool { return podIPs.Load() > 0 })
}

func TestPodsGateFollowsIndex(t *testing.T) {
	var r runner
	gate := newFakeSet()
	con := newConsole(config{}, sink.Registration{}, nil, nil, r.Go, quietLog())
	p := newPods(config{}, "", con, gate, noAPI, r.Go, quietLog())
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); r.Wait() }()
	_ = gate.Put(99) // stale entry from a previous run
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "AG_PODS sync", func() bool {
		keys, _ := gate.Keys()
		return !slices.Contains(keys, 99)
	})
}

func TestPodsK8sOff(t *testing.T) {
	var logs syncBuffer
	tracked := 0
	gate := newFakeSet()
	_ = gate.Put(7)
	con := newConsole(config{sinkURL: "http://127.0.0.1:1"}, sink.Registration{}, nil, nil, func(func()) {}, quietLog())
	called := false
	p := newPods(config{k8s: k8sOff, isolate: responder.ModeOn}, "n1", con, gate,
		func(string) (kubernetes.Interface, error) { called = true; return fake.NewSimpleClientset(), nil },
		func(func()) { tracked++ }, slog.New(slog.NewTextHandler(&logs, nil)))
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	keys, _ := gate.Keys()
	if called || p.client != nil || p.reactor != nil || tracked != 0 || !slices.Equal(keys, []uint64{7}) {
		t.Errorf("k8s off: client called=%v client=%v reactor=%v tracked=%d gate=%v", called, p.client, p.reactor, tracked, keys)
	}
	if p.resolver == nil || p.enabled {
		t.Error("k8s off must keep a resolver (cgroup walk) and report disabled")
	}
	if !strings.Contains(logs.String(), "Kubernetes integration off") {
		t.Errorf("missing k8s-off log: %q", logs.String())
	}
}
