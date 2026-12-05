package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/CosminMilica/ariguard/agent/internal/hooks"
	"github.com/CosminMilica/ariguard/agent/internal/learn"
	"github.com/CosminMilica/ariguard/agent/internal/mutes"
	"github.com/CosminMilica/ariguard/agent/internal/podsync"
)

// learnComponent is learn-mode (F11): full-syscall traces from this node's pods, posted to the
// console for novel-chain mining. It attaches the dedicated learn programs, mirrors the opt-in
// pods into AG_LEARN_PODS, and drains the learn ring into per-process traces. Needs a console.
type learnComponent struct {
	enabled bool
	k8s     bool // learn-mode scopes traces by pod, so it needs the Kubernetes integration
	window  time.Duration
	con     *consoleComponent
	pods    podIndex
	gate    podsync.PodSet                                // AG_LEARN_PODS
	attach  func() error                                  // attaches the learn programs
	drain   func(context.Context, *learn.Assembler) error // drains the learn ring into the assembler
	node    string
	track   func(func())
	log     *slog.Logger
	threat  *learn.ThreatSet
}

// Start turns learn-mode on when it is enabled and a console is configured.
func (l *learnComponent) Start(ctx context.Context) error {
	if !l.enabled {
		return nil
	}
	snk := l.con.snk
	if snk == nil {
		l.log.Warn("--learn ignored: needs --sink-url to post traces")
		return nil
	}
	if !l.k8s {
		l.log.Warn("--learn ignored: needs the Kubernetes integration (--k8s=off)")
		return nil
	}
	if err := l.attach(); err != nil {
		return fmt.Errorf("attach learn programs: %w", err)
	}
	l.threat = learn.NewThreatSet(0)
	asm := learn.NewAssembler(learn.Config{Window: l.window}, podMeta{pods: l.pods}, l.threat, l.node, hooks.Name, snk.Traces, l.log)
	// Gate: mirror only pods in the opt-in learn namespaces (polled from the console) into
	// AG_LEARN_PODS, so emit is scoped and off by default (empty set = no emit).
	learnSet := mutes.New()
	go mutes.Poll(ctx, learnSet, muteInterval, snk.LearnNamespaces, l.log)
	l.track(func() {
		podsync.Run(ctx, l.gate, learnCgroups{pods: l.pods, learn: learnSet}, podSyncInterval, l.log)
	})
	l.track(func() { asm.Run(ctx) })
	l.track(func() {
		if err := l.drain(ctx, asm); err != nil {
			l.log.Error("learn drain", "err", err)
		}
	})
	l.log.Info("learn-mode enabled", "window", l.window)
	return nil
}

// markThreat marks a cgroup's trace as part of an attack, or is nil when learn-mode is off.
func (l *learnComponent) markThreat() func(cgroup uint64) {
	if l.threat == nil {
		return nil
	}
	return l.threat.Mark
}

// learnCgroups is a podsync.Source that keeps only the cgroups of pods in an opt-in namespace set,
// so AG_LEARN_PODS (the learn-mode emit gate) holds just those (F11). An empty set yields no cgroups
// (no emit).
type learnCgroups struct {
	pods  podIndex
	learn *mutes.Set
}

func (l learnCgroups) PodCgroups() []uint64 {
	all := l.pods.PodCgroups()
	out := make([]uint64, 0, len(all))
	for _, c := range all {
		if l.learn.Has(l.pods.Lookup(context.Background(), c).Namespace) {
			out = append(out, c)
		}
	}
	return out
}

// podMeta adapts the pod index to learn.Meta: a cgroup -> (namespace, pod) lookup for the source
// field of a learn-mode trace.
type podMeta struct{ pods podIndex }

func (m podMeta) Pod(cgroup uint64) (string, string) {
	info := m.pods.Lookup(context.Background(), cgroup)
	return info.Namespace, info.Pod
}
