package main

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/CosminMilica/ariguard/agent/internal/mutes"
	"github.com/CosminMilica/ariguard/agent/internal/podmeta"
	"github.com/CosminMilica/ariguard/agent/internal/podsync"
	"github.com/CosminMilica/ariguard/agent/internal/responder"
	"github.com/CosminMilica/ariguard/agent/internal/sink"
)

const podSyncInterval = 2 * time.Second

// podIPInterval is how often the agent re-sends its local pod IPs to the console without a change.
const podIPInterval = 30 * time.Second

// podIndex lists the node's pod cgroups and resolves a cgroup to its pod.
type podIndex interface {
	PodCgroups() []uint64
	Lookup(ctx context.Context, cgroupID uint64) podmeta.Info
}

// podsComponent is the Kubernetes side of the agent: pod identity for audit lines, the kill-gate
// (AG_PODS), autonomous isolation and the console's pod-IP inventory. Without a reachable API it
// keeps the cgroup-only fallback: no pod names and no isolation.
type podsComponent struct {
	enabled  bool // false with --k8s=off
	client   kubernetes.Interface
	resolver *podmeta.Resolver
	reactor  *responder.Responder // nil unless --isolate and a Kubernetes API

	isolate         responder.Mode
	isolateFallback responder.Fallback
	protectedNS     string
	gate            podsync.PodSet // AG_PODS
	con             *consoleComponent
	node            string
	track           func(func())
	log             *slog.Logger
}

// newPods connects to the Kubernetes API (cfg.kubeconfig, else in-cluster) and builds the pod
// resolver; gate is AG_PODS.
func newPods(cfg config, node string, con *consoleComponent, gate podsync.PodSet, newClient func(string) (kubernetes.Interface, error), track func(func()), log *slog.Logger) *podsComponent {
	enabled := cfg.k8s != k8sOff
	var client kubernetes.Interface
	if enabled {
		var err error
		if client, err = newClient(cfg.kubeconfig); err != nil {
			log.Warn("no Kubernetes API, audit lines carry no pod names", "err", err)
		}
	} else {
		log.Info("Kubernetes integration off: no pod names, kill-gate, isolation or learn-mode")
	}
	return &podsComponent{
		enabled: enabled, client: client, resolver: podmeta.New(podmeta.DefaultCgroupRoot, client, node, log),
		isolate: cfg.isolate, isolateFallback: cfg.isolateFallback, protectedNS: cfg.protectedNS,
		gate: gate, con: con, node: node, track: track, log: log,
	}
}

// Start runs the pod informer, the pod-IP report, the responder and the AG_PODS sync; with
// Kubernetes off it does nothing.
func (p *podsComponent) Start(ctx context.Context) error {
	if !p.enabled {
		return nil
	}
	p.resolver.Start(ctx)
	snk := p.con.snk
	if snk != nil && p.client != nil && p.node != "" {
		go reportPodIPs(ctx, p.resolver, snk)
	}
	p.reactor = responder.New(p.client, p.isolate, p.isolateFallback, p.con.muted.Has, p.con.observe.Has, func(ns, pod, rule, mode string) {
		snk.Quarantine(context.Background(), ns, pod, rule, mode)
	}, func(ns, pod string) {
		snk.Release(context.Background(), ns, pod)
	}, p.log)
	p.reactor.Protect(strings.Split(p.protectedNS, ",")...)
	if p.reactor != nil {
		p.log.Info("autonomous workload isolation enabled", "mode", p.isolate.String(), "fallback", p.isolateFallback.String())
		go p.reactor.ReleaseLoop(ctx, muteInterval)
	}
	p.track(func() {
		// Kill-gating honors mutes and observe-only namespaces: drop their cgroups from AG_PODS so no
		// SIGKILL fires.
		src := podsync.Source(p.resolver)
		if snk != nil {
			src = mutedCgroups{pods: p.resolver, muted: p.con.muted, observe: p.con.observe}
		}
		podsync.Run(ctx, p.gate, src, podSyncInterval, p.log)
	})
	return nil
}

// reportPodIPs keeps the console's pod-IP inventory for this node current: on a pod change
// (coalesced over a second) and every podIPInterval.
func reportPodIPs(ctx context.Context, pods *podmeta.Resolver, snk *sink.Sink) {
	tick := time.NewTicker(podIPInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-pods.Changed():
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			select {
			case <-pods.Changed():
			default:
			}
		}
		if pods.Synced() {
			snk.PodIPs(ctx, pods.LocalPods())
		}
	}
}

// mutedCgroups is a podsync.Source that drops muted pods' cgroups so AG_PODS (the kill-gate) never
// contains them. It also drops pods in observe-only namespaces: those are detected but never killed
// (yet, unlike mutes, their events still count as attack, because they are not on the mute list the
// console reads).
type mutedCgroups struct {
	pods    podIndex
	muted   *mutes.Set
	observe *mutes.Set // observe-only namespaces
}

func (m mutedCgroups) PodCgroups() []uint64 {
	all := m.pods.PodCgroups()
	// When the operator is using the mute/observe lever, a pod cgroup whose identity cannot be
	// resolved (k8s API down, metadata not yet populated) must fail CLOSED: exclude it from the
	// kill-gate rather than risk SIGKILLing the very pod the operator muted (H7). With no mute/observe
	// configured there is nothing to protect, so an unidentifiable cgroup stays enforceable as before.
	gated := !m.muted.Empty() || !m.observe.Empty()
	out := make([]uint64, 0, len(all))
	for _, c := range all {
		info := m.pods.Lookup(context.Background(), c)
		if info.Pod == "" {
			if gated {
				continue
			}
			out = append(out, c)
			continue
		}
		if m.muted.Has(info.Namespace+"/"+info.Pod) || m.observe.Has(info.Namespace) {
			continue
		}
		out = append(out, c)
	}
	return out
}
