//go:build linux

// Command ariguard-agent loads the ariguard eBPF object, applies a policy
// bundle and streams audit events as JSON lines (dev mode, D7).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/CosminMilica/ariguard/agent/internal/audit"
	"github.com/CosminMilica/ariguard/agent/internal/fsmgc"
	"github.com/CosminMilica/ariguard/agent/internal/fsmgc/statemap"
	"github.com/CosminMilica/ariguard/agent/internal/learn"
	"github.com/CosminMilica/ariguard/agent/internal/learn/learnring"
	"github.com/CosminMilica/ariguard/agent/internal/loader"
	"github.com/CosminMilica/ariguard/agent/internal/metrics"
	"github.com/CosminMilica/ariguard/agent/internal/metrics/metricmap"
	"github.com/CosminMilica/ariguard/agent/internal/podmeta"
	"github.com/CosminMilica/ariguard/agent/internal/podsync/podmap"
	"github.com/CosminMilica/ariguard/agent/internal/policy/kmap"
	"github.com/CosminMilica/ariguard/agent/internal/seqgap"
	"github.com/CosminMilica/ariguard/agent/internal/sink"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// version is set at build time: -ldflags "-X main.version=<VERSION>" (make build-agent).
var version = "dev"

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	log.Info("ariguard-agent", "version", version)
	err := run(log)
	if fe := (*flagValueError)(nil); errors.As(err, &fe) {
		log.Error("invalid "+fe.flag, "err", fe.err)
		os.Exit(2)
	}
	if err != nil {
		log.Error("ariguard-agent failed", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := parseConfig(flag.CommandLine, os.Args[1:], os.Getenv)
	if err != nil {
		return err
	}
	if cfg.deny && !cfg.enforce {
		log.Warn("--deny has no effect without --enforce; deny tokens are only armed under enforcement")
	}

	out, closeOut, err := openOutput(cfg.auditOut)
	if err != nil {
		return err
	}
	defer closeOut()

	obj, err := loader.Load(cfg.objectPath, log, loader.WithStateCapacity(uint32(cfg.stateCapacity)))
	if err != nil {
		return err
	}
	defer func() {
		if err := obj.Close(); err != nil {
			log.Warn("detach", "err", err)
		}
	}()
	maps := kmap.KernelMaps{
		Policy:      obj.Maps.Policy,
		Rules:       obj.Maps.Rules,
		Transitions: obj.Maps.Transitions,
		Bindings:    obj.Maps.Bindings,
	}

	var names audit.Names
	pol, bundle, err := newPolicy(cfg, maps, &names, log)
	if err != nil {
		return err
	}

	if err := obj.Attach(); err != nil {
		return err
	}
	health := metrics.NewHealth()
	health.SetAttached(obj.HooksAttached())

	var progs map[string]*ebpf.Program
	if cfg.bpfStats {
		closer, err := ebpf.EnableStats(unix.BPF_STATS_RUN_TIME)
		if err != nil {
			return fmt.Errorf("enable BPF run-time stats: %w", err)
		}
		defer func() { _ = closer.Close() }()
		progs = obj.Programs()
		log.Info("BPF run-time stats enabled", "programs", len(progs))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var rn runner
	defer rn.Stop()
	defer rn.Wait()
	con := newConsole(cfg, sink.Registration{
		Node:           sink.NodeName(os.Getenv),
		Kernel:         kernelRelease(),
		Enforce:        pol.Enforce(),
		HooksAttached:  obj.HooksAttached(),
		HooksTotal:     int(fsm.NumHooks),
		AuditRingBytes: int(obj.Maps.Audit.MaxEntries()),
		MetricsAddr:    sink.AdvertiseAddr(cfg.metricsAddr, os.Getenv),
	}, sink.RulesFromBundle(bundle), pol.pub, rn.Go, log)
	out = con.writer(out)
	node := sink.NodeName(os.Getenv)
	pol.snk = con.snk
	tel := &telemetryComponent{path: cfg.telemetry, log: log}
	if err := rn.Start(ctx, tel, con, pol); err != nil {
		return err
	}

	auditGaps, prioGaps := seqgap.New(seqgap.RingAudit), seqgap.New(seqgap.RingPriority)
	pods := newPods(cfg, node, con, podmap.Map{M: obj.Maps.Pods}, podmeta.NewClient, rn.Go, log)
	sweeper := &fsmgc.Sweeper{M: statemap.Map{State: obj.Maps.State, RuleMap: obj.Maps.Rules}, Now: statemap.Now, Log: log}
	if statemap.HostPIDNamespace() {
		sweeper.Alive = statemap.Alive
	} else {
		log.Warn("not in the host PID namespace: state of exited processes is reclaimed only when its window expires")
	}
	met := &metricsComponent{addr: cfg.metricsAddr, health: health, track: rn.Go, log: log, reader: metricmap.Reader{
		M: obj.Maps.Metrics, Pods: obj.Maps.Pods, State: obj.Maps.State,
		Names: &names, Resolver: pods.resolver, Node: node, Progs: progs, Recheck: obj.Recheck(),
		StateStats: sweeper.Stats,
		AuditGaps:  auditGaps, PrioGaps: prioGaps, Rings: tel.rings(),
	}}
	sweep := &sweepComponent{sweeper: sweeper, every: sweepInterval, track: rn.Go, log: log}
	lrn := &learnComponent{
		enabled: cfg.learn, k8s: pods.enabled, window: cfg.learnWindow, con: con, pods: pods.resolver,
		gate: podmap.Map{M: obj.Maps.LearnPods}, attach: obj.AttachLearn,
		drain: func(ctx context.Context, a *learn.Assembler) error {
			return learnring.Drain(ctx, obj.Maps.Learn, a, log)
		},
		node: node, track: rn.Go, log: log,
	}
	if err := rn.Start(ctx, pods, sweep, met, lrn); err != nil {
		return err
	}

	err = auditStream{
		obj: obj, out: out, outPath: cfg.auditOut, names: &names, pods: pods.resolver,
		reactor: pods.reactor, markThreat: lrn.markThreat(), auditGaps: auditGaps, prioGaps: prioGaps,
		beat: health.Beat, log: log,
	}.Run(ctx)
	stop()
	return err
}

func kernelRelease() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

func openOutput(path string) (io.Writer, func(), error) {
	if path == "-" {
		return os.Stdout, func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, nil, fmt.Errorf("open audit output: %w", err)
	}
	return f, func() { _ = f.Close() }, nil
}
