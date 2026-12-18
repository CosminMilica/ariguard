//go:build linux

package metricmap

import (
	"context"
	"fmt"
	"sort"
	"unsafe"

	"github.com/cilium/ebpf"

	"github.com/CosminMilica/ariguard/agent/internal/audit"
	"github.com/CosminMilica/ariguard/agent/internal/metrics"
	"github.com/CosminMilica/ariguard/agent/internal/podmeta"
	"github.com/CosminMilica/ariguard/agent/internal/seqgap"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// Reader reads AG_METRICS, summing the per-CPU values. Pods, State, Names and
// Resolver are optional and enable the per-workload state gauge. Progs is
// optional and enables the per-program BPF run-time stats (needs BPF statistics
// enabled process-wide, see --bpf-stats).
type Reader struct {
	M        *ebpf.Map
	Pods     *ebpf.Map
	State    *ebpf.Map
	Names    *audit.Names
	Resolver audit.Pods
	Node     string
	Progs    map[string]*ebpf.Program
	Recheck  map[string]string // S.2 coverage per hook, from loader.Object.Recheck
	// StateStats returns AG_STATE occupancy (S.4); nil omits it.
	StateStats func() metrics.StateStats
	// S.3: gap trackers of AG_AUDIT and AG_AUDIT_PRIO, and the other rings' readers.
	AuditGaps, PrioGaps *seqgap.Tracker
	Rings               []metrics.RingReader
}

func (r Reader) Read() (metrics.Counters, error) {
	var out [fsm.NumMetrics]uint64
	for i := range out {
		var percpu []uint64
		if err := r.M.Lookup(uint32(i), &percpu); err != nil {
			return metrics.Counters{}, fmt.Errorf("read AG_METRICS[%d]: %w", i, err)
		}
		for _, v := range percpu {
			out[i] += v
		}
	}
	var st *metrics.StateStats
	if r.StateStats != nil {
		v := r.StateStats()
		st = &v
	}
	rings := []metrics.RingStat{
		{Ring: seqgap.RingAudit, Dropped: out[fsm.MetricAuditDropped], Lost: r.AuditGaps.Lost()},
		{Ring: seqgap.RingPriority, Dropped: out[fsm.MetricPrioDropped], Lost: r.PrioGaps.Lost()},
	}
	for _, rr := range r.Rings {
		if rs, err := rr.RingStat(); err == nil { // a stopped telemetry ring must not fail /metrics
			rings = append(rings, rs)
		}
	}
	return metrics.Counters{
		Events:       out[fsm.MetricEvents],
		Kills:        out[fsm.MetricKills],
		Denies:       out[fsm.MetricDenies],
		AuditDropped: out[fsm.MetricAuditDropped],
		ReadFailed:   out[fsm.MetricReadFailed],
		Toctou:       out[fsm.MetricToctou],
		State:        st,
		Recheck:      r.Recheck,
		Rings:        rings,
	}, nil
}

// MapBytes returns the pre-allocated BPF map byte budget, with AG_STATE at its loaded size.
func (r Reader) MapBytes() uint64 {
	b := fsm.BPFMapBytes()
	if r.State != nil {
		entry := uint64(unsafe.Sizeof(fsm.FsmKey{}) + unsafe.Sizeof(fsm.FsmState{}))
		b = b - uint64(fsm.MaxTrackedWorkloads)*entry + uint64(r.State.MaxEntries())*entry
	}
	return b
}

// Programs returns per-program BPF run-time stats for every loaded ariguard
// program. It is empty unless Progs is set (BPF statistics enabled). Reading a
// program's stats requires BPF_STATS_RUN_TIME to be enabled process-wide.
func (r Reader) Programs() ([]metrics.ProgramStat, error) {
	if len(r.Progs) == 0 {
		return nil, nil
	}
	out := make([]metrics.ProgramStat, 0, len(r.Progs))
	for name, p := range r.Progs {
		st, err := p.Stats()
		if err != nil {
			return nil, fmt.Errorf("stats for program %s: %w", name, err)
		}
		ns := max(st.Runtime.Nanoseconds(), 0)
		out = append(out, metrics.ProgramStat{
			Name:      name,
			Runs:      st.RunCount,
			RuntimeNs: uint64(ns),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Workloads joins AG_PODS with the cgroup-scoped entries of AG_STATE. It is
// empty unless Pods, State, Names and Resolver are set.
func (r Reader) Workloads() ([]metrics.Workload, error) {
	if r.Pods == nil || r.State == nil {
		return nil, nil
	}
	enrolled := map[uint64]bool{}
	var cg uint64
	var mark uint8
	it := r.Pods.Iterate()
	for it.Next(&cg, &mark) {
		enrolled[cg] = true
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("iterate AG_PODS: %w", err)
	}

	var rules []fsm.RuleMeta
	if m := r.Names.Load(); m != nil {
		rules = m.Rules
	}
	seen := map[uint64]bool{}
	var out []metrics.Workload
	ctx := context.Background()
	info := func(id uint64) podmeta.Info {
		if r.Resolver == nil {
			return podmeta.Info{}
		}
		return r.Resolver.Lookup(ctx, id)
	}
	comm := func(id uint64, pi podmeta.Info) string {
		if c, ok := r.Names.Comm(id); ok {
			return c
		}
		return pi.Container
	}
	var key fsm.FsmKey
	var st fsm.FsmState
	sit := r.State.Iterate()
	for sit.Next(&key, &st) {
		if !enrolled[key.ID] || int(key.Rule) >= len(rules) || rules[key.Rule].Scope != "cgroup" {
			continue
		}
		seen[key.ID] = true
		pi := info(key.ID)
		out = append(out, metrics.Workload{Pod: pi.Pod, Namespace: pi.Namespace, Node: r.Node, Comm: comm(key.ID, pi), Rule: rules[key.Rule].Name, State: st.State})
	}
	if err := sit.Err(); err != nil {
		return nil, fmt.Errorf("iterate AG_STATE: %w", err)
	}
	for id := range enrolled {
		if !seen[id] {
			pi := info(id)
			out = append(out, metrics.Workload{Pod: pi.Pod, Namespace: pi.Namespace, Node: r.Node, Comm: comm(id, pi)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Pod != b.Pod {
			return a.Pod < b.Pod
		}
		return a.Rule < b.Rule
	})
	return out, nil
}
