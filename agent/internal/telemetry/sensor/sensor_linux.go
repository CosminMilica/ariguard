//go:build linux

package sensor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/CosminMilica/ariguard/agent/internal/metrics"
	"github.com/CosminMilica/ariguard/agent/internal/seqgap"
	"github.com/CosminMilica/ariguard/agent/internal/telemetry"
)

// Spec parses the telemetry object and sets its EV_OFF_* globals from the running kernel's BTF.
func Spec(path string) (*ebpf.CollectionSpec, map[string]uint32, error) {
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", path, err)
	}
	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, nil, fmt.Errorf("kernel BTF: %w", err)
	}
	offs, err := telemetry.Resolve(telemetry.KernelStructs(kspec), telemetry.ExecFields)
	if err != nil {
		return nil, nil, err
	}
	for name, off := range offs {
		v, ok := spec.Variables[name]
		if !ok {
			return nil, nil, fmt.Errorf("%s: global %s not found", path, name)
		}
		if err := v.Set(off); err != nil {
			return nil, nil, fmt.Errorf("set %s: %w", name, err)
		}
	}
	return spec, offs, nil
}

// Sensor is the loaded and attached telemetry collection.
type Sensor struct {
	coll *ebpf.Collection
	link link.Link
	gaps *seqgap.Tracker
}

// Open loads spec and attaches ev_exec.
func Open(spec *ebpf.CollectionSpec, opts ebpf.CollectionOptions) (*Sensor, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, opts)
	if err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			return nil, fmt.Errorf("load telemetry: %+v", verr)
		}
		return nil, fmt.Errorf("load telemetry: %w", err)
	}
	prog, ok := coll.Programs[telemetry.ProgramExec]
	if !ok || coll.Maps[telemetry.MapEvents] == nil {
		coll.Close()
		return nil, fmt.Errorf("telemetry object lacks %s or %s", telemetry.ProgramExec, telemetry.MapEvents)
	}
	l, err := link.AttachTracing(link.TracingOptions{Program: prog})
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("attach %s: %w", telemetry.ProgramExec, err)
	}
	return &Sensor{coll: coll, link: l, gaps: seqgap.New(seqgap.RingExec)}, nil
}

// Load is Spec followed by Open with default options.
func Load(path string) (*Sensor, error) {
	spec, _, err := Spec(path)
	if err != nil {
		return nil, err
	}
	return Open(spec, ebpf.CollectionOptions{})
}

// VerifierLog is ev_exec's verifier log (set when loaded with a log level).
func (s *Sensor) VerifierLog() string { return s.coll.Programs[telemetry.ProgramExec].VerifierLog }

// Read calls fn for every exec event and gap, if non-nil, for every gap in the events' per-CPU
// sequence numbers (S.3) until ctx is done.
func (s *Sensor) Read(ctx context.Context, fn func(telemetry.Exec), gap func(seqgap.Gap), log *slog.Logger) error {
	rd, err := ringbuf.NewReader(s.coll.Maps[telemetry.MapEvents])
	if err != nil {
		return fmt.Errorf("open %s: %w", telemetry.MapEvents, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = rd.Close() })
	defer stop()
	defer func() { _ = rd.Close() }()
	emit := func(gs []seqgap.Gap) {
		for _, g := range gs {
			log.Warn("telemetry events lost", "ring", g.Ring, "cpu", g.CPU, "lost", g.Lost)
			if gap != nil {
				gap(g)
			}
		}
	}
	for {
		rd.SetDeadline(time.Now().Add(time.Second))
		rec, err := rd.Read()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			emit(s.gaps.Flush(time.Now()))
			continue
		}
		if errors.Is(err, ringbuf.ErrClosed) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", telemetry.MapEvents, err)
		}
		ev, err := telemetry.DecodeExec(rec.RawSample)
		if err != nil {
			log.Warn("drop telemetry sample", "err", err)
			continue
		}
		emit(s.gaps.Observe(ev.CPU, ev.Seq, ev.TsNs, time.Now()))
		fn(ev)
	}
}

// Stream writes every exec event to w as a JSON line until ctx is done.
func (s *Sensor) Stream(ctx context.Context, w io.Writer, log *slog.Logger) error {
	enc := json.NewEncoder(w)
	write := func(v any) {
		if err := enc.Encode(v); err != nil {
			log.Warn("write telemetry", "err", err)
		}
	}
	return s.Read(ctx, func(ev telemetry.Exec) { write(ev) }, func(g seqgap.Gap) { write(g) }, log)
}

// RingStat reports AG_EVENTS drops (kernel) and sequence gaps (agent).
func (s *Sensor) RingStat() (metrics.RingStat, error) {
	m := s.coll.Maps[telemetry.MapEvMetrics]
	if m == nil {
		return metrics.RingStat{}, fmt.Errorf("telemetry object lacks %s", telemetry.MapEvMetrics)
	}
	var perCPU []uint64
	if err := m.Lookup(telemetry.MetricDropped, &perCPU); err != nil {
		return metrics.RingStat{}, fmt.Errorf("read %s: %w", telemetry.MapEvMetrics, err)
	}
	st := metrics.RingStat{Ring: seqgap.RingExec, Lost: s.gaps.Lost()}
	for _, v := range perCPU {
		st.Dropped += v
	}
	return st, nil
}

// Close detaches and unloads the collection.
func (s *Sensor) Close() error {
	err := s.link.Close()
	s.coll.Close()
	return err
}
