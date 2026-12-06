package telemetry

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"unsafe"
)

const (
	ProgramExec  = "ev_exec"
	MapEvents    = "AG_EVENTS"
	MapEvMetrics = "AG_EV_METRICS"
)

// AG_EV_METRICS per-CPU counter indices; mirror bpf/ariguard-ev.
const (
	MetricEvents  uint32 = 0
	MetricDropped uint32 = 1
)

// Mirrors bpf/ariguard-common/src/events.rs.
const (
	ExecArgvLen        = 512
	ExecArgvTruncated  = 1
	ExecArgvUnreadable = 2
	EvExec             = 1
)

// ExecEvent is the AG_EVENTS record of ev_exec.
type ExecEvent struct {
	Kind          uint32
	Flags         uint32
	TsNs          uint64
	StartBoottime uint64
	CgroupID      uint64
	Pid           uint32
	Tgid          uint32
	Ppid          uint32
	UID           uint32
	GID           uint32
	ArgvLen       uint32
	Comm          [16]byte
	Argv          [ExecArgvLen]byte
	Seq           uint64
	CPU           uint32
	_             uint32
}

// Exec is one decoded exec event as written to the JSON stream.
type Exec struct {
	Event           string   `json:"event"`
	TsNs            uint64   `json:"ts_ns"`
	StartBoottimeNs uint64   `json:"start_boottime_ns"`
	CgroupID        uint64   `json:"cgroup_id"`
	Pid             uint32   `json:"pid"`
	Tgid            uint32   `json:"tgid"`
	Ppid            uint32   `json:"ppid"`
	UID             uint32   `json:"uid"`
	GID             uint32   `json:"gid"`
	Comm            string   `json:"comm"`
	Argv            []string `json:"argv"`
	ArgvTruncated   bool     `json:"argv_truncated,omitempty"`
	ArgvUnreadable  bool     `json:"argv_unreadable,omitempty"`
	Seq             uint64   `json:"-"`
	CPU             uint32   `json:"-"`
}

// DecodeExec parses one AG_EVENTS sample.
func DecodeExec(raw []byte) (Exec, error) {
	var r ExecEvent
	if len(raw) < int(unsafe.Sizeof(r)) {
		return Exec{}, fmt.Errorf("exec event: %d bytes, want %d", len(raw), unsafe.Sizeof(r))
	}
	if _, err := binary.Decode(raw, binary.NativeEndian, &r); err != nil {
		return Exec{}, fmt.Errorf("exec event: %w", err)
	}
	if r.Kind != EvExec {
		return Exec{}, fmt.Errorf("exec event: kind %d", r.Kind)
	}
	n := min(int(r.ArgvLen), ExecArgvLen)
	return Exec{
		Event:           "process_exec",
		TsNs:            r.TsNs,
		StartBoottimeNs: r.StartBoottime,
		CgroupID:        r.CgroupID,
		Pid:             r.Pid,
		Tgid:            r.Tgid,
		Ppid:            r.Ppid,
		UID:             r.UID,
		GID:             r.GID,
		Comm:            string(bytes.TrimRight(r.Comm[:], "\x00")),
		Seq:             r.Seq,
		CPU:             r.CPU,
		Argv:            splitArgv(r.Argv[:n]),
		ArgvTruncated:   r.Flags&ExecArgvTruncated != 0,
		ArgvUnreadable:  r.Flags&ExecArgvUnreadable != 0,
	}, nil
}

// splitArgv splits a /proc/<pid>/cmdline style block; a cut last argument is kept.
func splitArgv(b []byte) []string {
	b = bytes.TrimSuffix(b, []byte{0})
	if len(b) == 0 {
		return nil
	}
	parts := bytes.Split(b, []byte{0})
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = string(p)
	}
	return out
}
