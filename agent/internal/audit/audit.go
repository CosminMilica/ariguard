// Package audit drains the kernel ring buffer and streams events upstream.
package audit

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/CosminMilica/ariguard/agent/internal/hooks"
	"github.com/CosminMilica/ariguard/agent/internal/podmeta"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// RecordSize is the wire size of fsm.AuditRecord.
const RecordSize = 80

var actionNames = [...]string{
	fsm.ActionObserve:        "observe",
	fsm.ActionThrottle:       "throttle",
	fsm.ActionDeny:           "deny",
	fsm.ActionKill:           "kill",
	fsm.ActionToctouMismatch: "toctou_mismatch",
}

func lookup(table []string, v uint32) string {
	if int(v) < len(table) {
		return table[v]
	}
	return strconv.FormatUint(uint64(v), 10)
}

// ActionName returns the action name, or the decimal value if unknown.
func ActionName(a uint32) string { return lookup(actionNames[:], a) }

// Names holds the bundle metadata of the active policy; safe for concurrent use.
type Names struct {
	meta  atomic.Pointer[fsm.Meta]
	comms CommCache
}

// SetComm records the last-seen process command of a cgroup.
func (n *Names) SetComm(cgroup uint64, comm string) {
	if n != nil {
		n.comms.Set(cgroup, comm)
	}
}

// Comm returns the last-seen process command of a cgroup.
func (n *Names) Comm(cgroup uint64) (string, bool) {
	if n == nil {
		return "", false
	}
	return n.comms.Get(cgroup)
}

// Store publishes the names of a newly applied bundle.
func (n *Names) Store(m fsm.Meta) { n.meta.Store(&m) }

// Load returns the current names; nil before the first Store.
func (n *Names) Load() *fsm.Meta {
	if n == nil {
		return nil
	}
	return n.meta.Load()
}

// Reactor acts on an emitted audit event, e.g. autonomous workload isolation. Optional; the
// stream ignores a nil reactor. Implementations must be non-blocking and safe for concurrent use.
type Reactor interface {
	React(ctx context.Context, e Event)
}

// Pods resolves a cgroup id to pod metadata.
type Pods interface {
	Lookup(ctx context.Context, cgroupID uint64) podmeta.Info
	// IsPod reports whether the cgroup belongs to a Kubernetes pod container.
	IsPod(cgroupID uint64) bool
	// LookupIP resolves a connect destination IP to the target pod, or zero Info when unknown (F2).
	LookupIP(ctx context.Context, ip string) podmeta.Info
}

// Decode parses one little-endian ring buffer sample.
func Decode(sample []byte) (fsm.AuditRecord, error) {
	var r fsm.AuditRecord
	if len(sample) < RecordSize {
		return r, fmt.Errorf("audit sample too short: %d bytes, want %d", len(sample), RecordSize)
	}
	err := binary.Read(bytes.NewReader(sample[:RecordSize]), binary.LittleEndian, &r)
	return r, err
}

// Event is the JSON line form of an audit record. Field names are consumed by the evaluation scripts.
type Event struct {
	TsNs      uint64 `json:"ts_ns"`
	CgroupID  uint64 `json:"cgroup_id"`
	Pid       uint32 `json:"pid"`
	Ppid      uint32 `json:"ppid"`
	Comm      string `json:"comm"`
	Hook      string `json:"hook"`
	Rule      string `json:"rule"`
	Event     string `json:"event"`
	From      string `json:"from"`
	To        string `json:"to"`
	Action    string `json:"action"`
	Enforced  bool   `json:"enforced"`
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	Container string `json:"container"`
	Image     string `json:"image"`
	ImageID   string `json:"image_id"`
	Owner     string `json:"owner,omitempty"`    // controlling workload, e.g. "Deployment/frontend"
	App       string `json:"app,omitempty"`      // app label, for grouping
	DstIP     string `json:"dst_ip,omitempty"`   // observed IPv4 connect destination (B3)
	DstPort   uint16 `json:"dst_port,omitempty"` // host byte order
	DstPod    string `json:"dst_pod,omitempty"`  // target pod of DstIP, when it resolves to a pod (F2)
	DstNs     string `json:"dst_ns,omitempty"`   // target pod's namespace (F2)
	Path      string `json:"path,omitempty"`     // observed path of a path-matching event (B3)
	Argv      string `json:"argv,omitempty"`     // observed exec command line (B3)
}

func number(v uint32) string { return strconv.FormatUint(uint64(v), 10) }

func name(names []string, v uint32) string {
	if int(v) < len(names) && names[v] != "" {
		return names[v]
	}
	return number(v)
}

// NewEvent converts a kernel record to its JSON form; meta may be nil.
func NewEvent(r fsm.AuditRecord, meta *fsm.Meta, pod podmeta.Info) Event {
	e := Event{
		TsNs:      r.TsNs,
		CgroupID:  r.CgroupID,
		Pid:       r.Pid,
		Comm:      comm(r.Comm),
		Hook:      hooks.Name(r.Hook),
		Rule:      number(r.Rule),
		Event:     number(r.Event),
		From:      number(r.FromState),
		To:        number(r.ToState),
		Action:    ActionName(r.Action),
		Enforced:  r.Enforced != 0,
		Namespace: pod.Namespace,
		Pod:       pod.Pod,
		Container: pod.Container,
		Image:     pod.Image,
		ImageID:   pod.ImageID,
		Owner:     pod.Owner,
		App:       pod.App,
	}
	if meta != nil && int(r.Rule) < len(meta.Rules) {
		rm := meta.Rules[r.Rule]
		if rm.Name != "" {
			e.Rule = rm.Name
		}
		e.Event = name(rm.Events, r.Event)
		e.From = name(rm.States, r.FromState)
		e.To = name(rm.States, r.ToState)
	}
	if r.Event == fsm.EventUnreadable {
		e.Event, e.From, e.To = EventUnreadable, "", ""
		if r.Rule == fsm.RuleNone {
			e.Rule = ""
		}
	}
	if r.Action == fsm.ActionToctouMismatch {
		e.From, e.To = "", "" // a mismatch is not a transition
	}
	return e
}

// EventUnreadable names an audit event whose path or sockaddr could not be read (S.1).
const EventUnreadable = "unreadable"

// ConnDstFields decodes an AG_CONNDST value (B3) into a dotted IPv4 string and host-order port.
// The kernel stores the network-order sockaddr bytes verbatim, so the four octets sit in IP
// low-to-high and the port needs ntohs. Returns ("", 0) for a zero (absent) destination.
func ConnDstFields(c fsm.ConnDst) (string, uint16) {
	if c.IP == 0 {
		return "", 0
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], c.IP)
	ip := net.IP(b[:]).String()
	return ip, c.Port>>8 | c.Port<<8
}

// PathString decodes an AG_PATH value (B3) into the observed path, bounded by its recorded length
// and trimmed at the first NUL. Returns "" for a zero (absent) entry.
func PathString(p fsm.PathVal) string {
	n := int(p.Len)
	if n <= 0 || n > len(p.Buf) {
		n = len(p.Buf)
	}
	b := p.Buf[:n]
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// ArgvString decodes an AG_ARGV value (B3) into the exec command line: the first Argc entries, each
// trimmed at its first NUL, joined by spaces. Returns "" for a zero (absent) entry.
func ArgvString(a fsm.ArgvVal) string {
	n := int(a.Argc)
	if n <= 0 {
		return ""
	}
	if n > len(a.Args) {
		n = len(a.Args)
	}
	parts := make([]string, 0, n)
	for i := 0; i < n; i++ {
		b := a.Args[i][:]
		if j := bytes.IndexByte(b, 0); j >= 0 {
			b = b[:j]
		}
		if len(b) > 0 {
			parts = append(parts, string(b))
		}
	}
	return strings.Join(parts, " ")
}

func comm(c [fsm.CommLen]byte) string {
	if i := bytes.IndexByte(c[:], 0); i >= 0 {
		return string(c[:i])
	}
	return string(c[:])
}

// WriteLine writes e as one JSON object followed by a newline.
func WriteLine(w io.Writer, e Event) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = w.Write(append(line, '\n'))
	return err
}
