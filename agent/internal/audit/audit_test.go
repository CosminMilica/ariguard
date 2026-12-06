package audit

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/CosminMilica/ariguard/agent/internal/podmeta"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

func TestRecordSize(t *testing.T) {
	if s := unsafe.Sizeof(fsm.AuditRecord{}); s != RecordSize {
		t.Fatalf("sizeof(AuditRecord) = %d, want %d", s, RecordSize)
	}
}

func TestActionNames(t *testing.T) {
	actions := []string{"observe", "throttle", "deny", "kill", "toctou_mismatch"}
	for i, w := range actions {
		if got := ActionName(uint32(i)); got != w {
			t.Errorf("ActionName(%d) = %q, want %q", i, got, w)
		}
	}
	if got := ActionName(7); got != "7" {
		t.Errorf("ActionName(7) = %q", got)
	}
}

func meta() fsm.Meta {
	return fsm.Meta{Rules: []fsm.RuleMeta{{
		Name:   "container-escape",
		Scope:  "cgroup",
		States: []string{"normal", "suspicious", "escalating", "breakout_imminent", "compromised"},
		Events: []string{"runtime_socket_open", "namespace_manipulation", "host_mount", "critical_execve"},
	}}}
}

func sample() []byte {
	b := make([]byte, RecordSize)
	le := binary.LittleEndian
	le.PutUint64(b[0:], 0x1122334455667788)
	le.PutUint64(b[8:], 123456789)
	le.PutUint32(b[16:], 4242)
	le.PutUint32(b[20:], fsm.HookOpenat)
	le.PutUint32(b[24:], 0)
	le.PutUint32(b[28:], 0)
	le.PutUint32(b[32:], 0)
	le.PutUint32(b[36:], 1)
	le.PutUint32(b[40:], fsm.ActionObserve)
	le.PutUint32(b[44:], 0)
	copy(b[48:], "cat")
	le.PutUint64(b[64:], 7)
	le.PutUint32(b[72:], 3)
	return b
}

func TestDecode(t *testing.T) {
	r, err := Decode(sample())
	if err != nil {
		t.Fatal(err)
	}
	want := fsm.AuditRecord{
		CgroupID: 0x1122334455667788, TsNs: 123456789, Pid: 4242,
		Hook: fsm.HookOpenat, Rule: 0, Event: 0, FromState: 0, ToState: 1, Action: fsm.ActionObserve,
		Seq: 7, CPU: 3,
	}
	copy(want.Comm[:], "cat")
	if r != want {
		t.Fatalf("Decode = %+v, want %+v", r, want)
	}
	if _, err := Decode(sample()[:RecordSize-1]); err == nil {
		t.Fatal("Decode of short sample succeeded")
	}
}

func line(t *testing.T, r fsm.AuditRecord, m *fsm.Meta, pod podmeta.Info) string {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteLine(&buf, NewEvent(r, m, pod)); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestUnreadableEvent(t *testing.T) {
	r, _ := Decode(sample())
	r.Rule, r.Event, r.FromState, r.ToState = fsm.RuleNone, fsm.EventUnreadable, 0, 0
	m := meta()
	e := NewEvent(r, &m, podmeta.Info{})
	if e.Event != EventUnreadable || e.From != "" || e.To != "" || e.Rule != "" || e.Hook != "openat" {
		t.Errorf("unreadable record decoded as %+v", e)
	}
}

func TestWriteLine(t *testing.T) {
	r, _ := Decode(sample())
	m := meta()
	pod := podmeta.Info{Namespace: "ariguard-eval", Pod: "container-escape", Container: "attacker",
		Image: "docker.io/library/alpine:3.19", ImageID: "docker.io/library/alpine@sha256:abc"}
	want := `{"ts_ns":123456789,"cgroup_id":1234605616436508552,"pid":4242,"ppid":0,"comm":"cat","hook":"openat",` +
		`"rule":"container-escape","event":"runtime_socket_open","from":"normal","to":"suspicious","action":"observe","enforced":false,` +
		`"namespace":"ariguard-eval","pod":"container-escape","container":"attacker",` +
		`"image":"docker.io/library/alpine:3.19","image_id":"docker.io/library/alpine@sha256:abc"}` + "\n"
	if got := line(t, r, &m, pod); got != want {
		t.Fatalf("line = %s\nwant   %s", got, want)
	}

	r.Hook, r.Event, r.ToState, r.Action = 99, 9, 11, 13
	want = `{"ts_ns":123456789,"cgroup_id":1234605616436508552,"pid":4242,"ppid":0,"comm":"cat","hook":"99",` +
		`"rule":"container-escape","event":"9","from":"normal","to":"11","action":"13","enforced":false,` +
		`"namespace":"","pod":"","container":"","image":"","image_id":""}` + "\n"
	if got := line(t, r, &m, podmeta.Info{}); got != want {
		t.Fatalf("line = %s\nwant   %s", got, want)
	}

	r.Rule = 3
	want = `{"ts_ns":123456789,"cgroup_id":1234605616436508552,"pid":4242,"ppid":0,"comm":"cat","hook":"99",` +
		`"rule":"3","event":"9","from":"0","to":"11","action":"13","enforced":false,` +
		`"namespace":"","pod":"","container":"","image":"","image_id":""}` + "\n"
	if got := line(t, r, &m, podmeta.Info{}); got != want {
		t.Fatalf("unknown rule: line = %s\nwant   %s", got, want)
	}
	if got := line(t, r, nil, podmeta.Info{}); got != want {
		t.Fatalf("no metadata: line = %s\nwant   %s", got, want)
	}
}

func TestConnDstFields(t *testing.T) {
	// network-order sockaddr bytes the kernel copies verbatim into ConnDst: 10.0.0.5:4444.
	c := fsm.ConnDst{
		IP:   binary.LittleEndian.Uint32([]byte{10, 0, 0, 5}),
		Port: binary.LittleEndian.Uint16([]byte{0x11, 0x5c}), // 0x115c = 4444 after ntohs
	}
	ip, port := ConnDstFields(c)
	if ip != "10.0.0.5" || port != 4444 {
		t.Fatalf("ConnDstFields = %s:%d, want 10.0.0.5:4444", ip, port)
	}
	if ip, port := ConnDstFields(fsm.ConnDst{}); ip != "" || port != 0 {
		t.Fatalf("zero ConnDst = %s:%d, want empty", ip, port)
	}
}

func TestPathString(t *testing.T) {
	var pv fsm.PathVal
	copy(pv.Buf[:], "/etc/shadow\x00junk")
	pv.Len = uint32(len("/etc/shadow"))
	if got := PathString(pv); got != "/etc/shadow" {
		t.Fatalf("PathString = %q, want /etc/shadow", got)
	}
	if got := PathString(fsm.PathVal{}); got != "" {
		t.Fatalf("zero PathVal = %q, want empty", got)
	}
}

func TestArgvString(t *testing.T) {
	var a fsm.ArgvVal
	a.Argc = 3
	copy(a.Args[0][:], "/bin/sh")
	copy(a.Args[1][:], "-c")
	copy(a.Args[2][:], "id")
	if got := ArgvString(a); got != "/bin/sh -c id" {
		t.Fatalf("ArgvString = %q, want '/bin/sh -c id'", got)
	}
	// argc caps how many entries are read, even if later slots hold stale bytes
	var b fsm.ArgvVal
	b.Argc = 1
	copy(b.Args[0][:], "/bin/true")
	copy(b.Args[1][:], "stale")
	if got := ArgvString(b); got != "/bin/true" {
		t.Fatalf("ArgvString (argc=1) = %q, want /bin/true", got)
	}
	if got := ArgvString(fsm.ArgvVal{}); got != "" {
		t.Fatalf("zero ArgvVal = %q, want empty", got)
	}
}

func TestComm(t *testing.T) {
	var c [fsm.CommLen]byte
	copy(c[:], "0123456789abcdef")
	if got := comm(c); got != "0123456789abcdef" {
		t.Errorf("full comm = %q", got)
	}
	c = [fsm.CommLen]byte{}
	if got := comm(c); got != "" {
		t.Errorf("empty comm = %q", got)
	}
}

func TestNamesReload(t *testing.T) {
	var n Names
	if n.Load() != nil {
		t.Fatal("Load before Store is not nil")
	}
	n.Store(meta())
	if got := n.Load().Rules[0].Name; got != "container-escape" {
		t.Errorf("Load().Rules[0].Name = %q", got)
	}

	r, _ := Decode(sample())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			n.Store(fsm.Meta{Rules: []fsm.RuleMeta{{Name: "reverse-shell", States: []string{"idle", "connected"}, Events: []string{"x"}}}})
			n.Store(meta())
		}
	}()
	for i := 0; i < 1000; i++ {
		var e Event
		if err := json.Unmarshal([]byte(line(t, r, n.Load(), podmeta.Info{})), &e); err != nil {
			t.Fatal(err)
		}
		ok := (e.Rule == "container-escape" && e.From == "normal" && e.To == "suspicious") ||
			(e.Rule == "reverse-shell" && e.From == "idle" && e.To == "connected")
		if !ok {
			t.Fatalf("torn names: %+v", e)
		}
	}
	wg.Wait()
}

func TestEnforcedFlag(t *testing.T) {
	r, _ := Decode(sample())
	r.Action, r.Enforced = fsm.ActionKill, 1
	got := line(t, r, nil, podmeta.Info{})
	if !strings.Contains(got, `"action":"kill","enforced":true,`) {
		t.Fatalf("line = %s", got)
	}
}

func TestMismatchEventHasNoStates(t *testing.T) {
	r, _ := Decode(sample())
	r.Action = fsm.ActionToctouMismatch
	m := meta()
	e := NewEvent(r, &m, podmeta.Info{})
	if e.Action != "toctou_mismatch" || e.From != "" || e.To != "" || e.Event != "runtime_socket_open" {
		t.Errorf("mismatch event = action %q from %q to %q event %q", e.Action, e.From, e.To, e.Event)
	}
}
