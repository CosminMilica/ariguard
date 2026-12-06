package telemetry

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

func fakeKernel() StructFinder {
	u32 := &btf.Int{Name: "unsigned int", Size: 4}
	u64 := &btf.Int{Name: "long long unsigned int", Size: 8}
	pid := &btf.Typedef{Name: "pid_t", Type: &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}}
	ptr := &btf.Pointer{Target: &btf.Void{}}
	structs := map[string]*btf.Struct{
		"task_struct": {Name: "task_struct", Size: 64, Members: []btf.Member{
			{Name: "flags", Type: u32},
			{Name: "in_execve", Type: u32, Offset: 32, BitfieldSize: 1},
			{Name: "tgid", Type: pid, Offset: 64},
			{Name: "real_parent", Type: &btf.Volatile{Type: ptr}, Offset: 128},
			{Name: "start_boottime", Type: u64, Offset: 192},
			{Name: "mm", Type: ptr, Offset: 256},
		}},
		"mm_struct": {Name: "mm_struct", Size: 64, Members: []btf.Member{
			{Name: "", Type: &btf.Struct{Size: 32, Members: []btf.Member{
				{Name: "mmap_base", Type: u64},
				{Name: "", Type: &btf.Union{Size: 8, Members: []btf.Member{{Name: "unused", Type: u64}}}, Offset: 64},
				{Name: "arg_start", Type: u64, Offset: 128},
				{Name: "arg_end", Type: u64, Offset: 192},
			}}, Offset: 64},
		}},
	}
	return func(name string) (*btf.Struct, error) {
		if s, ok := structs[name]; ok {
			return s, nil
		}
		return nil, fmt.Errorf("struct %s: %w", name, btf.ErrNotFound)
	}
}

func TestResolve(t *testing.T) {
	got, err := Resolve(fakeKernel(), ExecFields)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]uint32{
		"EV_OFF_TASK_TGID":           8,
		"EV_OFF_TASK_REAL_PARENT":    16,
		"EV_OFF_TASK_START_BOOTTIME": 24,
		"EV_OFF_TASK_MM":             32,
		"EV_OFF_MM_ARG_START":        24,
		"EV_OFF_MM_ARG_END":          32,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("offsets = %v, want %v", got, want)
	}
}

func TestResolveFallbackName(t *testing.T) {
	got, err := Resolve(fakeKernel(), []Field{{Var: "V", Struct: "task_struct", Names: []string{"gone", "tgid"}, Size: 4}})
	if err != nil || got["V"] != 8 {
		t.Fatalf("got %v, %v; want the second name at offset 8", got, err)
	}
}

func TestResolveRejects(t *testing.T) {
	for _, tc := range []struct {
		field Field
		want  string
	}{
		{Field{Var: "V", Struct: "task_struct", Names: []string{"nope"}, Size: 8}, "has none of"},
		{Field{Var: "V", Struct: "task_struct", Names: []string{"in_execve"}, Size: 4}, "bitfield"},
		{Field{Var: "V", Struct: "task_struct", Names: []string{"tgid"}, Size: 8}, "is 4 bytes"},
		{Field{Var: "V", Struct: "cred", Names: []string{"uid"}, Size: 4}, "not found"},
	} {
		_, err := Resolve(fakeKernel(), []Field{tc.field})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: err = %v, want %q", tc.field.Names, err, tc.want)
		}
	}
}

func encode(t *testing.T, r ExecEvent) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := binary.Write(&b, binary.NativeEndian, r); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestDecodeExec(t *testing.T) {
	r := ExecEvent{Kind: EvExec, TsNs: 7, StartBoottime: 9, CgroupID: 42, Pid: 10, Tgid: 10, Ppid: 1, UID: 1000, GID: 1000, Seq: 5, CPU: 3}
	copy(r.Comm[:], "sleep")
	block := "/bin/sleep\x005\x00"
	copy(r.Argv[:], block)
	r.ArgvLen = uint32(len(block))
	ev, err := DecodeExec(encode(t, r))
	if err != nil {
		t.Fatal(err)
	}
	if ev.Event != "process_exec" || ev.Comm != "sleep" || ev.Ppid != 1 || ev.CgroupID != 42 || ev.StartBoottimeNs != 9 || ev.Seq != 5 || ev.CPU != 3 {
		t.Errorf("decoded %+v", ev)
	}
	if !slices.Equal(ev.Argv, []string{"/bin/sleep", "5"}) || ev.ArgvTruncated || ev.ArgvUnreadable {
		t.Errorf("argv = %q truncated=%v unreadable=%v", ev.Argv, ev.ArgvTruncated, ev.ArgvUnreadable)
	}

	r.Flags = ExecArgvTruncated
	r.ArgvLen = 13
	if ev, _ := DecodeExec(encode(t, r)); !slices.Equal(ev.Argv, []string{"/bin/sleep", "5"}) || !ev.ArgvTruncated {
		t.Errorf("cut block: argv = %q truncated=%v", ev.Argv, ev.ArgvTruncated)
	}
	r.ArgvLen = 6
	if ev, _ := DecodeExec(encode(t, r)); !slices.Equal(ev.Argv, []string{"/bin/s"}) {
		t.Errorf("cut argument: argv = %q", ev.Argv)
	}

	r.Flags, r.ArgvLen = ExecArgvUnreadable, 0
	if ev, _ := DecodeExec(encode(t, r)); ev.Argv != nil || !ev.ArgvUnreadable {
		t.Errorf("unreadable: argv = %q unreadable=%v", ev.Argv, ev.ArgvUnreadable)
	}
	if _, err := DecodeExec(encode(t, r)[:100]); err == nil {
		t.Error("short sample decoded")
	}
	r.Kind = 9
	if _, err := DecodeExec(encode(t, r)); err == nil {
		t.Error("unknown kind decoded")
	}
}

func objectPath(t *testing.T) string {
	t.Helper()
	path := os.Getenv("ARIGUARD_EV_OBJECT")
	if path == "" {
		path = filepath.Join("..", "..", "..", "bin", "ariguard-ev.bpf.o")
	}
	if _, err := os.Stat(path); err != nil {
		if os.Getenv("ARIGUARD_REQUIRE_OBJECT") != "" {
			t.Fatalf("telemetry object: %v (build with `make build-bpf`)", err)
		}
		t.Skipf("telemetry object %s not built, skipping", path)
	}
	return path
}

// TestObject checks the built object against this package: ABI, offset globals, program section,
// and reports how many CO-RE relocations the toolchain emitted (D10 input).
func TestObject(t *testing.T) {
	path := objectPath(t)
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		t.Fatal(err)
	}

	var st *btf.Struct
	if err := spec.Types.TypeByName("ExecEvent", &st); err != nil {
		t.Fatal(err)
	}
	rt := reflect.TypeOf(ExecEvent{})
	if int(st.Size) != int(rt.Size()) || len(st.Members) != rt.NumField() {
		t.Fatalf("ExecEvent: BTF %d bytes / %d members, Go %d bytes / %d fields", st.Size, len(st.Members), rt.Size(), rt.NumField())
	}
	for i, m := range st.Members {
		f := rt.Field(i)
		size, err := btf.Sizeof(m.Type)
		if err != nil {
			t.Fatal(err)
		}
		if m.Offset.Bytes() != uint32(f.Offset) || size != int(f.Type.Size()) {
			t.Errorf("ExecEvent.%s: BTF %s @%d size %d, Go %s @%d size %d", m.Name, m.Name, m.Offset.Bytes(), size, f.Name, f.Offset, f.Type.Size())
		}
	}

	for _, f := range ExecFields {
		v, ok := spec.Variables[f.Var]
		if !ok {
			t.Errorf("global %s missing", f.Var)
			continue
		}
		if v.Size() != 4 || !v.Constant() {
			t.Errorf("global %s: size %d constant %v, want a 4-byte .rodata constant", f.Var, v.Size(), v.Constant())
		}
	}

	p, ok := spec.Programs[ProgramExec]
	if !ok {
		t.Fatalf("program %s missing", ProgramExec)
	}
	if p.Type != ebpf.Tracing || p.AttachType != ebpf.AttachTraceRawTp || p.AttachTo != "sched_process_exec" {
		t.Errorf("%s: type %v attach %v to %q, want tp_btf/sched_process_exec", ProgramExec, p.Type, p.AttachType, p.AttachTo)
	}

	core := 0
	for _, prog := range spec.Programs {
		for _, ins := range prog.Instructions {
			if btf.CORERelocationMetadata(&ins) != nil {
				core++
			}
		}
	}
	t.Logf("CO-RE relocations in %s: %d", filepath.Base(path), core)
}
