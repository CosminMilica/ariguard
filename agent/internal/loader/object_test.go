package loader

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/CosminMilica/ariguard/agent/internal/hooks"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// maxInstructions caps each program's pre-verifier size. Raise it deliberately
// when a change needs more; an unexpected jump usually means unrolling or inlining.
// Phase 2 raised it from 512: the per-pod gate, AG_METRICS counters, enforcement
// re-read and bpf_send_signal path add ~78 inlined insns. Phase 2b added the
// deny-token arm (bpf_get_current_pid_tgid + AG_DENY insert) inline into every sw_
// program (+~40, now 621); the lsm_* deny programs are ~164. B3 + the PATH_INET
// predicate add the connect-dst read to sw_connect (AG_CONNDST insert, and again in
// the inlined PATH_INET match), pushing it to ~696 — connect-only, still tiny for the
// verifier (the kernel matrix 5.15→stable is the real gate). S.1 links the unreadable-path audit
// subprogram into the path hooks (openat, mount, connect, execve(at), memfd_create), ~854 at most;
// verifier cost is unchanged because handle() is untouched.
const maxInstructions = 880

// recheckPrograms are the S.2 LSM programs. Their size includes the global functions they call
// (ag_rc_binding, ag_catch_up, ag_finish, ag_normalise), which the verifier checks once each.
var recheckPrograms = map[string]bool{
	"lsm_file_open": true, "lsm_bprm_check": true, "lsm_socket_connect": true, "lsm_unix_connect": true,
}

// maxRecheckInstructions caps the recheckPrograms (1,268-1,997 when added).
const maxRecheckInstructions = 2048

func loadSpec(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	path := os.Getenv("ARIGUARD_OBJECT")
	if path == "" {
		path = filepath.Join("..", "..", "..", "bin", "ariguard.bpf.o")
	}
	if _, err := os.Stat(path); err != nil {
		if os.Getenv("ARIGUARD_REQUIRE_OBJECT") != "" {
			t.Fatalf("BPF object: %v (build with `make build-bpf`)", err)
		}
		t.Skipf("BPF object %s not built, skipping", path)
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		t.Fatalf("load collection spec: %v", err)
	}
	return spec
}

func TestObjectContract(t *testing.T) {
	spec := loadSpec(t)
	for h := uint32(0); h < fsm.NumHooks; h++ {
		name := hooks.Program(h)
		p, ok := spec.Programs[name]
		if !ok {
			t.Errorf("program %s missing", name)
			continue
		}
		if want := "tracepoint/syscalls/" + hooks.Tracepoint(h); p.SectionName != want {
			t.Errorf("%s: section %s, want %s", name, p.SectionName, want)
		}
	}
	for _, name := range MapNames {
		if _, ok := spec.Maps[name]; !ok {
			t.Errorf("map %s missing", name)
		}
	}
	for name, section := range map[string]string{"lsm_sb_mount": "lsm/sb_mount", "lsm_move_mount": "lsm/move_mount"} {
		p, ok := spec.Programs[name]
		if !ok {
			t.Errorf("program %s missing", name)
			continue
		}
		if p.SectionName != section {
			t.Errorf("%s: section %s, want %s", name, p.SectionName, section)
		}
	}
}

func TestInstructionBudget(t *testing.T) {
	spec := loadSpec(t)
	for name, p := range spec.Programs {
		if !strings.HasPrefix(name, ProgramPrefix) && !strings.HasPrefix(name, LSMProgramPrefix) {
			continue
		}
		n := len(p.Instructions)
		budget := maxInstructions
		if recheckPrograms[name] {
			budget = maxRecheckInstructions
		}
		t.Logf("%s: %d instructions", name, n)
		if n > budget {
			t.Errorf("%s: %d instructions, budget %d", name, n, budget)
		}
	}
}

func TestRecheckContract(t *testing.T) {
	spec := loadSpec(t)
	for hook, name := range RecheckPrograms {
		p, ok := spec.Programs[name]
		if !ok {
			t.Errorf("program %s missing", name)
			continue
		}
		if want := "tracepoint/syscalls/" + hooks.Tracepoint(hook); p.SectionName != want {
			t.Errorf("%s: section %s, want %s", name, p.SectionName, want)
		}
		for _, c := range RecheckConsumers[hook] {
			if _, ok := spec.Programs[c]; !ok {
				t.Errorf("consumer %s of %s missing", c, name)
			}
		}
	}
	for _, f := range RecheckFields {
		if _, ok := spec.Variables[f.Var]; !ok {
			t.Errorf("global %s missing from .rodata", f.Var)
		}
	}
}
