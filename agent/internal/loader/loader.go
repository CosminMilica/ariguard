// Package loader loads the Rust-built eBPF object and manages its maps.
package loader

import (
	"github.com/CosminMilica/ariguard/agent/internal/hooks"
	"github.com/CosminMilica/ariguard/agent/internal/telemetry"
	"github.com/CosminMilica/ariguard/pkg/fsm"
)

// Map names from the kernel object contract (docs/architecture.md).
const (
	MapState       = "AG_STATE"
	MapTransitions = "AG_TRANSITIONS"
	MapBindings    = "AG_BINDINGS"
	MapRules       = "AG_RULES"
	MapPolicy      = "AG_POLICY"
	MapAudit       = "AG_AUDIT"
	MapAuditPrio   = "AG_AUDIT_PRIO" // kill and deny records only (S.3)
	MapScratch     = "AG_SCRATCH"
	MapPods        = "AG_PODS"
	MapMetrics     = "AG_METRICS"
	MapPpid        = "AG_PPID"
	MapConnDst     = "AG_CONNDST"
	MapPath        = "AG_PATH"
	MapArgv        = "AG_ARGV"
	MapLearn       = "AG_LEARN"      // ring of raw learn-mode syscall records (F11)
	MapLearnPods   = "AG_LEARN_PODS" // opt-in cgroup set for learn-mode (F11)
)

// MapNames lists every contract map.
var MapNames = []string{MapState, MapTransitions, MapBindings, MapRules, MapPolicy, MapAudit, MapAuditPrio, MapScratch, MapPods, MapMetrics, MapPpid, MapConnDst, MapPath, MapArgv, MapLearn, MapLearnPods}

// LearnPrograms are the dedicated learn-mode emitters — a second program on each sys_enter_<hook>
// tracepoint (F11). Attached only while learn-mode is on, to avoid hot-path overhead when off.
var LearnPrograms = map[string]string{
	"sw_openat_learn":       "sys_enter_openat",
	"sw_setns_learn":        "sys_enter_setns",
	"sw_unshare_learn":      "sys_enter_unshare",
	"sw_mount_learn":        "sys_enter_mount",
	"sw_execve_learn":       "sys_enter_execve",
	"sw_ptrace_learn":       "sys_enter_ptrace",
	"sw_connect_learn":      "sys_enter_connect",
	"sw_dup2_learn":         "sys_enter_dup2",
	"sw_dup3_learn":         "sys_enter_dup3",
	"sw_memfd_create_learn": "sys_enter_memfd_create",
	"sw_execveat_learn":     "sys_enter_execveat",
	"sw_fsmount_learn":      "sys_enter_fsmount",
	"sw_move_mount_learn":   "sys_enter_move_mount",
	"sw_init_module_learn":  "sys_enter_init_module",
	"sw_finit_module_learn": "sys_enter_finit_module",
	"sw_bpf_learn":          "sys_enter_bpf",
}

// ProgramPrefix marks the ariguard tracepoint programs.
const ProgramPrefix = "sw_"

// ForkProgram records parent->child on sched_process_fork to populate AG_PPID (process ancestry).
const ForkProgram = "trace_fork"

// ArgvPrograms capture exec argv (B3) as a second program on the execve/execveat tracepoints — kept
// separate from sw_execve/sw_execveat so the bounded read loop has its own verifier budget.
var ArgvPrograms = map[string]string{
	"sw_execve_argv":   "sys_enter_execve",
	"sw_execveat_argv": "sys_enter_execveat",
}

// LSMProgramPrefix marks the ariguard BPF LSM programs: the -EPERM deny programs and the S.2
// re-check programs.
const LSMProgramPrefix = "lsm_"

// RecheckPrograms write, per syscall, the record the S.2 LSM re-check reads (TOCTOU): which rules
// sys_enter advanced and the raw argument registers. Each runs before sw_<hook> on its tracepoint,
// so Attach attaches it first, and only when a consumer in RecheckConsumers is loaded.
var RecheckPrograms = map[uint32]string{
	fsm.HookOpenat:   "sw_openat_recheck",
	fsm.HookExecve:   "sw_execve_recheck",
	fsm.HookExecveat: "sw_execveat_recheck",
	fsm.HookConnect:  "sw_connect_recheck",
}

// RecheckConsumers are the LSM programs that re-check a hook's pointer predicates on the kernel's
// copy. connect has two: AF_INET in socket_connect, AF_UNIX (the server's bound name) in
// unix_stream_connect.
var RecheckConsumers = map[uint32][]string{
	fsm.HookOpenat:   {"lsm_file_open"},
	fsm.HookExecve:   {"lsm_bprm_check"},
	fsm.HookExecveat: {"lsm_bprm_check"},
	fsm.HookConnect:  {"lsm_socket_connect", "lsm_unix_connect"},
}

// RecheckFields are the kernel struct members the re-check programs read; their offsets go into
// the AG_OFF_* globals (.rodata) before load. Size 0: a flexible array member.
var RecheckFields = []telemetry.Field{
	{Var: "AG_OFF_FILE_F_PATH", Struct: "file", Names: []string{"f_path"}, Size: 16},
	{Var: "AG_OFF_BPRM_FILE", Struct: "linux_binprm", Names: []string{"file"}, Size: 8},
	{Var: "AG_OFF_BPRM_FILENAME", Struct: "linux_binprm", Names: []string{"filename"}, Size: 8},
	{Var: "AG_OFF_UNIX_SOCK_ADDR", Struct: "unix_sock", Names: []string{"addr"}, Size: 8},
	{Var: "AG_OFF_UNIX_ADDRESS_NAME", Struct: "unix_address", Names: []string{"name"}, Size: 0},
}

// recheckNeeds lists the RecheckFields each re-check program cannot run without.
var recheckNeeds = map[string][]string{
	"lsm_file_open":    {"AG_OFF_FILE_F_PATH"},
	"lsm_bprm_check":   {"AG_OFF_FILE_F_PATH", "AG_OFF_BPRM_FILE", "AG_OFF_BPRM_FILENAME"},
	"lsm_unix_connect": {"AG_OFF_UNIX_SOCK_ADDR", "AG_OFF_UNIX_ADDRESS_NAME"},
}

// Coverage levels of the S.2 re-check for a hook.
const (
	CoverageKernel  = "kernel"  // pointer predicates re-checked on the kernel's copy
	CoveragePartial = "partial" // some consumers missing (connect: AF_INET or AF_UNIX only)
	CoverageUser    = "user"    // sys_enter only: user memory, exposed to TOCTOU
)

// RecheckCoverage returns the coverage level of every re-checked hook, by hook name, given which
// record programs and LSM consumers are attached.
func RecheckCoverage(recordAttached map[uint32]bool, lsmAttached map[string]bool) map[string]string {
	out := make(map[string]string, len(RecheckPrograms))
	for hook := range RecheckPrograms {
		n := 0
		for _, c := range RecheckConsumers[hook] {
			if lsmAttached[c] {
				n++
			}
		}
		switch {
		case !recordAttached[hook] || n == 0:
			out[hooks.Name(hook)] = CoverageUser
		case n < len(RecheckConsumers[hook]):
			out[hooks.Name(hook)] = CoveragePartial
		default:
			out[hooks.Name(hook)] = CoverageKernel
		}
	}
	return out
}
