package fsm

import "unsafe"

// Mirror of bpf/ariguard-common (ABI v3). Struct and field names must match the
// Rust ones (case and underscores aside): btf_test.go compares them with the object.

// StateInitial is the state every rule starts in.
const StateInitial uint32 = 0

// Mitigation actions, ordered by severity.
const (
	ActionObserve  uint32 = 0
	ActionThrottle uint32 = 1
	ActionDeny     uint32 = 2
	ActionKill     uint32 = 3
	// ActionToctouMismatch is audit-only: the sys_enter (user memory) and LSM (kernel copy)
	// views of a pointer argument disagreed (S.2). Never a transition action.
	ActionToctouMismatch uint32 = 4
)

// Hook points: one syscalls/sys_enter_<name> tracepoint program each.
const (
	HookOpenat      uint32 = 0
	HookSetns       uint32 = 1
	HookUnshare     uint32 = 2
	HookMount       uint32 = 3
	HookExecve      uint32 = 4
	HookPtrace      uint32 = 5
	HookConnect     uint32 = 6
	HookDup2        uint32 = 7
	HookDup3        uint32 = 8
	HookMemfdCreate uint32 = 9
	HookExecveat    uint32 = 10
	HookFsmount     uint32 = 11
	HookMoveMount   uint32 = 12
	HookInitModule  uint32 = 13
	HookFinitModule uint32 = 14
	HookBPF         uint32 = 15
	NumHooks        uint32 = 16
)

// Whose state a rule tracks.
const (
	ScopeCgroup  uint32 = 0
	ScopeProcess uint32 = 1
)

// Path predicates.
const (
	PathAny       uint32 = 0
	PathPrefix    uint32 = 1 // NUL-terminated string at the argument pointer
	PathSunPrefix uint32 = 2 // sockaddr_un.sun_path at the argument pointer
	PathInet      uint32 = 3 // sockaddr is AF_INET and not loopback (connect); no pattern
)

// An AuditRecord for a syscall whose path or sockaddr argument could not be read (S.1).
const (
	EventUnreadable uint32 = 0xFFFFFFFF
	RuleNone        uint32 = 0xFFFFFFFF
)

// Argument predicates.
const (
	ArgAny      uint32 = 0
	ArgEq       uint32 = 1
	ArgLe       uint32 = 2
	ArgMaskAny  uint32 = 3 // (arg & value) != 0
	ArgMaskNone uint32 = 4 // (arg & value) == 0
)

// NoArg marks an unused argument index.
const (
	NoArg          uint32 = 0xFFFFFFFF
	MaxSyscallArgs uint32 = 6
)

const (
	PatternLen         = 32 // buffer size; patterns are at most PatternLen-1 bytes. 32 (not 64) keeps the per-hook match loop within the verifier budget at MaxBindingsPerHook=14 (14*32 stays within the known-good 8*64).
	CommLen            = 16
	MaxBindingsPerHook = 14 // ABI mirror of bpf/ariguard-common (bundle-wide per-hook budget)
)

// Fixed map capacities (zero-allocation budget, set at load time).
const (
	MaxRules            uint32 = 16
	MaxTransitions      uint32 = 1024
	MaxTrackedWorkloads uint32 = 16384
)

// AuditRingBytes is the byte size of AG_AUDIT; mirrors AUDIT_RING_BYTES in bpf/ariguard-ebpf.
const AuditRingBytes = 256 * 1024

// AuditPrioRingBytes is the byte size of AG_AUDIT_PRIO, the ring for kill and deny records (S.3);
// mirrors AUDIT_PRIO_RING_BYTES.
const AuditPrioRingBytes = 64 * 1024

// AG_SEQ indices: the next per-CPU sequence number of each audit ring.
const (
	SeqAudit     uint32 = 0
	SeqAuditPrio uint32 = 1
	NumSeq       uint32 = 2
)

// BPFMapBytes is the pre-allocated, constant memory budget of the AG_* contract
// maps: for each map, max_entries * (key_size + value_size), from the fixed specs
// here (plus the audit ring's byte size). It does not vary with the number of
// tracked workloads.
func BPFMapBytes() uint64 {
	const u32 = 4 // array map key width
	var (
		fsmKey       = uint64(unsafe.Sizeof(FsmKey{}))
		fsmState     = uint64(unsafe.Sizeof(FsmState{}))
		transition   = uint64(unsafe.Sizeof(Transition{}))
		hookBindings = uint64(unsafe.Sizeof(HookBindings{}))
		rule         = uint64(unsafe.Sizeof(Rule{}))
		policy       = uint64(unsafe.Sizeof(Policy{}))
	)
	total := uint64(0)
	total += uint64(MaxTrackedWorkloads) * (fsmKey + fsmState) // AG_STATE
	total += uint64(MaxTransitions) * (u32 + transition)       // AG_TRANSITIONS
	total += uint64(NumHooks) * (u32 + hookBindings)           // AG_BINDINGS
	total += uint64(MaxRules) * (u32 + rule)                   // AG_RULES
	total += 1 * (u32 + policy)                                // AG_POLICY
	total += uint64(MaxTrackedWorkloads) * (8 + 1)             // AG_PODS (u64 -> u8)
	total += uint64(NumMetrics) * (u32 + 8)                    // AG_METRICS (u64 per index)
	total += 1 * (u32 + uint64(PatternLen))                    // AG_SCRATCH ([u8; PatternLen])
	total += AuditRingBytes                                    // AG_AUDIT
	total += AuditPrioRingBytes                                // AG_AUDIT_PRIO
	total += uint64(NumSeq) * (u32 + 8)                        // AG_SEQ
	return total
}

// AG_METRICS per-CPU counter indices.
const (
	MetricEvents       uint32 = 0
	MetricKills        uint32 = 1
	MetricAuditDropped uint32 = 2
	MetricDenies       uint32 = 3
	MetricReadFailed   uint32 = 4
	MetricToctou       uint32 = 5
	MetricPrioDropped  uint32 = 6
	NumMetrics         uint32 = 7
)

// FsmKey keys AG_STATE; ID is the cgroup id or the tgid per the rule's scope. 16 bytes.
type FsmKey struct {
	ID   uint64
	Rule uint32
	_    uint32
}

// FsmState is the current state of one (workload, rule) pair. 16 bytes.
type FsmState struct {
	State     uint32
	LastEvent uint32
	UpdatedNs uint64
}

// Transition is one table cell: (state, event) -> (next_state, action). 8 bytes.
type Transition struct {
	NextState uint32
	Action    uint32
}

// Binding raises Event in Rule when its hook fires and both predicates hold.
// Same layout on the wire and in the kernel map. 72 bytes.
type Binding struct {
	Hook     uint32
	Rule     uint32
	Event    uint32
	PathArg  uint32
	PathKind uint32
	PathLen  uint32
	ArgIndex uint32
	ArgOp    uint32
	ArgValue uint64
	Pattern  [PatternLen]byte
}

// HookBindings is the AG_BINDINGS value, indexed by hook (size = 8 + MaxBindingsPerHook*sizeof(Binding)).
type HookBindings struct {
	Count   uint32
	_       uint32
	Entries [MaxBindingsPerHook]Binding
}

// Rule is one AG_RULES entry; its cells start at TransBase in AG_TRANSITIONS. 32 bytes.
type Rule struct {
	NumStates    uint32
	NumEvents    uint32
	TransBase    uint32
	Scope        uint32
	TerminalFrom uint32
	_            uint32
	WindowNs     uint64
}

// Policy is AG_POLICY[0]; NumRules = 0 disables evaluation. Enforce = 1 applies
// mitigations, 0 is detect-only (dry run). Deny = 1 lets the LSM programs refuse a syscall
// with -EPERM. 16 bytes.
type Policy struct {
	NumRules uint32
	Enforce  uint32
	Deny     uint32
	_        uint32
}

// AuditRecord is emitted on a state change or a non-observe action: kill and deny records to
// AG_AUDIT_PRIO, the rest to AG_AUDIT. Seq is the ring's per-CPU sequence number (S.3). 80 bytes.
type AuditRecord struct {
	CgroupID  uint64
	TsNs      uint64
	Pid       uint32
	Hook      uint32
	Rule      uint32
	Event     uint32
	FromState uint32
	ToState   uint32
	Action    uint32
	Enforced  uint32
	Comm      [CommLen]byte
	Seq       uint64
	CPU       uint32
	_         uint32
}

// ConnDst mirrors the AG_CONNDST value: the observed IPv4 connect destination of a tgid (B3),
// IP and port in network byte order. The agent reads it to attach dst_ip:dst_port to connect
// audit events; a dedicated map keeps the kernel capture out of the hot path.
type ConnDst struct {
	IP   uint32
	Port uint16
	Pad  uint16
}

// PathVal mirrors the AG_PATH value: the observed path of the last path-matching event for a tgid
// (B3). Len is the string length (no NUL), capped at PatternLen-1; Buf is the NUL-terminated prefix.
// The agent reads it to attach the concrete path IOC to path-bearing audit events.
type PathVal struct {
	Len uint32
	Pad uint32
	Buf [PatternLen]byte
}

// MaxArgs / ArgLen mirror the eBPF argv-capture limits (ariguard-common MAX_ARGS / ARG_LEN).
const (
	MaxArgs = 5
	ArgLen  = 32
)

// ArgvVal mirrors the AG_ARGV value: up to MaxArgs NUL-terminated exec argv entries (B3), each capped
// at ArgLen-1 bytes, with Argc the number present. The agent joins them into the command line.
type ArgvVal struct {
	Argc uint32
	Pad  uint32
	Args [MaxArgs][ArgLen]byte
}

// LearnRecord mirrors the AG_LEARN ring value: one hooked syscall of an opt-in learn-mode cgroup
// (F11). The agent assembles these per (cgroup, tgid) into full-syscall traces for the rulegen loop.
type LearnRecord struct {
	CgroupID uint64
	TsNs     uint64
	Pid      uint32
	Hook     uint32
}
