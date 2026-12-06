# Architecture

> Expanded design notes. The high-level overview lives in the root [README](../README.md).

## Components

| Component | Language | Role |
|---|---|---|
| `bpf/` | Rust (Aya) | In-kernel FSM engine, syscall hooks, zero-allocation maps |
| `agent/` | Go (cilium/ebpf) | Per-node loader, map manager, telemetry pump (no decisions) |
| `control-plane/` | Go (controller-runtime) | CRDs, policy distribution, audit aggregation |
| `compiler/` | Python | Threat intel → transition tables (ML / LLM), offline |
| `proto/` | protobuf | gRPC contract: agent ↔ control-plane |

## The ABI boundary (critical)

`bpf/ariguard-common` is the single source of truth for map key/value layouts and the
state/event/action enums. The Go mirror in `pkg/fsm` must match it byte-for-byte.

**Resolved (phase 0 gate):** the Go agent (cilium/ebpf v0.22) loads the Rust object
(aya-ebpf 0.3, bpf-linker 0.12) unchanged. Maps are BTF-style (`#[btf_map]`, `.maps`
section), so bpftool and cilium/ebpf see typed keys and values, and every `Put` is checked
against the map's value size. The Go structs stay hand-mirrored in `pkg/fsm`, guarded by
size/offset tests (bpf2go does not apply to a Rust object). Linker flags `--btf` and
`--disable-expand-memcpy-in-order` are required; see [bpf/README.md](../bpf/README.md).

## Data flow

1. `compiler/` turns rules into a transition table.
2. `control-plane/` stores it (CRD) and pushes it to agents over gRPC.
3. `agent/` writes the table into the kernel `ARRAY` map (hot swap, no reload).
4. Kernel programs advance per-cgroup state on each hooked syscall and mitigate in place.
5. Audit events flow back up through the ring buffer → agent → control plane.

## Phase 1 decisions

| # | Decision | Why |
|---|---|---|
| D1 | Events come from per-syscall tracepoints `syscalls/sys_enter_*` (one program per hook) | stable ABI; enforcement moves to BPF LSM in phase 2 |
| D2 | Hooks: `openat`, `setns`, `unshare`, `mount`, `execve`, `ptrace` — no `open` | `open` does not exist on arm64 (Apple Silicon dev VM) |
| D3 | Events are gated by bindings (hook → event + optional path prefix) | without predicates every `openat` would trip the FSM |
| D4 | State expires after `window_ns` without progress (back to `normal`) | a chain must complete within a time window; cuts false positives |
| D5 | State map is a preallocated `HASH` (`MAX_TRACKED_WORKLOADS`, `--fsm-state-capacity`); the agent sweeps dead entries | fixed memory; an LRU let a process flood evict an in-progress chain (S.4) |
| D6 | Path buffer lives in a per-CPU scratch map, not on the stack | 512 B stack limit; keeps the hot path allocation-free |
| D7 | In phase 1 the agent runs as a plain binary on the VM, not as a DaemonSet | shortest dev loop; DaemonSet lands with `DEP-1.1` |
| D8 | Track every non-root cgroup; per-pod selection comes later | kind pods are nested cgroups of the VM kernel; good enough for detection |
| D9 | The agent opens a bare perf event per online CPU for each attached tracepoint | some kernels (7.0-azure, AKS) run syscall tracepoint programs only on CPUs with a perf event open; `link.Tracepoint` opens one on CPU 0 |

Known limitation (documented for the thesis): tracepoint path matching sees the
user-supplied string, so relative paths and symlinks bypass it. Phase 2 moves file
matching to `lsm/file_open` with `bpf_d_path` (resolved paths).

### Kernel object contract

Program and map names are the contract between `bpf/` and `agent/`.

| Kind | Name | Type / attach point | Key → value |
|---|---|---|---|
| program | `sw_openat` … `sw_ptrace` | tracepoint `syscalls/sys_enter_<hook>` | — |
| map | `AG_STATE` | `HASH`, `MAX_TRACKED_WORKLOADS` | `FsmKey` → `FsmState` |
| map | `AG_TRANSITIONS` | `ARRAY`, `MAX_TRANSITIONS` | `u32` index → `Transition` |
| map | `AG_BINDINGS` | `ARRAY`, `NUM_HOOKS` | `u32` hook → `HookBindings` |
| map | `AG_DIMS` | `ARRAY`, 1 | `0` → `Dims` |
| map | `AG_AUDIT` | `RINGBUF`, 256 KiB | `AuditRecord` stream |
| map | `AG_SCRATCH` | `PERCPU_ARRAY`, 1 | `0` → `[u8; PATTERN_LEN]` |
| program | `sw_<hook>_recheck` for openat, execve, execveat, connect | tracepoint `syscalls/sys_enter_<hook>`, attached before `sw_<hook>` | — |
| program | `lsm_file_open`, `lsm_bprm_check`, `lsm_socket_connect`, `lsm_unix_connect` | BPF LSM, re-check on the kernel's copy ([S.2](s2-toctou-recheck.md)) | — |
| map | `AG_RECHECK` | `LRU_HASH`, `MAX_TRACKED_WORKLOADS` | `pid_tgid` → `{hook, done, ts, args[6]}` |
| map | `AG_KBUF` | `PERCPU_ARRAY`, 2 | `0` → kernel path, `1` → exec name (4 KiB each) |
| map | `AG_RCARGS` | `PERCPU_ARRAY`, 1 | `0` → the record's `args[6]` |
| map | `AG_AUDIT_PRIO` | `RINGBUF`, 64 KiB | kill and deny `AuditRecord`s ([S.3](s3-event-loss.md)) |
| map | `AG_SEQ` | `PERCPU_ARRAY`, 2 | ring (`0` `AG_AUDIT`, `1` `AG_AUDIT_PRIO`) → next sequence number |

Transition index = `state * num_events + event`. An empty `AG_DIMS` means no policy:
programs return immediately.

### Policy bundle format v2

What the compiler emits and the agent loads. All little-endian.

```
Header (32 B): magic u32 = 0x53544254 ("STBT"), version u32 = 2,
               num_states u32, num_events u32, num_bindings u32, reserved u32 = 0,
               window_ns u64
Transitions:   num_states * num_events × Transition (8 B), row-major
Bindings:      num_bindings × Binding (80 B), same layout as the kernel struct
```

Limits checked by both compiler and agent: `num_states * num_events ≤ MAX_TRANSITIONS`,
`≤ MAX_BINDINGS_PER_HOOK` bindings per hook, `pattern_len ≤ PATTERN_LEN`.

## Phase 1.5 decisions

Phase 1.5 turns the single hard-wired chain into a generic engine: several rules at once,
argument predicates, more hooks. It replaces the phase 1 ABI (v2) and bundle (v2) with v3.

| # | Decision | Why |
|---|---|---|
| E1 | A policy holds up to `MAX_RULES` rules, evaluated together | one detector per kill chain, all active at once |
| E2 | State is kept per (workload, rule): `FsmKey { id, rule }` | rules do not overwrite each other's progress |
| E3 | Each rule has a scope: `cgroup` (all processes of a container) or `process` (one tgid) | escapes span processes; a reverse shell is one process, and per-process state cuts false positives |
| E4 | One syscall can raise events in several rules; within a rule the first matching binding wins | `execve("/bin/sh")` is a step of two different chains |
| E5 | Bindings carry a path predicate (`PATH_PREFIX`, `PATH_SUN_PREFIX`) and an argument predicate (`EQ`, `LE`, `MASK_ANY`, `MASK_NONE`) on any syscall argument by index | the kernel stays generic: no per-hook code, everything comes from the bundle |
| E6 | Runtime-socket access is also matched on `connect` to a unix socket (`sockaddr_un.sun_path`) | real clients (`curl --unix-socket`, docker CLI) connect; only `cat` uses `openat` |
| E7 | `mount` ignores propagation-only changes (`MS_SHARED`, `MS_PRIVATE`, `MS_SLAVE`, `MS_UNBINDABLE`); `fsmount` and `move_mount` count as mounts | fixes `unshare -m` walking a chain by itself; closes the new-mount-API gap (`BPF-1.9`) |
| E8 | States at or after `terminal_from` never expire | `compromised` must not silently return to the initial state |
| E9 | State transitions are atomic: insert with `BPF_NOEXIST`, advance with compare-and-swap on `state` | no skipped or doubled step when one workload runs on several CPUs |
| E10 | Patterns are at most `PATTERN_LEN - 1` bytes | the scratch buffer holds the NUL; a full-length pattern could never match. `MAX_BINDINGS_PER_HOOK` is 14 (the 5.15 verifier ceiling: 15–16 fail to load, the loop's iteration count drives verifier-state growth) and `PATTERN_LEN` is 32 (14 iterations at 64 also fail 5.15) |
| E11 | State, event and rule names travel in the bundle metadata, not in the ABI | rules define their own states; the kernel only sees numbers |
| E12 | Audit records carry `comm`; the agent adds namespace, pod and container | readable audit; the checker can assert on pod names |
| E13 | The engine must verify on every kernel in the CI matrix (5.15 → stable): bounded loops only, no `bpf_loop`, no kfuncs | the CI kernel gate is blocking |
| E14 | A hook whose tracepoint does not exist on the running kernel is skipped with a warning (e.g. `dup2` on arm64) | one object for every architecture |

### Kernel object contract (v3)

| Kind | Name | Type, capacity | Key → value |
|---|---|---|---|
| program | `sw_<hook>` for the 16 hooks | tracepoint `syscalls/sys_enter_<hook>` | — |
| map | `AG_POLICY` | `ARRAY`, 1 | `0` → `Policy` |
| map | `AG_RULES` | `ARRAY`, `MAX_RULES` | rule → `Rule` |
| map | `AG_TRANSITIONS` | `ARRAY`, `MAX_TRANSITIONS` | `trans_base + state * num_events + event` → `Transition` |
| map | `AG_BINDINGS` | `ARRAY`, `NUM_HOOKS` | hook → `HookBindings` (up to 8) |
| map | `AG_STATE` | `HASH`, `MAX_TRACKED_WORKLOADS` | `FsmKey` → `FsmState` |
| map | `AG_AUDIT` | `RINGBUF`, 256 KiB | `AuditRecord` (80 B; `seq`, `cpu` since S.3) |
| map | `AG_SCRATCH` | `PERCPU_ARRAY`, 1 | `0` → `[u8; PATTERN_LEN]` |

Hooks, in id order: `openat setns unshare mount execve ptrace connect dup2 dup3
memfd_create execveat fsmount move_mount init_module finit_module bpf`. Syscall
argument `i` is read from the tracepoint record at offset `16 + 8 * i`.

Per syscall, a program: reads `AG_POLICY` (returns if no rules); skips the root cgroup;
walks the hook's bindings; for each binding whose rule has not matched yet and whose
predicates hold, applies one transition in that rule: key by scope, expire if allowed,
read the cell, update the state atomically, emit an `AuditRecord` if the state changed
or the action is not `observe`.

Hot swap: `AG_POLICY = {0}` → `AG_RULES` → `AG_TRANSITIONS` → `AG_BINDINGS` (all 16
hooks) → `AG_POLICY = {num_rules}`.

### Policy bundle format v3

```
Header (32 B):  magic u32 = 0x53544254 ("STBT"), version u32 = 3,
                num_rules u32, num_transitions u32, num_bindings u32, meta_len u32,
                reserved u64 = 0
Rules:          num_rules × Rule (32 B)
Transitions:    num_transitions × Transition (8 B); rule r owns
                [trans_base, trans_base + num_states * num_events), row-major
Bindings:       num_bindings × Binding (104 B), same layout as the kernel struct
Metadata:       meta_len bytes of UTF-8 JSON, compact, sorted keys:
                {"rules":[{"events":[…],"name":"…","scope":"cgroup|process","states":[…]}]}
```

Limits checked by both compiler and agent: `num_rules ≤ MAX_RULES`, `num_transitions ≤
MAX_TRANSITIONS`, rule ranges inside the table, `terminal_from ≤ num_states`, ≤ 8
bindings per hook, `binding.rule < num_rules`, `binding.event < rule.num_events`,
`path_len ≤ PATTERN_LEN - 1` (and > 0 for a path predicate), argument indexes `< 6` or
`NO_ARG`, known scope, path kind and argument operator.

### Rule file schema v3

One rule per file in `compiler/rules/`; the compiler links all of them into one bundle.

```yaml
name: container-escape
scope: cgroup                # cgroup | process
window_seconds: 30
states: [normal, suspicious, escalating, breakout_imminent, compromised]
terminal: [compromised]      # optional, must be a suffix of states
events:
  runtime_socket_open:
    - hook: openat
      path_prefix: [/run/containerd/containerd.sock, /var/run/docker.sock, /run/docker.sock]
    - hook: connect
      sun_path_prefix: [/run/containerd/containerd.sock, /var/run/docker.sock, /run/docker.sock]
  host_mount:
    - hook: mount
      arg: {index: 3, mask_none: 0x1E0000}   # not propagation-only
    - hook: fsmount
    - hook: move_mount
transitions:
  - {from: normal, event: runtime_socket_open, to: suspicious, action: observe}
```

The compiler knows each hook's path argument (`openat` 1, `execve` 0, `execveat` 1,
`mount` 1, `memfd_create` 0, `connect` 1 for `sun_path_prefix`); a path predicate on a
hook without one is an error. `arg` takes exactly one of `eq`, `le`, `mask_any`,
`mask_none`.

## Phase 2 decisions — synchronous mitigation (kill-based)

Phase 1.5 detects; Phase 2 acts. This branch (`feat/mitigation`) adds **kill-based
enforcement** from the existing tracepoint engine plus the safety machinery it requires.
`-EPERM` deny via BPF LSM is a separate, additive follow-up (the ABI already carries
`ACTION_DENY`; nothing here blocks it).

| # | Decision | Why |
|---|---|---|
| F1 | Enforce by `bpf_send_signal(SIGKILL)` from the tracepoint engine | a tracepoint cannot deny a syscall, but it can kill the current task; highest-value, lowest-risk enforcement, no new attach surface |
| F2 | Only pod cgroups are mitigation candidates | detection runs for every cgroup, but a KILL only fires when the workload's cgroup is in `AG_PODS`, so the node's own runtime/systemd cgroups can never be killed (closes the Phase 1.5 host false-positive at the enforcement layer) |
| F3 | Global enforce switch in `Policy.enforce` (0 = detect-only, 1 = enforce) | run dry (actions recorded, nothing applied), then flip to enforcing; the demo shows both. Default 0 (safe) |
| F4 | Atomic transition before enforcing: CAS on `FsmState.state` | replaces last-writer-wins (E9); only the committed winner enforces, so a concurrent syscall can't skip the step that triggers the kill |
| F5 | KILL fires only when `enforce==1` AND the committed transition's action is `kill` AND the cgroup ∈ `AG_PODS` | `throttle`/`deny` stay audit-only on this branch; `deny` becomes real with the LSM follow-up |
| F6 | `dup2` has no tracepoint on arm64 | glibc maps `dup2`→`dup3` there (already covered); LSM coverage is a follow-up |
| F7 | Per-CPU metrics map `AG_METRICS` | events / kills / dropped-audit / denies / read-failure / TOCTOU counters, read by the agent and exposed as Prometheus metrics |

### ABI additions (v3.1, additive — no existing field moves)

- `Policy._pad` → `enforce: u32` (same 8-byte layout).
- `AuditRecord._pad` → `enforced: u32` (1 when a mitigation was applied; same 64-byte layout).
- New map `AG_PODS`: `LRU_HASH`, key `u64` cgroup id → `u8` present; the agent populates it
  from `podmeta` (every tracked pod cgroup) and prunes on pod deletion.
- New map `AG_METRICS`: `PERCPU_ARRAY` of `u64` counters (indices: events, kills, audit_dropped).

Mirrored in `pkg/fsm`; the `btf_test.go` size/offset checks extend to the new fields and maps.

### Enforcement path (kernel)

After the committed transition (F4): if `policy.enforce == 1`, `action == ACTION_KILL`, and
`AG_PODS` contains the cgroup id, call `bpf_send_signal(SIGKILL)` and set `enforced = 1` on
the audit record; bump the `AG_METRICS` kill counter. Everything else is unchanged from
Phase 1.5 — detection, audit and the dry-run path are identical whether or not enforcement
is on.

## Tier B capture — process ancestry and container image

Added for the incident-investigation console (see
[docs/incident-investigation-plan.md](incident-investigation-plan.md)):

- **`ppid` (process ancestry).** `AuditRecord` gains a `ppid: u32`, growing the record from
  **64 to 72 bytes**. The kernel reads `task_struct->real_parent->tgid` via CO-RE, using
  `vmlinux` bindings generated from the kernel's BTF (`bpf/ariguard-ebpf/src/vmlinux.rs`,
  committed, auto-generated with `aya-tool`). The agent builds a process tree from it.
- **Container image + digest.** Agent-only, no kernel change: the agent resolves the image from
  the pod object and emits `image` / `image_id` per event, which the sink stores.

Mirrored in `pkg/fsm`; the size/offset checks extend to the new `ppid` field.

## Tier C1 — autonomous workload isolation

The in-kernel kill/deny stops the offending **process**; it does not contain the **workload** —
a pod can keep running (and its egress/ingress open) after a confirmed kill. Tier C1 closes that
gap with no new kernel work: it is pure agent/control-plane (see
[docs/tier-c-plan.md](tier-c-plan.md)).

- **Trigger.** The ringbuf audit stream drives an `audit.Reactor` interface. On a confirmed
  terminal mitigation — an `AuditRecord` with `enforced == 1` and action `kill` or `deny` — the
  agent's responder (`agent/internal/responder`) quarantines that pod, once. The pod identity is
  already resolved from `podmeta` (namespace/pod). The reactor runs off the audit drain, so it is
  non-blocking and never on the kernel data path.
- **Quarantine action.** The responder labels the pod `ariguard.io/quarantine=true` and adds the
  annotations `ariguard.io/quarantine-rule` and `ariguard.io/quarantined-at`. In mode `on` it also
  creates a namespace-scoped deny-all NetworkPolicy named `ariguard-quarantine` (podSelector
  `ariguard.io/quarantine=true`, `policyTypes: Ingress, Egress`, no ingress/egress rules = deny
  all). This cuts egress (C2 callback, exfiltration), ingress and lateral movement while leaving
  the pod running for investigation (isolate-don't-destroy).
- **Gating + safety.** `--isolate=off|dryrun|on`; `dryrun` labels only, no NetworkPolicy. It is
  idempotent (a pod is quarantined once), never isolates system namespaces (`kube-system`,
  `kube-public`, `kube-node-lease`, plus AriGuard's own from `--protected-namespaces`, default
  `ariguard-system`; the chart passes the agent and console namespaces), and honors muted pods — the same allowlist
  spirit as the F2 pod-gating.
- **Wiring + reporting.** The agent gets a `--isolate` flag; each quarantine is reported to the
  console via `POST /api/v1/quarantine`.
- **CNI caveat.** NetworkPolicy is enforced by the CNI (Cilium/Calico). kindnet (kind's default)
  does **not** enforce it, so on kind the policy object is created but traffic is not actually
  blocked. AriGuard does not depend on Cilium — where the CNI ignores NetworkPolicy, the
  `--isolate-fallback=evict` escape hatch cuts the network by deleting the pod (see the lifecycle
  section below).

### RBAC additions

The agent ClusterRole gains `pods: get,patch,delete` (delete for `--isolate-fallback=evict`) and
`networking.k8s.io/networkpolicies: get,list,create,update`
(`deploy/k8s/base/rbac.yaml` + Helm). Deploy wiring: Helm value `agent.isolate` (default `"off"`)
appends `--isolate=<mode>`; a new kustomize overlay `deploy/k8s/overlays/isolate` runs
`--enforce --isolate=on`.

### Console

Ingest `POST /api/v1/quarantine` writes a `quarantine` table; read `GET /api/quarantine`. A
`quarantined` boolean is added to `/api/triage` and `/api/incidents`, surfaced as an `ISOLATED`
badge in the Triage and Incidents UI.

### Quarantine lifecycle (F6)

Isolation is reversible and has an escape hatch for CNIs that can't enforce NetworkPolicy.

- **Release = mute.** The mute allowlist (F5) is the single operator lever. The responder runs a
  `ReleaseLoop` (same interval as the mute poll) that un-quarantines any pod now muted: it removes
  the `ariguard.io/quarantine` label and annotations, so the pod drops out of the deny-all
  NetworkPolicy's selector (the namespace policy stays, it only affects labeled pods), clears the
  pod from `seen` (a later offense can re-quarantine), and reports the release. There is **no new
  operator endpoint** — the operator mutes a pod (UI: Workloads row menu → mute) to release it.
- **Release reporting.** The agent sends `POST /api/v1/quarantine` with `released: true`; ingest
  flips the row's `released` flag (keeping its `rule`/`mode` for history). `quarantinedKeys`
  excludes released rows, so the `ISOLATED` badge clears in Triage/Incidents.
- **Evict fallback.** `--isolate-fallback=off|evict` (Helm `agent.isolateFallback`). With `evict`,
  mode `on` additionally deletes the quarantined pod after the label + NetworkPolicy, so its network
  connections are cut now on CNIs that ignore NetworkPolicy (kindnet). A controller-managed pod is
  recreated clean; if it re-offends the kernel kill fires again. Destructive, so it is opt-in and
  off by default (the default keeps the isolate-don't-destroy stance). Eviction needs `pods: delete`
  in the agent ClusterRole.

## Tier C2 — actor correlation

Console-only, no kernel/agent change: it reuses the incident-group materialization (now carrying
`image_id`/`image`/`comm`) and the container image + digest captured in Tier B1.

- **`GET /api/actors`** clusters incident groups by **container image digest** (`image_id`): the
  same compromised image seen across many pods and namespaces is one actor — a campaign by payload,
  not by rule — sorted widest-spread (most pods) first. Each actor carries its image + digest,
  incidents, pods, namespaces, nodes, killed/blocked/detected counts, the `rules[]` it triggered,
  the `comms[]`, and `affected_namespaces[]`. The frontend **Actors** page is one row per actor,
  wide-spread rows accented.

## Tier C3 — actor spread (inferred)

Also console-only, on existing incident data. **Naming (F3):** this is *inferred* spread — the same
compromised image appearing across namespaces over time — **not** observed network movement. That is
F2 below ("network pivots"); the Lateral page shows both, clearly separated.

- **`GET /api/lateral`** reconstructs attacker spread as **per-actor trails**: for each actor
  (container image digest) it returns the distinct namespaces that actor reached in first-seen order
  (`path`, earliest-first), `hops` (len(path) − 1; 0 = no lateral movement), plus its namespaces,
  pods, incidents, killed/blocked counts, the `rules[]` it triggered and first/last seen; actors
  sort movers-first. The response is `{ actors: [...], namespaces: [...] }`, the namespace list
  feeding the filter. The frontend **Lateral** page is an actor-centric, filterable view (not a
  single graph): an explainer intro; Actor + Namespace dropdowns and a "Moved only" toggle (default
  on, hops ≥ 1); a list of actors, each row rendering the actor's namespace path as chips with arrows
  (ns-a → ns-b → ns-c) with hops/namespaces/pods/incidents, killed/blocked badges, rules and
  first/last seen; and a focused inline-SVG path diagram (a left→right line of the namespaces) shown
  only when a single actor is selected.

## Tier B3 — observed connect destination

The first observed-value IOC: the IPv4 destination of a `connect`. Captured verifier-safely the same
way as `ppid` — a dedicated map, **not** by widening the shared hot-path handler (which is already at
the 5.15 verifier's complexity limit; threading the value through `advance` and growing the
`AuditRecord` pushed the connect program over `BPF_COMPLEXITY_LIMIT_INSNS`).

- **`AG_CONNDST`** (`LRU_HASH`, `MAX_TRACKED_WORKLOADS`, key `u32` tgid → `ConnDst{ip u32, port u16}`,
  network byte order). Written **only** by `sw_connect`, which reads the first 8 bytes of the
  `sockaddr` (one `bpf_probe_read_user`) and stores the IPv4 dst before calling the shared handler.
- The agent reads `AG_CONNDST[tgid]` for each `connect` audit event (like `AG_PPID`) and adds
  `dst_ip` (dotted) + `dst_port` (host order) to the JSON. The `AuditRecord` ABI is unchanged.
- Keyed by tgid, so a later connect on the same tgid can overwrite it — acceptable for an IOC, the
  same tradeoff as the `ppid` fork map.

## F2 — observed lateral movement (real pod→pod edges)

Turns the B3 connect destination into observed network movement, not inference (contrast C3 above).

- **Agent-side resolution (same node).** `podmeta` watches only its own node's pods (an informer with
  `spec.nodeName=$NODE_NAME`: one LIST + WATCH, no polling) and keeps an **IP→pod index** from their
  `status.podIP(s)` (host-network and finished pods are skipped — their IP is not the pod's). A
  `connect` to a pod on the same node is tagged `dst_pod`/`dst_ns` in the stream; the hot kernel path
  is untouched.
- **Console-side resolution (other nodes).** Every agent posts its local pods' IPs (`POST
  /api/v1/pods`, on change and every 30 s) into `pod_ips`. An audit event whose `dst_ip` the agent
  could not resolve is matched against it on ingest; an inventory that arrives later back-fills the
  last 10 minutes. A match only counts when the event is not older than the pod's start, so a reused
  IP is not attributed to a later pod. No agent watches pods on other nodes.
- **Console.** `audit_events` gains `dst_pod`/`dst_ns` columns (in-place migration). **`GET /api/edges`**
  aggregates distinct observed **src pod → dst pod** edges in the window: connection count, ports,
  rules, first/last seen, and a `cross_ns` flag (src and dst in different namespaces = real lateral
  reach). Cross-namespace edges sort first; a pod connecting to itself is dropped.
- **UI.** The Lateral page leads with a **Network pivots** table (observed edges, cross-ns first),
  then the renamed **Actor spread** view (C3 inference) below.
- **Scope.** Only destinations that are cluster pods resolve; off-cluster C2 (the internet) stays as
  `dst_ip` on the actor/C2 view (F4). No kernel or ABI change.

Still next for B3: argv and opened path as observed values.

## F7 — control plane (live policy distribution)

Rules reach the fleet without rebuilding the agent image: the **console is the control plane**,
reusing the agent's existing poll (like the F5 mute list) and hot-swap (the SIGHUP apply path).

- **Store + push.** `PUT /api/v1/policy` stores one compiled bundle in the `policy` table, versioned
  by its SHA-256 (first 16 hex). The rule pipeline (autogen / CI) pushes here; a human or job, not
  the kernel.
- **Poll + hot-swap.** Each agent (`agent/internal/policysync`) polls `GET /api/v1/policy?have=<version>`
  every `policyInterval`. A matching version is a `304` (cheap no-op); a new one returns the bytes,
  which the agent applies via `applyBundleData` → `policy.Apply` — the same map hot-swap SIGHUP uses,
  no program reload. A `policyMu` serialises the poller against SIGHUP. No policy pushed → `204`, and
  the agent keeps its baked-in bundle.
- **Fail-safe.** A failed fetch or a bad bundle keeps the running policy; the agent never drops to no
  policy because the console hiccuped. `--policy-sync=false` (Helm `agent.policySync`) pins the
  baked-in bundle.
- **Shadow vs enforce is just the pushed bundle.** A shadow rule's terminal action is `observe`
  (detect-only); promotion re-pushes it as `kill`. This is what lets the autonomous loop
  ([autonomous-rulegen.md](autonomous-rulegen.md)) distribute learned rules live and safely.
- **Scope.** The console-served bundle is the single-node/kind control plane; a Kubernetes CRD +
  reconciler for multi-cluster is a further option. No new agent RBAC (it is HTTP to the console).

### Unreadable path arguments (S.1)

eBPF reads user memory with page faults disabled, so a path or `sockaddr` in a page the process
has not touched yet cannot be read at `sys_enter`, while the syscall itself faults it in and reads
it. Some kernels (seen on 7.0 for `openat`) fault the string argument in before the programs run,
so there the read succeeds and the rule matches. The wrappers of the path hooks (`openat`, `mount`, `connect`, `execve`, `execveat`,
`memfd_create`) read the argument the way `handle()` does when the hook has bindings; on failure
they emit an `AuditRecord` with `event = EVENT_UNREADABLE` and `rule = RULE_NONE` (both
`u32::MAX`; the agent writes `"event":"unreadable"` and an empty rule) and bump `AG_METRICS[4]`
(`ariguard_read_failures_total`). `handle()` is unchanged, so its verifier cost is unchanged; the
rule still does not match an unreadable path. Making it enforceable belongs to S.2 (re-check on
the kernel's copy in LSM).

### FSM state under a process flood (S.4)

`AG_STATE` holds one entry per chain in progress: per pod for cgroup rules, per process for process
rules. It used to be an `LRU_HASH`: a pod that spawned about 4x the capacity of short processes,
each advancing a process rule (any `memfd_create`), evicted its own in-progress container-escape
chain, which then restarted from `normal` with no record. At the default 16,384 entries that took
65,536 processes in about 13 s, inside the 30 s window ([measurements](spikes/s4-state-flood.md)).

It is now a preallocated `HASH`, so an entry in progress is never evicted. When the map is full, a
new chain is not tracked; updating an existing entry still works (the kernel keeps a spare element
per CPU). The BPF side is otherwise unchanged: a check on the failed insert inside `advance()` cost
+60% verifier instructions on 5.15/6.1, because `advance()` is walked once per path through
`handle()`.

The kernel deletes an entry only when its rule returns to the initial state, so the agent sweeps
every 5 s (`fsmgc`): process entries whose tgid no longer exists (needs the host PID namespace,
`hostPID: true`; elsewhere this check is off) and non-terminal entries past their window. It
re-reads an entry before deleting it and keeps it if the kernel changed it. A sweep that finds the
map full sets `ariguard_fsm_state_full` and logs a warning. Metrics:
`ariguard_fsm_state_entries{scope}`, `ariguard_fsm_state_capacity`, `ariguard_fsm_state_full`,
`ariguard_fsm_state_swept_total{reason}`. Capacity is `--fsm-state-capacity` (chart
`agent.fsmStateCapacity`, about 100 bytes per entry).

A flood of processes that stay alive can still fill the map; new chains are then untracked, and the
full map is reported per node (not per event or pod).

### `PATH_INET` — network-connect predicate (FP-killer)

A new path predicate, `PATH_INET` (path kind 3, no pattern), matches a `connect` only when its
`sockaddr` is **AF_INET and not loopback**. `reverse-shell`'s `outbound_connect` uses it
(`inet: true` in the rule, `family: inet` in Sigma), so the rule no longer fires on AF_UNIX local
IPC (a DB client's unix socket) or 127.x — the testbed's false positives (19 → 0), with
`container-escape`'s AF_UNIX `sun_path` detection unaffected. The kernel reads the family+address in
the binding match via the same single `bpf_probe_read_user` as B3.

**Tier C2/F4 — actor C2 destinations.** The console stores `dst_ip`/`dst_port` per audit event and
`GET /api/actors` surfaces each actor's distinct outbound destinations (`dst_ips`) as an extra IOC
beside the image digest.
