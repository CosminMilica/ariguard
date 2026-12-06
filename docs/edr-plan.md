# EDR plan — from AriGuard to a Linux EDR

AriGuard today is **runtime prevention for Kubernetes workloads**: an in-kernel FSM detects
multi-stage chains and kills / denies / quarantines a pod. An EDR additionally **records
everything** (telemetry), lets people **hunt and investigate** over weeks of history, **detects in
user space** over that stream, and **responds on any host** under a managed, authenticated fleet.

This plan keeps the FSM as the prevention layer and adds the missing planes around it.

**Target:** Linux-only EDR for Kubernetes nodes *and* plain VMs. Kernel support is gated by
probed features, not by a version floor (see D9).
**Not in scope:** Windows / macOS sensors (separate products: ETW + driver, Endpoint Security).
**Size (v2, 2026-12-05):** 100–115 engineer-weeks across four workstreams, plus 3 for S.1–S.4 (§4.1); 5 people ≈ 6 months.

## 0. Review v2 — what changed

Five reviews (application, console, testing, deploy, reading) re-sized the plan. Full detail —
event catalogue, schemas, scenario catalogue, sizing, PKI, 141 tasks, reading list — lives in the
published plan page; this file keeps the decisions and the order.

| Workstream | Days | Tasks |
|---|---|---|
| Application (kernel, agent, backend) | 211 | 59 |
| Deploy and release | 105 | 37 |
| Testing | 117 | 28 |
| Console | 79 | 23 |

Findings that change scope or order:

- Aya likely emits no CO-RE relocations → E0 spike; offsets from kernel BTF as rodata, or libbpf C for `ev_*` (D10).
- `ev_*` gets its own ELF and loader, loaded per program; one failing program must not stop the FSM.
- File/socket telemetry on `fentry` (`sys_enter_*` fallback, no kprobes: D16); LSM only for deny. BPF LSM is off by default on EKS, GKE, AKS, Bottlerocket; arm64 has no trampolines before 6.0.
- Every event carries `process_key = H(boot_id, tgid, start_boottime)`; timestamps from boot time.
- The current agent path can't carry telemetry volume; new zero-allocation pipeline.
- On VMs the agent emits nothing today (`IsPod` drop); refactor `run()` before E2.
- Minimal enrollment moves before ingest; ingest takes `host_id` from the client cert.
- E1 adds sensitive reads, namespace changes, ptrace, BPF load, exec env and cwd.
- Evaluation is in-sample and n=1 today → hidden eval split, n ≥ 5 nightly, n ≥ 20 release.
- Release is broken (`:v0.2.0` pushed, `:0.2.0` pulled), not CI-gated, `enforce=true` by default.
- podmeta lists every pod cluster-wide every 2 s from every node → node-scoped informer.
- Console polls 23 endpoints every 3 s, keeps the token in `localStorage`, falls back to localhost.
- Content updates (policy, Sigma, IOC) go through rings like binaries.
- Tracepoint-only inputs are raceable (Phantom) and blind to io_uring → move FSM inputs toward LSM / `tp_btf`.

## 0.1 Test tooling (decided 2026-12-05, D18)

Natural language describes the test, code executes it. The AI runs when a test is written and when
one breaks, never as the pass/fail judge in CI.

| Layer | Tool |
|---|---|
| System scenarios: front + back + DB, lab attacks | Robot Framework + Browser library; own keywords for agent, ClickHouse, Postgres, response, attacks |
| Console-only flows | Playwright Test + Test Agents; the healer may change locators, never assertions |
| Kernel engines (`sw_*`, `ev_*`) | Go test + vimto + rapid; differential test kernel FSM vs `pkg/fsm` |
| Sigma engine | differential test Go evaluator vs pySigma on the same event corpus |
| Attack drivers | Atomic Red Team + Falco event-generator + MITRE Caldera (multi-step, nightly in the lab) |
| Kubernetes / Helm | Chainsaw |
| Bugs in AI-written code | mutation gate on the PR diff (cargo-mutants, Stryker, a Go mutator) + an agent that writes tests for surviving mutants (Meta ACH pattern) |

Not used to gate merges: Midscene.js, Stagehand, Browser Use (LLM on every run; nightly exploration only),
Gherkin. Fallback if staying in Go matters more: Venom.

Task changes: T.1 becomes Robot suite layout and tags; T.9 becomes the Robot keyword libraries (8 d);
T.18 uses Playwright Test Agents. New: T.23 FSM differential (E1, 4 d), T.24 Sigma differential (E4, 3 d),
T.25 event-generator + Caldera drivers (E4, 4 d), T.26 Chainsaw suites (E5, 3 d), T.27 mutation gate (E3, 5 d),
T.28 nightly exploratory agent (E6, 3 d). Testing goes from 93 to 117 days.

## 1. Gap — EDR capability vs AriGuard today

| Capability | AriGuard today | Gap |
|---|---|---|
| Process telemetry (exec/exit, argv, uid, parent, hash) | `ppid` + `comm` on audit records only | **missing** |
| File telemetry (write, rename, unlink, chmod) | `openat` path prefix as FSM input only | **missing** |
| Network telemetry (connect/accept, tuples, DNS) | `connect` unix-socket / inet as FSM input only | **missing** |
| Emit model | record only on FSM state change; learn-mode = hook ids | **missing** (continuous stream) |
| Coverage | pod cgroups; root cgroup skipped; kill gated to `AG_PODS` | partial (no host) |
| Prevention | FSM kill + LSM `-EPERM` on mount | **have** (differentiator) |
| Detection rules | 16 rules × 14 bindings/hook, 32 B patterns, in-kernel | partial (no user-space engine, no IOCs) |
| Storage / hunting | SQLite, 168 h retention, no query surface | **missing** |
| Investigation UI | triage, campaigns, actors, lateral, process tree | partial (reuse) |
| Response | kill, deny, pod NetworkPolicy quarantine | partial (no host isolation, file quarantine, collection) |
| Fleet | Helm DaemonSet; control-plane CRD/gRPC deferred; plain HTTP, one token | **missing** |
| Install outside K8s | none (agent depends on K8s API) | **missing** |
| Self-protection | `bpf-tampering` rule only; threat model excludes tampering | **missing** |

## 2. What you need to know

| Area | Why it matters here | Learn first |
|---|---|---|
| eBPF program types | telemetry needs `tp_btf`, `lsm`, `fentry/fexit`, not only `sys_enter_*` tracepoints | `tp_btf`, `lsm`, `fentry`, `cgroup_skb`; which helpers each may call |
| Verifier budget | `sw_*` already sit at the 5.15 ceiling | bounded loops, BPF-to-BPF (global) functions, tail calls, `processed N insns` stats |
| CO-RE / BTF | one object across 5.15 → stable | `bpf_core_read`, field existence checks, `vmlinux` generation (Aya `aya-tool`) |
| LSM hooks | resolved paths (`bpf_d_path`), synchronous deny on files/sockets | `security_file_open`, `path_unlink`, `path_rename`, `socket_connect`, `bprm_check_security` |
| Ring buffer | the event stream; drops = blind spots | sizing, `bpf_ringbuf_reserve` vs `output`, backpressure, drop counters |
| Linux process model | correct process trees and attribution | `task_struct`, tgid vs pid, `exec` vs `fork`, credentials (`commit_creds`), namespaces, cgroup v2 |
| Event schema | everything downstream (store, rules, UI) depends on it | OCSF (process / file / network activity classes), ECS as a cross-check |
| Columnar storage | billions of events, sub-second hunting | ClickHouse MergeTree, partitioning, TTL, `LowCardinality`, materialized views |
| Detection engineering | rules that fire on attacks, not on admins | Sigma `logsource: linux` (process_creation, network_connection, file_event), ATT&CK Linux + Containers matrices, Atomic Red Team |
| Fleet security | an EDR is remote code execution by design | mTLS + per-agent identity, signed commands (we already sign bundles — `pkg/fsm/sign.go`), signed updates (TUF / cosign) |
| Incident response | what responders actually need from the tool | NIST SP 800-61r3, live response / artifact collection (Velociraptor model) |

## 3. Target architecture

```
           ┌──────────────── node / VM ────────────────┐
 kernel    │ sw_*   (FSM prevention, unchanged)        │
           │ ev_*   (telemetry, new, own budget)  ──►  AG_EVENTS ringbuf
           │ lsm_*  (deny: mount today; file/socket later)
           └───────────────────────┬───────────────────┘
 agent     decode → enrich (pod/image or host/service) → hash cache → filter/sample
           → batch → gRPC stream (mTLS)          + command executor (signed)
                                   │
 backend   ingest gateway ─► ClickHouse (events, 30–90 d TTL)
                          └► detection engine (Sigma + IOC + correlation) ─► alerts/incidents (Postgres)
           fleet service: enrollment, identity, config/policy rollout, health, updates
           console: hunt (query), incidents, process tree, response actions, RBAC (OIDC)
```

New / changed paths:

```
bpf/ariguard-ebpf/src/
  main.rs                 # sw_* unchanged
  ev/                     # E1 telemetry programs: exec, exit, file, net, creds, module
bpf/ariguard-common/src/
  events.rs               # E1 event ABI (mirrored in pkg/events)
pkg/events/               # E1 Go mirror + size/offset tests (like pkg/fsm/btf_test.go)
proto/ariguard/events/v1/ # E0 OCSF-aligned event schema (proto/statewall is the old name)
proto/ariguard/fleet/v1/  # E5 enrollment, heartbeat, config, commands
agent/internal/
  telemetry/              # E1 ring drain, decode, enrich, hash cache, batching
  exporter/               # E3 gRPC stream client, disk spool on backend outage
  hostmeta/               # E2 host identity, systemd unit attribution (podmeta stays for K8s)
  commands/               # E6 signed command executor (isolate, kill, quarantine, collect)
server/                   # E3+ new backend services (console/backend stays for the UI API)
  ingest/                 # E3 gRPC ingest → ClickHouse
  detect/                 # E4 streaming rule engine
  fleet/                  # E5 enrollment + CA + rollout
deploy/
  packages/               # E2 deb/rpm + systemd unit (nfpm)
  helm/ariguard/          # E3 + ClickHouse / Postgres / ingest
```

## 4. Phases

Each phase is one or more PRs from `main`. New behaviour ships behind flags; the current
prevention product keeps working at every step.

| Phase | Goal | Effort | Depends on |
|---|---|---|---|
| E0 | Foundations: decisions, schema, security debt | 2–3 wk | — |
| E1 | Telemetry sensor | 6–8 wk | E0 |
| E2 | Host coverage + non-K8s install | 2–3 wk | E1 |
| E3 | Event store + hunting | 4–6 wk | E0 (schema), E1 |
| E4 | User-space detection | 3–4 wk | E3 |
| E5 | Fleet: identity, rollout, updates | 4–6 wk | E0 |
| E6 | Host response | 3–4 wk | E5 |
| E7 | Hardening + validation | 4+ wk | all |

### E0 — Foundations
1. Close the security-review items that become critical once agents take remote commands:
   agent ↔ console plain HTTP, unsigned mode/mutes, single shared token, empty Helm token default,
   release tag `:vX.Y.Z` vs chart `:X.Y.Z`.
2. Measure the real 5.15 verifier headroom (`processed N insns` per `sw_*`) and settle M2 with
   numbers (done: E0.1 gate, E0.2 in `docs/spikes/e0.2-advance-subprogram.md`). Telemetry must not
   compete for that budget.
3. Record the decisions in §5 (short table in this file). (D9–D12, D16 done in E0.4: §5.1, §5.2)
4. Write `proto/ariguard/events/v1/events.proto`: `ProcessExec`, `ProcessExit`, `FileActivity`,
   `NetworkActivity`, `CredChange`, `ModuleLoad`, plus a common header
   (host id, boot id, ts, pid/tgid, ppid, uid/euid, cgroup id, container/pod or systemd unit).
   Map field names to OCSF classes. (done in E0.5: module load is `KernelActivity`, the host id
   comes from the client certificate instead of the header; plus `proto/ariguard/fleet/v1/fleet.proto`;
   `proto/statewall` removed)

5. Close the eBPF monitoring pitfalls in today's FSM (§4.1, S.1–S.4) before telemetry builds on
   the same hooks.

Exit: decisions merged, schema merged, verifier numbers for every program on 5.15 and 6.6.

### E1 — Telemetry sensor
1. **Separate programs, separate budget.** `ev_*` programs, not inside `handle()` — the same trick
   learn-mode uses. One ringbuf `AG_EVENTS` (8–16 MiB) + per-CPU drop counter in `AG_METRICS`.
2. **Process:** `tp_btf/sched_process_exec` (filename, first N argv bytes, uid/euid, ppid, cgroup,
   exe inode + mtime), `sched_process_exit` (exit code), reuse `sched_process_fork`.
3. **File:** `lsm/file_open` for write-mode opens with `bpf_d_path`; `lsm/path_unlink`,
   `lsm/path_rename`, `lsm/path_chmod`. Kernel-side prefix allow/deny lists to drop noise
   (`/proc`, `/sys`, container overlay churn).
4. **Network:** `lsm/socket_connect` (v4/v6 + unix) and `fexit/inet_csk_accept`. DNS comes later
   (§5 decision).
5. **Creds / kernel:** `commit_creds` (uid transitions), module load, `bpf()` load — some exist as FSM hooks.
6. **In-kernel volume control:** per-event-type enable mask in a config map, per-cgroup token bucket,
   dedup of identical exec within a short window.
7. **Agent `telemetry/`:** drain, decode, enrich (podmeta / hostmeta), SHA-256 of executables cached by
   (dev, inode, mtime), argv redaction (tokens, passwords), batching.
8. **Kernel CI:** extend `ci-kernel` and `ci-bpf` instruction budgets to `ev_*`; add a test that runs
   a known command sequence and asserts the exact event list.
9. **Bench:** extend `ariguard-bench` with events/s, CPU per 10k events, drop rate.

Exit: exec / file / net events for every process on the node, verified on 5.15 → stable,
documented overhead (CPU % and drops) at a stated event rate.

### E2 — Host coverage + non-K8s install
1. Telemetry includes the root cgroup and host processes; attribute host processes to their systemd
   unit (`/proc/<pid>/cgroup`).
2. Agent runs with `--k8s=auto|off`; `podmeta`, `podsync`, `responder` only when K8s is present.
3. Host enforcement stays **off by default**; when enabled, an allowlist protects init, sshd,
   the runtime, the agent itself.
4. Packages: deb / rpm with a systemd unit (nfpm), the BPF object embedded, config in `/etc/ariguard/`.
   Extends `deploy/PACKAGING.md`.

Exit: the same agent binary runs as a DaemonSet and as a systemd service on a bare VM.

### E3 — Event store + hunting
1. `server/ingest`: gRPC streaming ingest (mTLS from E5; token during bring-up), batch insert to ClickHouse.
2. Agent `exporter/`: bounded disk spool so a backend outage is not data loss.
3. ClickHouse schema: one table per event class or one wide table (§5), partition by day, TTL,
   ordering key `(host_id, ts)`.
4. Move incidents / mutes / settings from SQLite to Postgres (or keep SQLite for single-node dev).
5. Console: **Hunt** page (filters + raw query for admins, saved queries), process tree built from
   exec/exit events, host timeline. Existing triage / campaigns / actors read from the new store.

Exit: "show every process that connected to IP X in the last 14 days, with its tree" answers in seconds.

### E4 — User-space detection
1. `server/detect`: consumes the event stream, evaluates Sigma (`logsource: linux` process_creation,
   network_connection, file_event) — extend `compiler/ariguard_compiler/sigma.py` beyond
   `temporal_ordered`.
2. IOC matching: hashes, IPs, domains from feeds; matches back-filled over stored history.
3. Alerts and FSM audit records land in one incident model with ATT&CK technique ids.
4. Rule testing: Atomic Red Team tests per rule, benign baseline replay, false-positive budget per rule.

Exit: Sigma + IOC alerts and in-kernel FSM kills appear in the same incident view.

### E5 — Fleet
1. Enrollment: install token → agent generates a key, sends a CSR → fleet CA issues a short-lived
   cert; rotation before expiry. Per-agent identity everywhere.
2. Heartbeat + health: version, kernel, loaded programs, drop counters, last event time.
3. Config / policy rollout with rings (canary → 10 % → all) — revives `control-plane/` + `proto/`.
4. Signed agent updates (cosign signatures, TUF metadata for the package repo).
5. Console users via OIDC with roles: viewer, analyst, responder, admin.

Exit: a new VM enrolls with one token; a policy change rolls out to a canary group first.

### E6 — Host response
1. Every command is signed (reuse `pkg/fsm/sign.go`), carries a nonce + expiry, and is audit-logged.
2. **Host isolation:** nftables table `ariguard` that allows only the backend + DNS; `cgroup_skb`
   variant later. Reversible, survives agent restart.
3. Kill process / process tree on demand.
4. File quarantine: move to a root-only vault, record hash + original path, restore command.
5. Artifact collection: fetch file, process list, open sockets, loaded modules — fixed command set,
   no free shell.

Exit: an analyst isolates a host, collects artifacts and releases it, all from the console, all audited.

### E7 — Hardening + validation
1. Self-protection: detect unload/replace of our programs and maps (extend the `bpf-tampering` rule),
   watchdog, config integrity, alert on agent silence.
2. Scale tests: 500+ nodes simulated ingest, ClickHouse sizing, soak with `ci-soak`.
3. Coverage report: ATT&CK Linux + Containers techniques detected / prevented, from Atomic Red Team runs.
4. Threat model rewrite (tampering now in scope), runbooks, upgrade guide.

### 4.1 Sensor robustness — eBPF monitoring pitfalls

Source: Trail of Bits, [Pitfalls of relying on eBPF for security monitoring](https://blog.trailofbits.com/2023/09/25/pitfalls-of-relying-on-ebpf-for-security-monitoring-and-some-solutions/).
Every new hook, rule and event type is reviewed against this table.

| Pitfall | AriGuard today | Exposure | Task |
|---|---|---|---|
| TOCTOU: eBPF cannot take kernel locks; read data after the kernel copied it | FSM matches `sys_enter_*` **user** pointers; with BPF LSM, `file_open` / `bprm_check_security` / `socket_connect` / `unix_stream_connect` re-check them on the kernel's copy ([S.2](s2-toctou-recheck.md)) | kernels without BPF LSM; AF_UNIX datagram sockets | S.2 |
| Page faults: paged-out user memory is unreadable | the path hooks audit a failed read as `unreadable` (S.1); with BPF LSM the re-check matches the kernel's copy, so the rule still applies (S.2) | without BPF LSM: a path in an untouched page (fresh `mmap`) evades the rule, visibly | S.1, S.2 |
| Event overload: missed, lost, overwritten events | per-CPU sequence numbers on every ring, gaps reported by the agent (`events_lost`, `ariguard_events_lost_total`); kill and deny records in their own ring `AG_AUDIT_PRIO`; drop alerts ([S.3](s3-event-loss.md)); `AG_STATE` is a `HASH` with an agent sweep and a full-map gauge (S.4) | a loop of deny hits can fill the priority ring | S.3, S.4 |
| Truncation: 512 B stack vs 4,096 B paths | 31-byte prefix; with BPF LSM matched on `d_path` (open, exec) or the server's bound name (unix connect) | without BPF LSM: `//`, `/./`, relative + `dirfd`, symlinks bypass a path predicate; exec of a symlinked name | S.2 |
| Instruction limits | separate programs, verifier gate (E0.1) | covered | — |
| Probes not invoked (kretprobe limit) | no kprobes/kretprobes | covered while `ev_*` uses fexit, not kretprobe | — |

Already aligned: `ev_exec` reads argv from the new `mm` after exec and flags unreadable argv; BPF
ringbuf, not per-CPU perf buffers; agent decoders validate size and kind (data from the kernel is
untrusted).

| Task | What | Priority | Days |
|---|---|---|---|
| S.1 (#93) | Unreadable user memory is visible: a failed path/sockaddr read on a hook with bindings emits an `unreadable` audit record + `ariguard_read_failures_total`, never a silent non-match | P0 | 2 |
| S.2 (#94) | Decide on kernel-copied arguments: re-check pointer predicates in LSM hooks (`file_open`, `bprm_check_security`, `socket_connect`, `unix_stream_connect`) with `bpf_d_path`; also makes unreadable paths enforceable; mount bindings are scalar-only | P0 | 8 |
| S.3 (#95) | Detect event loss: per-CPU sequence numbers, gap counter in the agent, separate ring for kill/deny records, drop alert | P1 | 3 |
| S.4 (#96) | FSM state under a process flood: `AG_STATE` LRU → `HASH` (an LRU let 4x capacity of short processes evict a chain), agent sweep of exited/expired entries, occupancy and full-map metrics ([measurements](spikes/s4-state-flood.md)) | P1 | 2 |

Rules for new code:
- Decide where the kernel already holds its own copy (LSM, `tp_btf`, `fentry`/`fexit`), not on
  syscall-entry user pointers.
- A failed read is a signal (flag + metric), never a silent "no match".
- Every ring record is countable: sequence numbers, drop counters, and an alert on loss.
- No kprobes or kretprobes on the detection path.

## 5. Decisions to take in E0

| # | Question | Options | Lean / outcome |
|---|---|---|---|
| D1 | Own telemetry or reuse a sensor | own `ev_*` / Tetragon / Tracee | own (same hooks as FSM, one agent) |
| D2 | Event schema | own / OCSF-aligned / ECS | OCSF-aligned proto |
| D3 | Event store | ClickHouse / OpenSearch / Loki | ClickHouse |
| D4 | State store | Postgres / SQLite | Postgres (SQLite for dev) |
| D5 | ClickHouse layout | table per class / one wide table | table per class |
| D6 | DNS visibility | packet parse (`cgroup_skb`) / resolver uprobes / skip in MVP | skip in MVP, packet parse later |
| D7 | Host isolation | nftables / `cgroup_skb` | nftables first |
| D8 | Agent identity | own CA / SPIFFE (SPIRE) | own CA, SPIFFE-compatible ids |
| D9 | Kernel floor | 5.15 version / feature probing | **decided:** feature probing, levels FULL / STANDARD / BASIC / UNSUPPORTED (§5.2) |
| D10 | Kernel struct access | Aya + BTF rodata offsets / libbpf C for `ev_*` | **decided:** Aya + BTF rodata offsets, direct loads on BTF contexts (§5.1) |
| D11 | Bus | NATS JetStream / Kafka / none | **decided:** NATS JetStream (§5.1) |
| D12 | Process identity | pid + time / `process_key` | **decided:** `process_key` = 16 bytes of SHA-256(boot_id, tgid, start_boottime) (§5.1) |
| D13 | Console auth | BFF session / SPA tokens | BFF with HttpOnly cookie |
| D14 | Hunt input | raw SQL / HQL compiled server-side | HQL; raw SQL admin-only, read-only user |
| D15 | Tenancy | single / `tenant_id` from day one | `tenant_id` from day one |
| D16 | arm64 | supported / best effort | **decided:** supported at the level its kernel allows (§5.2); no kprobe variants (§5.1) |
| D17 | Delivery | self-hosted / SaaS | self-hosted first |
| D18 | Test tooling | Playwright only / own Go runner / Robot / Venom | **decided:** see §0.1 |

### 5.1 Outcomes (E0.4, 2026-12-06)

| # | Outcome | Reason |
|---|---|---|
| D10 | `ev_*` stay in Aya. The agent reads struct offsets from kernel BTF and sets them as `.rodata` globals; programs load fields directly from BTF-typed contexts (`tp_btf`, `fentry`, `lsm`) and keep `bpf_probe_read_kernel` for pointers the verifier cannot type. | [E0.3](spikes/e0.3-ev-exec.md): Aya emits 0 CO-RE relocations and offsets differ on every kernel (`task_struct.mm` 992 / 1040 / 1208 on 5.15 / 6.6 / 7.2), so build-time offsets are wrong. One object worked on 5.15 → 7.2, x86 and arm64, with ~4× fewer verifier instructions than `probe_read_kernel`. Revisit if `ev_*` needs bitfields or many optional fields. |
| D11 | NATS JetStream between ingest and its consumers (ClickHouse writer, detection engine); one stream per tenant, subject per event class. Kafka only if sustained load passes ~1M events/s. | Self-hosted first (D17): one small binary with a file store, no JVM or KRaft quorum. Consumers replay independently, so a ClickHouse outage or a detection-engine restart loses nothing. No spike measured a reason to deviate. |
| D12 | `process_key` = first 16 bytes of SHA-256(`boot_id` ‖ `tgid` u32 LE ‖ `start_boottime` u64 LE), computed by the agent; `parent_key` the same over the parent. In `Header` since E0.5. | A pid is reused; `start_boottime` is fixed for the life of a process and `ev_exec` already reads it ([E0.3](spikes/e0.3-ev-exec.md), checked against `/proc/<pid>/stat`). The random 128-bit `boot_id` separates reboots and hosts without a host id. 128 bits make collisions negligible across a fleet. E1 also reads `real_parent->start_boottime` so `parent_key` needs no lookup. |
| D16 | arm64 is supported; each node reports the level in §5.2 that its kernel allows. No kprobe variants: where `fentry`/LSM are missing (arm64 < 6.0), file and network telemetry fall back to the `sys_enter_*` tracepoints the FSM already uses, reported as `user` coverage. An arm64 kernel leg joins CI in E1 (GitHub `ubuntu-24.04-arm` host kernel); until then arm64 results come from the local VM. | arm64 BPF trampolines (needed by `fentry` and BPF LSM) arrived in 6.0. On arm64 5.15 an LSM attach fails ("create raw tracepoint: not supported"); `ev_exec` (`tp_btf`) and the FSM work on 5.15 → 7.2. §4.1 keeps kprobes off the detection path. |

### 5.2 Kernel and architecture matrix

Feature needs: FSM = BPF ringbuf (5.8) + syscall tracepoints; deny and re-check = BPF LSM active
(`bpf` in `/sys/kernel/security/lsm`) + kernel BTF; telemetry = kernel BTF (`tp_btf`); file/net
telemetry (E1) = `fentry` trampolines. Without BPF LSM a deny falls back to kill and the re-check
reports `user` (`ariguard_toctou_recheck{hook,level}`).

| Arch | Kernel | FSM detect + kill | Deny (`-EPERM`) | TOCTOU re-check | Exec telemetry | File/net telemetry (E1) | Evidence |
|---|---|---|---|---|---|---|---|
| x86_64 | < 5.8 | no (no BPF ringbuf) | no | no | no | no | — |
| x86_64 | 5.8 – 5.14 (RHEL 9: 5.14 + backports) | expected | with BPF LSM | with BPF LSM | expected | `fentry` | not tested |
| x86_64 | 5.15, 6.1, 6.6, 6.12, 7.0, stable | yes | with BPF LSM | `kernel` on open, exec, connect, unix connect | yes | `fentry` | CI kernel matrix, every PR |
| arm64 | 5.15 (< 6.0) | yes | no (no trampolines) | `user` | yes | `sys_enter_*` fallback | local VM (vimto) |
| arm64 | 6.1 | yes | unconfirmed: attaches, hooks did not fire in the local image | unconfirmed | yes | `fentry` | local VM (vimto) |
| arm64 | 6.6, 6.8, stable (7.2) | yes | with BPF LSM | `kernel` on open, exec; connect needs `CONFIG_SECURITY_NETWORK` (absent in the vimto images) | yes | `fentry` | local VM (vimto, Lima 6.8) |

Verifier headroom: the largest program uses 22.8% of the 1M limit on 5.15 and 6.1, 19.2% on 6.6,
23.2% on 6.12 (`testdata/verifier/baseline.json`, after S.3).

| Level | Kernel has | Agent gives |
|---|---|---|
| FULL | ringbuf, BTF, BPF LSM active, trampolines, `CONFIG_SECURITY_NETWORK` | FSM with deny, `kernel` re-check on every hook, all telemetry |
| STANDARD | ringbuf, BTF; BPF LSM off (default on EKS, GKE, AKS, Bottlerocket) or arm64 < 6.0 | FSM with kill (no deny), `user` re-check, all telemetry (arm64 < 6.0: file/net from `sys_enter_*`) |
| BASIC | ringbuf; no kernel BTF | FSM with kill only; the loader drops LSM and re-check programs, telemetry does not load (not tested) |
| UNSUPPORTED | no BPF ringbuf (< 5.8) or no syscall tracepoints | the FSM object does not load |

## 6. How to start (first two weeks)

v2 order (each an independent PR from `main`):

- Day 1: fix tagged installs (single `VERSION`, tags without `v`); fix the console API base and delete `console/backend/public`.
- Days 2–3: node-scoped podmeta informer; safe defaults (`enforce=false`, required auth and policy key).
- Days 2–4: verifier-stats gate, then settle the M2 branch with numbers.
- Days 4–8: `ev_exec` spike in a separate ELF with BTF offsets on 5.15 / 6.1 / 6.6 / stable / arm64 6.8; decide D10.
- Days 5–8: split `run()` into components with optional K8s dependencies.
- Days 9–10: `events.proto`, `fleet.proto`, scenario YAML schema.

v1 steps, kept for reference:

1. Rebase off `main`; settle M2 with verifier numbers (done in E0.2).
2. **Spike `ev_exec`:** one `tp_btf/sched_process_exec` program → `AG_EVENTS` → agent prints JSON
   lines. Load it on 5.15 and 6.6 with vimto (`make ci-kernel`), measure with `ariguard-bench`.
   This proves the separate-budget pattern and the ABI before anything else.
3. Draft `events.proto` (E0.4) from what the spike actually captures.
4. Run single-node ClickHouse in the kind cluster, insert the spike's events, write three hunting
   queries by hand. The schema comes out of these queries, not the other way round.
5. Fix the E0.1 security items in parallel — they are independent PRs.

## 7. Risks

| Risk | Mitigation |
|---|---|
| Verifier budget on 5.15 | separate `ev_*` programs; global functions / tail calls; budget gate in CI |
| Event volume and cost | in-kernel filters, per-cgroup rate limits, TTL; measure per-node GB/day in E1 |
| Ringbuf drops = blind spots | drop counters and sequence gaps exported + alert, kill/deny in their own ring (S.3); sizing tested under `ci-soak` |
| Evasion through eBPF blind spots (TOCTOU, page faults, overload) | §4.1: LSM re-check (S.2), fail-closed reads (S.1), loss detection (S.3, S.4) |
| Host kills take down a node | host enforcement off by default, allowlist, dry-run first |
| Secrets in argv / paths | redaction in the agent before export |
| The EDR itself becomes the attack path | mTLS, signed commands and updates, least-privilege backend, audit log |

## 8. Reading

**eBPF**
- eBPF docs (program types, helpers, concepts): https://docs.ebpf.io/
- Pitfalls of relying on eBPF for security monitoring (Trail of Bits): https://blog.trailofbits.com/2023/09/25/pitfalls-of-relying-on-ebpf-for-security-monitoring-and-some-solutions/
- Kernel BPF LSM: https://docs.kernel.org/bpf/prog_lsm.html
- Kernel BPF ring buffer: https://docs.kernel.org/bpf/ringbuf.html
- Kernel verifier: https://docs.kernel.org/bpf/verifier.html
- `bpf_d_path`: https://docs.ebpf.io/linux/helper-function/bpf_d_path/
- Tail calls: https://docs.ebpf.io/linux/concepts/tail-calls/
- BPF CO-RE (Andrii Nakryiko): https://nakryiko.com/posts/bpf-portability-and-co-re/
- BPF ring buffer (Andrii Nakryiko): https://nakryiko.com/posts/bpf-ringbuf/
- LSM hook list: https://github.com/torvalds/linux/blob/master/include/linux/lsm_hook_defs.h
- Aya book: https://aya-rs.dev/book/
- cilium/ebpf: https://ebpf-go.dev/
- Book — *Learning eBPF* (Liz Rice): https://www.oreilly.com/library/view/learning-ebpf/9781098135119/
- Book — *BPF Performance Tools* (Brendan Gregg): https://www.brendangregg.com/bpf-performance-tools-book.html

**Existing sensors to read the code of**
- Tetragon: https://tetragon.io/docs/ · https://github.com/cilium/tetragon
- Tracee: https://aquasecurity.github.io/tracee/latest/
- Falco: https://falco.org/docs/
- osquery: https://osquery.readthedocs.io/
- Wazuh (open-source XDR, fleet + rules): https://documentation.wazuh.com/

**Schema and storage**
- OCSF schema browser: https://schema.ocsf.io/ · https://github.com/ocsf/ocsf-schema
- Elastic Common Schema: https://www.elastic.co/guide/en/ecs/current/index.html
- ClickHouse docs: https://clickhouse.com/docs

**Detection engineering**
- MITRE ATT&CK Linux matrix: https://attack.mitre.org/matrices/enterprise/linux/
- MITRE ATT&CK Containers matrix: https://attack.mitre.org/matrices/enterprise/containers/
- Sigma docs: https://sigmahq.io/docs/ · rules: https://github.com/SigmaHQ/sigma
- Elastic detection rules (Linux rules worth studying): https://github.com/elastic/detection-rules
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- MITRE ATT&CK Evaluations: https://evals.mitre.org/

**Response and fleet**
- NIST SP 800-61r3 (incident response): https://csrc.nist.gov/pubs/sp/800/61/r3/final
- Velociraptor (artifact collection model): https://docs.velociraptor.app/
- nftables: https://wiki.nftables.org/
- SPIFFE: https://spiffe.io/docs/latest/
- The Update Framework: https://theupdateframework.io/
- Sigstore / cosign: https://docs.sigstore.dev/
