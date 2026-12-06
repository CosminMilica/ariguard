# agent — node data-plane manager (Go)

Runs as a DaemonSet, one instance per node. Responsibilities:

- **loader** — load and attach the Rust-built eBPF object (via `cilium/ebpf`), and
  populate the state / transition-table maps.
- **mitigator** — apply mitigation actions surfaced by the kernel (deny / kill /
  quarantine) and expose them to the control plane.
- **audit** — drain the kernel ring buffer and stream events upstream. Each event
  carries `ppid` plus the container image and image_id (from pod metadata); the
  `AuditRecord` wire size is 80 bytes. It reads `AG_AUDIT` and `AG_AUDIT_PRIO` (kill and
  deny) and reports gaps in their per-CPU sequence numbers ([S.3](../docs/s3-event-loss.md)).
- **responder** (`internal/responder`) — on a confirmed terminal mitigation
  (enforced kill/deny) quarantines the offending pod. Gated by
  `--isolate=off|dryrun|on` (default `off`): it labels the pod
  `ariguard.io/quarantine=true` (plus `quarantine-rule` / `quarantined-at`
  annotations) and, in mode `on`, creates a namespace deny-all NetworkPolicy
  `ariguard-quarantine` (podSelector on that label, Ingress+Egress, no rules);
  `dryrun` applies the label only. It is idempotent, never touches system
  namespaces or muted pods, and runs non-blocking off the mitigation path. Each
  quarantine is POSTed to the console (`/api/v1/quarantine`). NetworkPolicy
  enforcement is done by the CNI (Cilium/Calico); kindnet does not enforce it, so
  `--isolate-fallback=evict` deletes the pod there instead. Isolation is
  reversible: muting a quarantined pod releases it.

The agent holds **no decision logic**: detection and enforcement happen in the kernel.
It is a loader, map manager, and telemetry pump.

## Command layout

`cmd/ariguard-agent` loads and attaches the object, then starts its components in order
(`Start(ctx) error`, optional `Stop()`):

| File | Component |
|---|---|
| `config.go` | flags → config, validated before anything loads |
| `policy.go` | bundle verify + apply, SIGHUP reload, control-plane sync, detect/enforce mode |
| `console.go` | registration, audit push, mute and observe-only lists |
| `pods.go` | Kubernetes: pod identity, `AG_PODS` kill-gate, isolation, pod-IP report |
| `learn.go` | learn-mode (F11) |
| `metrics.go` | Prometheus endpoint |
| `telemetry_linux.go` | `ev_*` telemetry object (E0.3, experimental, `--telemetry`) |
| `audit_linux.go` | audit stream (foreground; the agent stops when it returns) |

Dev builds (`go build -tags dev`) add `--k8s=auto|off`. `off` runs without the Kubernetes
API: no pod names, kill-gate, isolation or learn-mode.

## Telemetry & benchmarking

Beyond the event/kill/audit-dropped counters, the agent exposes per-program
run-time and BPF map bytes under `--bpf-stats`
(`ariguard_program_run_time_ns_total`, `ariguard_program_runs_total`,
`ariguard_bpf_map_bytes`). The `ariguard-bench` CLI drives the evaluation
(latency from BPF run-time stats, a memory curve from RSS + BPF map bytes vs
process count, throughput as events/sec + `audit_dropped`).
