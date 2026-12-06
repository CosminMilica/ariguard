# S.3: detect event loss (sequence numbers, priority ring, alerts)

A full BPF ring buffer drops records. The kernel only counted drops per CPU, so a burst (container
start, fork storm, a deliberate flood) lost audit records and nothing downstream knew which ones,
and an observe flood could push out the kill record itself. Kill and deny always happened in the
kernel; the evidence did not. Trail of Bits pitfall "event overload" (`edr-plan.md` §4.1).

## How it works

```
advance() / lsm_verdict / S.1 unreadable / S.2 mismatch
  ag_audit()          global BPF function, verified once
    seq = AG_SEQ[ring]++         per CPU, taken before the reserve
    kill, deny  -> AG_AUDIT_PRIO (64 KiB)    else -> AG_AUDIT (256 KiB)
    reserve fails -> AG_METRICS drop counter of that ring
ev_exec               seq = AG_EV_SEQ++ -> AG_EVENTS (1 MiB), drop -> AG_EV_METRICS[1]

agent                 one reader per ring, gap tracker per (ring, CPU)
  gap declared        64 records past it, or open for 1 s
    -> ariguard_events_lost_total{ring} + one events_lost line in the output
```

Every record carries `seq` and `cpu` (`AuditRecord` 80 bytes). A record dropped for lack of space
still consumed its sequence number, so the gaps on a CPU add up to that CPU's drop counter. The
window lets records of one CPU arrive slightly out of order (a preempted program); a record that
arrives after its gap was declared is counted as late, not lost twice.

| Ring | Size | Records | Who reads |
|---|---|---|---|
| `AG_AUDIT` | 256 KiB (~2,970) | state changes, `toctou_mismatch`, `unreadable` | audit stream |
| `AG_AUDIT_PRIO` | 64 KiB (~740) | kill and deny | audit stream |
| `AG_EVENTS` | 1 MiB (~1,720) | exec telemetry (E0.3) | telemetry stream |

`toctou_mismatch` and `unreadable` stay out of the priority ring: a process can trigger them in a
loop at almost no cost, which would fill it.

## Output

```json
{"event":"events_lost","ts_ns":…,"ring":"audit","cpu":0,"first_seq":2978,"lost":3022,"after_ts_ns":…}
```

`ts_ns` is the first record after the gap and `after_ts_ns` the last one before it. The console
stores the line as an audit event and shows lost records per node (Nodes page, overview tile).

| Metric | Source |
|---|---|
| `ariguard_ring_dropped_total{ring}` | kernel drop counters (`audit`, `priority`, `exec`) |
| `ariguard_events_lost_total{ring}` | agent gap trackers |

The Helm value `agent.prometheusRule.enabled` adds a `PrometheusRule`: `AriGuardPriorityRingDropped`
(critical), `AriGuardRingDropped` and `AriGuardEventsLost` (warning).

## Limits

- Drops at the end of a burst become a gap only when that CPU sends its next record; until then
  only the drop counter shows them.
- A loop that triggers a deny rule can still fill the priority ring: each refused syscall takes
  two records (the transition and the LSM refusal), so ~370 per drain. A per-rule rate limit
  belongs with S.4.
- `AG_LEARN` (learn mode) has no sequence numbers.
- The `exec` ring is counted only when telemetry is on (`--telemetry`).

## Cost

Per audit record (not per syscall): one map lookup, `bpf_get_smp_processor_id` and its own
timestamp (`advance()` used to pass its `now`). Moving
the record write into `ag_audit` changed the verifier numbers (5.15): `sw_connect` and
`sw_execveat` 554k → 228k (-59%), `sw_execve` and `sw_memfd_create` 154k → 214k (+39%), the other
`sw_*` +3%; on 6.6 to 7.x every program dropped 6 to 12%. `ev_exec` +26 instructions.

## Tests

`agent/internal/seqgap`: in order, gaps, reorder, late records, several CPUs.
`agent/internal/integration/eventloss_test.go` (every CI kernel): a flood pinned to CPU 0 overflows
`AG_AUDIT` (3,022 dropped) and then hits a kill rule; the kill record arrives through
`AG_AUDIT_PRIO` and the agent's gap equals the kernel's drop count. The same for `AG_EVENTS` with
2,200 execs.
