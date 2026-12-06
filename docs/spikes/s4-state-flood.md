# S.4 — FSM state under a process flood

Question: can a pod evict its own in-progress chain from `AG_STATE` by spawning many short
processes? Test: `agent/internal/integration/flood_test.go` (container-escape `socket` step, a flood
of processes that each call `memfd_create` and advance the process-scoped fileless rule, then
`setns`, `mount`, `execve`). The chain is read from the map, not the audit ring: the flood
overflows the 256 KiB ring (460 records dropped at 2,048 processes), which is S.3.

## Before: `LRU_HASH`

vimto, 4 vCPUs, same result on 5.15 and 6.6:

| Capacity | Flood | Escape chain |
|---|---|---|
| 1,024 | 2,048 | kept, reaches `compromised` |
| 1,024 | 4,096 | evicted |
| 1,024 | 16,384 | evicted |
| 256 | 8,192 | evicted |
| 16,384 (default) | 65,536 (12–13 s) | evicted |

An evicted chain restarts from `normal` with no record; container-escape's window is 30 s.

## After: `HASH` + agent sweep

Capacity 1,024, flood of 8,192: the chain reaches `compromised`, the sweep reports the map full
(`ariguard_fsm_state_full`), removes every exited flood process, and a new chain is tracked again.

Verifier cost, 5.15 (insns processed, `sw_bpf` / `sw_connect`):

| Variant | sw_bpf | sw_connect |
|---|---|---|
| main (`LRU_HASH`) | 153,441 | 554,522 |
| `HASH` only (shipped) | 153,441 | 554,522 |
| `HASH` + `state_full` audit on a failed insert in `advance()` | 245,201 (+60%) | 338,090 (−39%) |

The per-event audit was dropped: `advance()` is walked once per path through `handle()`, so the
extra branch multiplies. A full map is reported by the agent sweep instead.
