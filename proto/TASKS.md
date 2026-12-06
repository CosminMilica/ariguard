# proto — Tasks

gRPC contract (agent ↔ ingest, agent ↔ fleet). See [ROADMAP.md](../ROADMAP.md).
Legend: `[ ]` todo · `[~]` in progress · `[x]` done · `[!]` blocked.

## Phase 0 — Code generation
| ID | Task | Depends | Done when |
|---|---|---|---|
| `[x]` PROTO-0.1 | `buf` setup + `make proto` target generating Go | — | done (E0.5): `make proto` regenerates `pkg/proto/...`; `ci-contract` checks it is fresh |

## Phase 3 — Finalize contract
| ID | Task | Depends | Done when |
|---|---|---|---|
| `[x]` PROTO-3.1 | Finalize service + messages; versioning policy | PROTO-0.1 | done (E0.5): `ariguard/events/v1`, `ariguard/fleet/v1`; policy in [README.md](README.md) |
