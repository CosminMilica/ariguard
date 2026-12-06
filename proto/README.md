# proto

```
proto/
├── buf.yaml                       lint (STANDARD) + breaking (FILE) rules
└── ariguard/
    ├── events/v1/events.proto     agent → ingest: EventBatch, OCSF class noted per message
    └── fleet/v1/fleet.proto       FleetService: Enroll, Renew, Connect (config + signed commands)
buf.gen.yaml                       repo root; protoc-gen-go(-grpc) run via `go tool` (pinned in go.mod)
pkg/proto/ariguard/{events,fleet}/v1/   generated Go, committed
```

| Command | What |
|---|---|
| `make proto` | regenerate `pkg/proto` (needs `buf` and Go) |
| `make ci-hygiene` | `buf lint proto` |
| `make ci-contract` | `pkg/proto` matches the `.proto` files; `buf breaking` against `origin/main` |

Versioning: a `v1` package only grows. Never renumber or retype a field; a removed field or
value becomes `reserved`. An incompatible change is a new `v2` package next to `v1`.

`agent/internal/schema` fails when a field the sensor produces has no field in `events.v1`.

[docs/scenario-events.md](../docs/scenario-events.md) maps every attack scenario of the EDR plan to
the events it produces; a new scenario or event type updates it.
