# CI gates

A PR merges only if every layer is verified: format, unit, cross-language contract,
BPF build, verifier load on real kernels, and the end-to-end attack/benign check.
Every gate is a `make ci-*` target; CI runs exactly those targets. One workflow, jobs
chained as a pipeline:

```
Lint ──────┐
Unit ──────┼──► Build BPF ──┬──► Kernel (5.15 · 6.1 · 6.6 · 6.12 · 7.0 · stable · host) ──┐
Contracts ─┘                └──► End-to-end ─────────────────────────────────────────┼──► CI
Security ────────────────────────────────────────────────────────────────────────────┘
```

`CI` aggregates every job into a summary table and is the single required check.
Kernel and e2e jobs reuse the object built once in `Build BPF`.

## Cost: free only

The repo is public, so everything runs on free GitHub tiers. No paid runners or services.

| Need | Free option | Limit to respect |
|---|---|---|
| Runners | GitHub-hosted `ubuntu-latest` (x86, has KVM) | standard runners only, never larger runners; 6 h per job |
| Kernel VMs | vimto + `ghcr.io/cilium/ci-kernels` | pulled from public ghcr, no own registry |
| Cache | `Swatinem/rust-cache`, `setup-go` cache | 10 GB per repo, LRU eviction |
| Artifacts | `actions/upload-artifact` (BPF object, e2e audit on failure) | 7-day retention |
| Security | govulncheck, cargo-deny, pip-audit, gitleaks CLI (not the action) | — |
| Perf trend | `benchmark-action/github-action-benchmark` → `gh-pages` (later) | — |
| Deps | Dependabot | — |

## Gates

| Gate | Target | What it proves | Blocking |
|---|---|---|---|
| G0 hygiene | `ci-hygiene` | `cargo fmt --check`, `clippy -D warnings`, `gofmt`, `golangci-lint`, `ruff check/format`, `buf lint`, `shellcheck` | yes |
| G1 unit | `ci-unit` | `cargo test -p ariguard-common`, `go test ./...`, `pytest`, `check_audit.py --self-test` | yes |
| G2 contract | `ci-contract` | golden regenerated = committed, `go mod tidy -diff`, `buf breaking` vs `origin/main` | yes |
| G3 bpf | `ci-bpf` | object builds; Go mirror = object BTF (sizes, offsets, names, map types/capacities); program/section contract; ≤ 512 insns per program | yes |
| G4 kernel | `ci-kernel KERNEL=…`, `ci-kernel-host` | object loads + attaches on 5.15, 6.1, 6.6, 6.12, 7.0, stable (VM) and the runner kernel; chain → `compromised`, fragments, out of order, expiry, hot swap; S.2 re-check on the kernel's copy (path variants, racing thread, sys_enter-only fallback; connect on the runner kernel); S.3 flood: the kill record survives and sequence gaps equal the kernel drop counter (audit and exec rings); verifier stats per program ≤ 70% of 1M processed insns, no >15% (and >2,000 insns) regression vs baseline | yes |
| G5 e2e | `ci-e2e` | `go test ./test/e2e` on kind, directly on the runner kernel: detect + enforce exit checks, plus `TestIsolation` (quarantine label + deny-all NetworkPolicy via the isolate overlay) | yes |
| G6 security | `ci-security` | `govulncheck`, `cargo deny check`, `pip-audit`, `gitleaks` (full history) | yes |
| G8 helm | `ci-helm`, `ci-helm-install` | chart lints and renders valid manifests; defaults refuse to render without a token and policy key, `dev=true` renders detect-only; installs production-style (generated token and key, detect-only) on kind with PSA `baseline` as the cluster default: console in a `restricted` namespace, agent in its own `privileged` namespace, agent `/readyz` OK, console sees the agent, one rulegen run pushes a signed bundle that the agent verifies and hot-swaps | yes |
| G10 rule-gen | `ci-rulegen`, `ci-rulegen-host` | every generated Sigma rule compiles and, in-kernel, detects its attack driver and stays silent on the benign twin; `ARIGUARD_REQUIRE_GATE` turns a skip (no bundle, no drivers) into a failure | yes |
| G7 perf | — | latency + memory-vs-process (EVAL-4.1/4.2) | later, nightly only |

Triggers: every PR, every push to `main` and manual runs start `ci.yml`, which calls the
[arix](https://github.com/CosminMilica/arix) pipeline; `arix.yaml` lists the gates above as jobs.
Superseded PR runs are cancelled. The BPF object and the agent binaries go from G3 to the jobs that
need them as artifacts.

### Release gate (P.2)

arix builds images only when every gate of the same run passed: `edge` from `main`, plus `X.Y.Z`
when the commits make a release. Releases also wait for a reviewer in the `release` environment.
Only arix's publish, images and release jobs get write permissions. arix and every action are pinned
by commit SHA (`@<sha> # vX.Y.Z`, kept current by Dependabot); its tools come from `tools.lock`,
each checked against its sha256.

On `main`, arix reads the commits since the last `vX.Y.Z` tag: a breaking change (`!` or `BREAKING CHANGE:`) is a major release, `feat` a minor, `fix`,
`perf` or `revert` a patch, anything else no release. A release run publishes the images and the
cosign-signed chart to `oci://ghcr.io/cosminmilica/charts`, then tags `vX.Y.Z` and creates the
GitHub release (`deploy/PACKAGING.md` §2). PR titles (the
squash-merge message) must be `type(scope): summary`, e.g. `feat(P.5): publish the chart`;
arix's `commits` job checks the title and every commit of a PR against the types in `arix.yaml`.

Supply chain (P.4): images are pushed as `sha-<short>` only, then trivy fails the run on any
fixable HIGH or CRITICAL vulnerability (accepted ones in `.trivyignore`, with an expiry); images that pass are signed with cosign (keyless), get a syft SPDX
SBOM attestation per platform and GitHub build provenance, and only then are tagged `edge` or
`X.Y.Z`/`X.Y`. A release also uploads the static agent binaries, the chart, the SBOMs and a signed
`checksums.txt` to the GitHub release. arix's `security` job also scans every PR: gitleaks,
trivy config (`.trivyignore.yaml` justifies the agent's privileges per path), zizmor, gosec and
bandit, failing at HIGH. `make verify-release V=X.Y.Z` checks all of it; see `deploy/PACKAGING.md` §2.

## Kernel matrix (G4)

[vimto](https://github.com/lmb/vimto) boots each kernel from `ghcr.io/cilium/ci-kernels` and
runs `go test -tags integration` inside it as root (`.vimto.toml`).

All matrix kernels pass. Pre-6.8 verifiers need the path-prefix loop in `prefix_matches` to exit
on a constant bound, not on `plen`.

The runner kernel (7.0-azure) runs syscall tracepoint programs only on CPUs with a perf event
open for the tracepoint; the agent opens one per online CPU (D9). The `detected on every CPU`
test pins the chain to each CPU so this cannot regress.

Without KVM (e.g. inside the Lima VM): `VIMTO_DISABLE_KVM=true make ci-kernel KERNEL=5.15`.

`TestVerifierStats` loads every program with `LogLevelStats` and prints processed insns and peak
states. It fails above 70% of the 1M limit on every kernel, and on a >15% and >2,000-insn
regression against `testdata/verifier/baseline.json` on the pinned kernels (5.15, 6.1, 6.6, 6.12);
`7.0`, `stable` and the runner kernel move under the same label and get the ceiling only.
Each leg keeps `bin/verifier/<kernel>.json` (stats + violations) as its artifact; the arix gate renders them as one
program × kernel table in the run summary (`testdata/scripts/verifier-table.sh`).
Refresh the baseline from a CI run with `make verifier-baseline-ci RUN=<run id>` (x86 numbers, preferred)
or locally with `make verifier-baseline` (vimto on 5.15, 6.1, 6.6, 6.12).
`TestVerifierGateRejectsBloat` loads an ~800k-insn bounded loop and asserts the gate rejects it.

G5 runs on the runner kernel (≥ 6.8, BTF, tracepoints) because phase 1 needs no BPF LSM.
Phase 2 LSM tests need `lsm=...,bpf` on the cmdline, which the runner can't set: move G5 to a
[little-vm-helper](https://github.com/cilium/little-vm-helper) image then (CI-3.2).

## Layout

```
.github/
├── workflows/ci.yml          the arix pipeline: checks → Build BPF → kernel matrix + e2e → images → release
└── dependabot.yml            gomod, cargo, pip, actions (weekly, grouped)
.golangci.yml                 default linters, includes the integration tag
.vimto.toml                   kernel VM config for G4
arix.yaml                     the gates as arix jobs, the images, the chart and the release assets
.trivyignore                  accepted image vulnerabilities, each with a reason and an expiry
.trivyignore.yaml             accepted config findings per path, each with a reason
bpf/deny.toml                 cargo-deny policy
Makefile                      ci ci-hygiene ci-unit ci-contract ci-bpf ci-kernel ci-e2e ci-security ci-helm ci-helm-install verifier-baseline verifier-baseline-ci
pkg/fsm/btf_test.go           G3: ABI vs object BTF
agent/internal/loader/object_test.go       G3: program contract + insn budget
agent/internal/integration/chain_test.go   G4: chains in a child cgroup, asserts AG_AUDIT
agent/internal/integration/verifier_test.go G4: verifier stats per program + budget gate
agent/internal/integration/gate_test.go    G10: generated rules vs their attack and benign drivers
testdata/verifier/baseline.json            G4: committed verifier cost per pinned kernel
testdata/scripts/verifier-table.sh         G4: program × kernel verifier table for the run summary
testdata/scripts/helm-kind-install.sh      G8: chart install on kind with PSA baseline as the default
agent/internal/responder/*_test.go          G1: isolation — every mode, skip guards, mute, idempotency, retry, concurrency, report callback, NetworkPolicy spec (fake clientset, -race)
console/backend/api/quarantine_test.go      G1: quarantine ingest + read API
test/e2e/isolation_test.go                  G5: TestIsolation — quarantine label + deny-all NetworkPolicy on attackers, zero benign false positives, via the isolate overlay
compiler/tests/test_bundle.py              G2: committed full rule bundle (testdata/golden/policy-full.bin, 11 rules, `make bundle`) matches the rule files
```

The agent image ships the full rule library (`testdata/golden/policy-full.bin`, 11 rules);
`testdata/golden/policy.bin` (3 native rules) stays the cross-language parity golden.

Object tests skip when `bin/ariguard.bpf.o` is missing; CI sets `ARIGUARD_REQUIRE_OBJECT=1`
so they fail instead.

## Tasks

Legend: `[ ]` todo · `[~]` in progress · `[x]` done · `[!]` blocked.

| ID | Task | Depends | Done when |
|---|---|---|---|
| `[x]` CI-0.1 | `make ci-*` targets; golangci/buf/cargo-deny configs | — | all targets pass locally |
| `[x]` CI-0.2 | Pin Rust nightly + bpf-linker; Go toolchain in `go.mod` | — | toolchains read from repo files |
| `[~]` CI-0.3 | `ci.yml`: pipeline of jobs, aggregate `CI` check | CI-0.1 | green on main |
| `[x]` CI-1.1 | G3: BPF build job, object uploaded as artifact | CI-0.2 | object on every PR |
| `[x]` CI-1.2 | `pkg/fsm/btf_test.go`: ABI vs object BTF | CI-1.1 | resizing a field fails CI |
| `[x]` CI-1.3 | Insn budget per program | CI-1.1 | regression above 512 fails |
| `[x]` CI-2.1 | G4 vimto kernel matrix | CI-1.1 | programs load on 6.12 + stable |
| `[x]` CI-2.2 | Integration tests: chain, fragments, out of order, expiry, hot swap | CI-2.1 | manual phase-1 runs automated |
| `[x]` CI-2.3 | Make 5.15/6.1/6.6 blocking | BPF verifier fix | all matrix kernels pass |
| `[x]` CI-3.1 | G5 exit check on kind | CI-1.1 | exit check green on the runner |
| `[ ]` CI-3.2 | G5 on little-vm-helper with `lsm=bpf` + `demo-escape` | BPF-2.2 | phase 2 enforcement verified per PR |
| `[ ]` CI-4.1 | Branch protection + required checks | CI-0.3 | direct pushes to main blocked |
| `[ ]` CI-5.1 | Nightly perf trend (EVAL-4.1/4.2) | AGT-4.1, BPF-4.1 | results stored per run |
