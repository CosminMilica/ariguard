# AriGuard — packaging & release

Ship the whole app (agent + console) as versioned, public container images on
GHCR, installable with one Helm command. Status: `[ ]` todo.

Decisions
- GHCR packages are **public** (no imagePullSecret in the cluster).
- Registry namespace: `ghcr.io/cosminmilica`.
- Images: `ariguard-agent`, `ariguard-console-backend`, `ariguard-console-frontend`.
- Multi-arch `linux/amd64,linux/arm64` (runners are amd64, the dev VM is arm64).

## 1. Helm chart — one umbrella for the whole app

```
deploy/helm/ariguard/
  Chart.yaml            # name: ariguard, version (chart), appVersion (release)
  values.yaml
  templates/
    _helpers.tpl
    namespace.yaml
    agent/            rbac.yaml  daemonset.yaml
    console/          backend-deployment.yaml  backend-service.yaml  backend-pvc.yaml
                      frontend-deployment.yaml frontend-service.yaml
    ingress.yaml      # optional, gated by values
```

`values.yaml` (the knobs):
| Key | Default | Meaning |
|---|---|---|
| `image.registry` | `ghcr.io/cosminmilica` | pull base |
| `image.tag` | `.Chart.appVersion` | image tag for all images |
| `<component>.digest` | `""` | pin that image by digest; wins over the tag |
| `dev` | `false` | throwaway installs: no token or policy key required |
| `auth.token` / `auth.existingSecret` | `""` | control-plane token; required with a console |
| `agent.policySigning.publicKey` | `""` | policy-signing key; required with `policySync` and a console |
| `agent.enforce` | `false` | detect vs enforce |
| `agent.sinkUrl` | auto → console backend svc | where the agent pushes |
| `agent.resources` / `console.*.resources` | modest requests | hygiene |
| `console.enabled` | `true` | deploy the console or agent-only |
| `console.storage.size` | `1Gi` | SQLite PVC |
| `console.expose` | `none\|nodePort\|ingress` | how to reach the UI |

Install: `helm upgrade --install ariguard deploy/helm/ariguard -n ariguard-system --create-namespace --set auth.token=<token> --set-file agent.policySigning.publicKey=ariguard-policy.pub`.
The raw `deploy/k8s` kustomize stays for quick local dev; Helm is the shipped path.

## 2. CI — build + push to GHCR (`.github/workflows/release.yml`)

Triggers: push to `main`, tags `v*`, and manual `workflow_dispatch`. Each run first calls
`ci.yml` on the same commit; images are built only if CI passes, and a tag also waits for a
reviewer in the `release` environment. `permissions: {}` at the top; the image job gets
`contents: read` + `packages: write`.

Steps:
1. Build the BPF object + agent binary + golden (bpf-linker, as the e2e job does); the `.bpf.o` is arch-independent BPF bytecode, the Go binary is per-arch.
2. `docker/setup-buildx-action` + `docker/setup-qemu-action` for multi-arch.
3. `docker/login-action` to `ghcr.io` with `GITHUB_TOKEN`.
4. `docker/build-push-action` for each of the 3 images, `platforms: linux/amd64,linux/arm64`, Dockerfiles under `console/{backend,frontend}` and `deploy/docker` (agent).
5. Tags per image: `sha-<short>` always; `edge` on `main`; `X.Y.Z` and `X.Y` on a release tag `vX.Y.Z` (no `v` prefix, no `latest`). The tag must match `VERSION` or the release fails.
6. First publish: mark each package **public** in the repo's package settings (one-time).

Optional on `v*` tags: `helm package` + `helm push` the chart as an **OCI artifact** to
`oci://ghcr.io/cosminmilica/charts`, so `helm install oci://ghcr.io/cosminmilica/charts/ariguard --version X.Y.Z` works.

## 3. Open points (thought-through)
- **Versioning**: the `VERSION` file is the single source. The Makefile, image tags and the chart `version`/`appVersion` follow it; `make ci-version` fails on drift. `edge` tracks `main`; there is no `latest`.
- **Agent multi-arch**: build the Go binary per target arch inside buildx; copy the shared `.bpf.o`. (Agent image today is single-arch via `make image`; the release job uses buildx instead.)
- **Gate on CI**: `release.yml` runs `ci.yml` first and publishes nothing from a red commit; PRs run `ci.yml` directly.
- **Local dev unchanged**: `make image` / kind-load / kustomize still work for the VM loop.

## CI tests (simple, not heavy gates)
Add to `ci.yml`:
- **console** job: `cd console/backend && go build ./... && go test ./...` (includes the ingest/scrape→API integration test) and `cd console/frontend && npm ci && npm run build` (vue-tsc type-check). The console is a separate module, so the root gates don't see it today.
- **helm** job (once the chart exists): `helm lint deploy/helm/ariguard` + `helm template … | kubeconform -strict`. Validation only, no cluster install.

Both are lightweight and run alongside the existing gates; they are not kernel/e2e-heavy.

## Implementation waves
1. Helm chart (templates + values) from the current manifests; `make helm-install`.
2. CI: add the `console` + `helm` test jobs above.
3. `release.yml`: multi-arch build + push of the 3 images to public GHCR.
4. (optional) Helm chart as OCI on tags.
5. Point `values.yaml` image tags at GHCR; verify `helm install` pulls public images into kind, then test end-to-end (deploy via Helm → run attacks → console shows real incidents).
