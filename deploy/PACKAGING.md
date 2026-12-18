# AriGuard — packaging & release

Ship the whole app (agent + console) as versioned, public container images on
GHCR, installable with one Helm command. Status: `[ ]` todo.

Decisions
- GHCR packages are **public** (no imagePullSecret in the cluster).
- Registry namespace: `ghcr.io/cosminmilica`.
- Images: `ariguard-agent`, `ariguard-console-backend`, `ariguard-console-frontend`, `ariguard-rulegen`.
  The honeypot image is not published (isolated lab use only).
- Multi-arch `linux/amd64,linux/arm64` for every image; the Dockerfiles need BuildKit (`docker buildx`).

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

Triggers: push to `main` and manual `workflow_dispatch`. Each run first calls `ci.yml` on the
same commit; images are built only if CI passes, and a release also waits for a reviewer in the
`release` environment. `permissions: {}` at the top; the image job gets
`contents: read` + `packages: write` + `id-token: write` (keyless signing) + `attestations: write`,
and only the release-assets job gets `contents: write`.

The version comes from the commits. On `main`, the version job runs
`testdata/scripts/commits.sh next-version` over the commits since the last `vX.Y.Z` tag; PRs are
squash-merged, so each commit is a PR title:

| Commit since the last tag | Release |
|---|---|
| `type(scope)!: …` or a `BREAKING CHANGE:` footer | major, `X+1.0.0` (also before 1.0) |
| `feat: …` | minor, `X.Y+1.0` |
| `fix: …`, `perf: …`, `revert: …` | patch, `X.Y.Z+1` |
| `build`, `chore`, `ci`, `docs`, `refactor`, `test` only | none, the run publishes `edge` |

The highest bump wins. A release run waits for the `release` approval, publishes `X.Y.Z`, then
creates the tag `vX.Y.Z` on the commit and the GitHub release with notes generated from the merged
PRs. To force a version, run the workflow on `main` with the `version` input. There is no
`VERSION` file and no changelog file: Chart.yaml stays at `0.0.0-dev`/`edge` and the release sets
the chart `version`/`appVersion` when it packages it. `pr-title.yml` checks the PR title and
`commits.yml` every commit of a PR.

Steps:
1. `docker/setup-qemu-action` + `docker/setup-buildx-action`; `docker login ghcr.io` with `GITHUB_TOKEN`.
2. `make images-ghcr IMAGE_TAGS=sha-<short>`: builds the BPF objects once (arch-independent bytecode) and a
   static agent per arch (`bin/linux_<arch>/ariguard-agent`, `CGO_ENABLED=0 -trimpath`, version
   ldflags), then `docker buildx build --platform linux/amd64,linux/arm64 --push` for the 4 images.
   The agent image picks its binary by `TARGETARCH` and ships `ariguard.bpf.o` and `ariguard-ev.bpf.o`;
   the console builds cross-compile on the build platform, so only rulegen's `pip install` and the
   frontend's `apk` upgrade run under QEMU. Only the `sha-<short>` tag is pushed at this point.
3. `make images-check images-digests`: every image has a linux/amd64 and a linux/arm64 manifest;
   from here on each image is used by its index digest (`bin/images.txt`).
4. `make images-scan` (P.4 gate): trivy on every image and platform; any fixable CRITICAL
   vulnerability fails the run, so nothing past `sha-<short>` is published. No ignore file.
5. `make images-sign`: a syft SPDX SBOM per image and platform, `cosign sign --recursive` on the
   index digest (index + platform images), `cosign attest --type spdxjson` of each SBOM on its
   platform digest; then `actions/attest-build-provenance` per image, pushed to GHCR.
6. `make images-tag`: adds `edge` on `main`, `X.Y.Z` and `X.Y` on a release (no `v` prefix, no
   `latest`) to the same digests, and fails if a tag lands on another digest.
7. On a release: `helm push` the chart to `oci://ghcr.io/cosminmilica/charts`, `cosign sign` it by
   digest (keyless, the workflow's identity) and attest its provenance, so
   `helm install oci://ghcr.io/cosminmilica/charts/ariguard --version X.Y.Z` works.
8. On a release, the release-assets job creates the tag and the GitHub release with
   `ariguard-agent-linux-{amd64,arm64}`, the chart `.tgz`, the 8 SBOMs, `checksums.txt` and its
   `cosign sign-blob` bundle `checksums.txt.sigstore.json`, plus one provenance attestation over
   every file in `checksums.txt`. A run that fails before this step leaves no tag.
9. First publish: mark each package **public** in the repo's package settings (one-time), the chart included.

Verify a release with `make verify-release V=X.Y.Z` (cosign, gh): every image's signature, its
SBOM attestation per platform and its provenance, then the chart, then the release assets against
the signed `checksums.txt`. `make verify-images V=edge` checks the `edge` images only. The trivy and
syft versions are pinned with their sha256 in `.github/actions/setup` (input `supply-chain`), like helm.

## 3. Open points (thought-through)
- **Versioning**: the `vX.Y.Z` tags are the single source (§2). Chart.yaml stays at `0.0.0-dev`/`edge` and `make ci-version` fails if it is bumped by hand; `make chart-package VERSION=X.Y.Z` sets both. `edge` tracks `main`; there is no `latest`.
- **Agent multi-arch**: the Go binary is cross-compiled per arch outside buildx (`AGENT_ARCHES`); the image copies `bin/linux_${TARGETARCH}`. `make image` builds the host arch only.
- **arm64 CI**: `Kernel arm64` (runner kernel, plus 6.6 in vimto when the runner has KVM; verifier ceiling only, the baseline is x86) and `Helm install (kind, arm64)` run on `ubuntu-24.04-arm`.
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
