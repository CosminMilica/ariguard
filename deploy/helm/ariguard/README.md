# AriGuard Helm chart

Deploys the whole app with one command: the **agent** (privileged DaemonSet that
loads the eBPF engine + rules into each node's kernel) and, optionally, the
**console** (backend + SQLite + frontend). Images are pulled from GHCR.

## Prerequisites
- Kubernetes ≥ 1.25, nodes on Linux kernel ≥ 5.7 with BTF (`/sys/kernel/btf/vmlinux`).
- The agent runs `privileged` with `hostPID` and host mounts (`/sys/kernel/tracing`,
  `/sys/fs/cgroup`) in its own namespace, `ariguard-agent`, which the chart creates with
  the PodSecurity `privileged` labels.
- The console and rulegen run in the release namespace and pass PodSecurity `restricted`
  (non-root, no capabilities, read-only root filesystem).
- Public images on `ghcr.io/cosminmilica` (or override `image.registry`).

## Install

The chart needs a control-plane token and a policy-signing public key, and refuses to render
without them (the error names what is missing):

```sh
ariguard-ctl keygen --out ariguard-policy   # keep ariguard-policy.key for signed pushes
helm upgrade --install ariguard deploy/helm/ariguard -n ariguard --create-namespace \
  --set auth.token="$(openssl rand -hex 32)" \
  --set-file agent.policySigning.publicKey=ariguard-policy.pub
kubectl label ns ariguard pod-security.kubernetes.io/enforce=restricted   # optional, recommended
```

Released charts are in GHCR, signed with cosign by the arix pipeline from this repository's
`main` (releases up to 0.2.0: by `CosminMilica/ariguard/.github/workflows/release.yml`). Use the
registry instead of the checkout, and verify the signature first:

```sh
cosign verify ghcr.io/cosminmilica/charts/ariguard:X.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/CosminMilica/arix/\.github/workflows/pipeline\.yml@' \
  --certificate-github-workflow-repository CosminMilica/ariguard \
  --certificate-github-workflow-ref refs/heads/main
helm upgrade --install ariguard oci://ghcr.io/cosminmilica/charts/ariguard --version X.Y.Z \
  -n ariguard --create-namespace \
  --set auth.token="$(openssl rand -hex 32)" \
  --set-file agent.policySigning.publicKey=ariguard-policy.pub
```

The images the chart pulls are signed with the same identity and carry an SPDX SBOM per platform
and GitHub build provenance (`gh attestation verify oci://ghcr.io/cosminmilica/ariguard-agent:X.Y.Z --repo CosminMilica/ariguard`).
From a checkout, `make verify-release V=X.Y.Z` checks the chart, every image and the release
assets; see [PACKAGING.md](../../PACKAGING.md) §2.

A fresh install is **detect-only**. Turn on kill once the alerts look right:

```sh
helm upgrade ariguard deploy/helm/ariguard -n ariguard --reuse-values --set agent.enforce=true
```

Sign policy pushes with the private key, see [policy signing](../../../docs/policy-signing.md).
The rulegen CronJob signs the bundles it pushes with the private key from a Secret in the release
namespace, and pushes nothing if that key does not match the agents' public key:

```sh
kubectl -n ariguard create secret generic ariguard-policy-signing --from-file=policy.key=ariguard-policy.key
helm upgrade ariguard deploy/helm/ariguard -n ariguard --reuse-values \
  --set rulegen.enabled=true --set rulegen.signingKey.existingSecret=ariguard-policy-signing
```

| Requirement | When | Without it |
|---|---|---|
| `auth.token` or `auth.existingSecret` | `console.enabled`, `agent.sinkUrl` or `rulegen.enabled` | the console accepts unauthenticated agents and policy pushes |
| `agent.policySigning.publicKey` | `agent.policySync` with a console | agents load unsigned policy from the console |
| `rulegen.signingKey.existingSecret` | `rulegen.enabled` with a public key | agents reject every rulegen bundle |

To keep the token out of Helm values, create a Secret with key `token` in both namespaces and
pass `auth.existingSecret`. The agent namespace must exist first, so create it with the
PodSecurity labels yourself:

```sh
kubectl create ns ariguard-agent
kubectl label ns ariguard-agent pod-security.kubernetes.io/enforce=privileged \
  pod-security.kubernetes.io/audit=privileged pod-security.kubernetes.io/warn=privileged
kubectl create ns ariguard
token=$(openssl rand -hex 32)
for ns in ariguard ariguard-agent; do
  kubectl -n $ns create secret generic ariguard-token --from-literal=token="$token"
done
helm upgrade --install ariguard deploy/helm/ariguard -n ariguard \
  --set auth.existingSecret=ariguard-token --set agentNamespace.create=false \
  --set-file agent.policySigning.publicKey=ariguard-policy.pub
```

Throwaway install (kind, a demo): `dev=true` lifts both requirements. Never in production.

```sh
helm upgrade --install ariguard deploy/helm/ariguard -n ariguard --create-namespace --set dev=true
```

| Namespace | Holds | PodSecurity |
|---|---|---|
| `ariguard-agent` (`agentNamespace.name`) | agent DaemonSet, ServiceAccount, auth Secret copy (`ariguard-auth`, or yours with `auth.existingSecret`), policy key | `privileged`, labeled by the chart |
| release namespace (`-n`) | console, PVC, rulegen | `restricted`-compliant; Helm cannot label it, see above |

Agent-only (no console, so no token or key needed):

```sh
helm upgrade --install ariguard deploy/helm/ariguard -n ariguard \
  --set console.enabled=false
```

## Access the console

```sh
# default (expose: none) — port-forward:
kubectl -n ariguard port-forward svc/ariguard-console-frontend 8080:80
# then open http://localhost:8080

# or expose it directly:
helm upgrade ariguard deploy/helm/ariguard -n ariguard --reuse-values \
  --set console.expose=nodePort           # NodePort on the frontend
# or
  --set console.expose=ingress --set console.ingress.host=ariguard.example.com
```

## Values

| Key | Default | Description |
|---|---|---|
| `dev` | `false` | throwaway installs only: lifts the `auth` and `agent.policySigning.publicKey` requirements |
| `auth.token` | `""` | control-plane bearer token, stored in Secret `ariguard-auth` in both namespaces; required with a console unless `dev` |
| `auth.existingSecret` | `""` | instead of `auth.token`: a Secret with key `token` you create in both namespaces |
| `image.registry` | `ghcr.io/cosminmilica` | image registry/namespace |
| `image.tag` | `""` → `Chart.appVersion` | tag for all images (`X.Y.Z`, no `v`) |
| `agent.digest`, `rulegen.digest`, `console.backend.digest`, `console.frontend.digest` | `""` | pin that image by digest (`sha256:…`); wins over the tag |
| `image.pullPolicy` | `IfNotPresent` | pull policy |
| `agent.image` | `ariguard-agent` | agent image name |
| `agent.enforce` | `false` | `false` = observe only; `true` = kill at the terminal step |
| `agent.deny` | `false` | `true` = refuse deny-action syscalls with `-EPERM` via BPF LSM where a hook exists (needs `enforce` + a kernel with BPF LSM; kill fallback otherwise) |
| `agent.telemetry` | `false` | `true` = load the `ev_*` object from the image and log exec events (experimental, E0.3) |
| `agent.isolate` | `"off"` | `off` \| `dryrun` \| `on` → appends `--isolate=<mode>`; `on` quarantines a pod after a confirmed terminal mitigation (label + deny-all NetworkPolicy), `dryrun` labels only. NetworkPolicy enforcement is done by the CNI (Cilium/Calico); see `agent.isolateFallback` for CNIs that don't |
| `agent.isolateFallback` | `"off"` | `off` \| `evict` → appends `--isolate-fallback=<mode>`; `evict` deletes a quarantined pod to cut its network on CNIs that ignore NetworkPolicy (e.g. kindnet). Destructive; only with `isolate: on` |
| `agent.sinkUrl` | `""` | where the agent pushes audit; empty + console on → the console backend svc |
| `agent.policySync` | `true` | poll the console for a newer policy bundle and hot-swap it without an image rebuild (control plane, F7); needs a sink URL. `false` appends `--policy-sync=false` to pin the baked-in bundle |
| `agent.policySigning.publicKey` | `""` | ed25519 public key (base64, from `ariguard-ctl keygen`); agents verify every console bundle against it. Required with `policySync` and a console unless `dev` |
| `agent.resources` | `100m`/`256Mi` requests, `512Mi` memory limit | agent container resources (no CPU limit) |
| `agent.priorityClass.{create,name,value}` | `true`, `ariguard-agent`, `1000000000` | own PriorityClass so the agent is scheduled ahead of workloads |
| `agent.maxUnavailable`, `agent.minReadySeconds` | `10%`, `30` | DaemonSet rollout pace |
| `agent.affinity` | Linux, not Fargate, not virtual-kubelet | node affinity for the DaemonSet |
| `agent.prometheusRule.{enabled,labels,window}` | `false`, `{}`, `5m` | a prometheus-operator `PrometheusRule` alerting on dropped or lost audit/telemetry records (needs the CRD; `labels` selects it into your Prometheus) |
| `console.enabled` | `true` | deploy the console (false = agent only) |
| `console.backend.image` | `ariguard-console-backend` | backend image name |
| `console.frontend.image` | `ariguard-console-frontend` | frontend image name |
| `console.storage.size` | `1Gi` | SQLite PVC size |
| `console.storage.storageClassName` | `""` | PVC storage class (empty = default) |
| `console.expose` | `none` | `none` \| `nodePort` \| `ingress` |
| `console.nodePort.port` | — | pin a NodePort when `expose=nodePort` |
| `console.ingress.{host,className,annotations,tls}` | `ariguard.local` | Ingress settings when `expose=ingress` |
| `agentNamespace.name` | `ariguard-agent` | agent namespace |
| `agentNamespace.create` | `true` | template it with the PodSecurity `privileged` labels |

## What gets created
- `ServiceAccount`, `ClusterRole` (+binding): pod list/watch, plus (for the
  responder) pods get/patch and `networking.k8s.io` networkpolicies
  get/list/create/update.
- `Namespace` `ariguard-agent` and `PriorityClass` `ariguard-agent`.
- `DaemonSet` `ariguard-agent` (privileged; loads the baked-in BPF object + policy).
  Probes: startup and liveness on `/healthz` (audit drain alive), readiness on `/readyz`
  (BPF programs attached too), all on the metrics port 9102.
- When `agent.prometheusRule.enabled`: `PrometheusRule` `ariguard-agent` (alerts
  `AriGuardPriorityRingDropped`, `AriGuardRingDropped`, `AriGuardEventsLost`).
- When `console.enabled`: `ariguard-console-backend` (Deployment + Service + PVC)
  and `ariguard-console-frontend` (Deployment + Service), plus a NodePort/Ingress
  when `console.expose` is set.

## Upgrade / uninstall

```sh
helm upgrade ariguard deploy/helm/ariguard -n ariguard --reuse-values --set agent.enforce=true
helm uninstall ariguard -n ariguard
```

### Upgrading to the safe defaults (P.7)

`helm upgrade` of a release without `auth.token` or `agent.policySigning.publicKey` now fails
with the render error. Pass them (see [Install](#install)), or `dev=true` for a throwaway
install. `agent.enforce` now defaults to `false`: a release that relied on the old default and
upgrades with `--reset-values` (or without `--reuse-values`) drops to detect-only, so set
`agent.enforce=true` explicitly. The console backend now rolls out with `Recreate`, so the
console is briefly down during an upgrade.

### Upgrading from a release in `ariguard-system`

Keep `-n ariguard-system`: the console and its PVC stay there and only the agent moves to
`ariguard-agent`. The console now runs as uid 65532; on storage that ignores `fsGroup`
(hostPath, kind's local-path), make the existing database writable once before upgrading:

```sh
kubectl -n ariguard-system exec deploy/ariguard-console-backend -- chown -R 65532:65532 /data
```

## Notes
- The eBPF object and compiled rules are **baked into the agent image** — there is
  no separate BPF deployment; the agent loads them at startup.
- Policy can be hot-swapped in place (SIGHUP) without reloading the programs.
- Make targets: `make helm-lint`, `make helm-template`, `make helm-package`,
  `make helm-install`, `make helm-uninstall`; pass values with `HELM_ARGS`, e.g.
  `make helm-install HELM_ARGS="-f my-values.yaml"`.
