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

```sh
helm upgrade --install ariguard deploy/helm/ariguard -n ariguard --create-namespace
kubectl label ns ariguard pod-security.kubernetes.io/enforce=restricted   # optional, recommended
```

| Namespace | Holds | PodSecurity |
|---|---|---|
| `ariguard-agent` (`agentNamespace.name`) | agent DaemonSet, ServiceAccount, auth Secret copy, policy key | `privileged`, labeled by the chart |
| release namespace (`-n`) | console, PVC, rulegen | `restricted`-compliant; Helm cannot label it, see above |

Agent-only (no console):

```sh
helm upgrade --install ariguard deploy/helm/ariguard -n ariguard \
  --set console.enabled=false
```

Detect mode (observe, no kill):

```sh
helm upgrade --install ariguard deploy/helm/ariguard -n ariguard \
  --set agent.enforce=false
```

## Access the console

```sh
# default (expose: none) — port-forward:
kubectl -n ariguard port-forward svc/ariguard-console-frontend 8080:80
# then open http://localhost:8080

# or expose it directly:
helm upgrade --install ariguard deploy/helm/ariguard -n ariguard \
  --set console.expose=nodePort           # NodePort on the frontend
# or
  --set console.expose=ingress --set console.ingress.host=ariguard.example.com
```

## Values

| Key | Default | Description |
|---|---|---|
| `image.registry` | `ghcr.io/cosminmilica` | image registry/namespace |
| `image.tag` | `""` → `Chart.appVersion` | tag for all images (`X.Y.Z`, no `v`) |
| `agent.digest`, `rulegen.digest`, `console.backend.digest`, `console.frontend.digest` | `""` | pin that image by digest (`sha256:…`); wins over the tag |
| `image.pullPolicy` | `IfNotPresent` | pull policy |
| `agent.image` | `ariguard-agent` | agent image name |
| `agent.enforce` | `true` | `true` = kill at the terminal step; `false` = observe only |
| `agent.deny` | `false` | `true` = refuse deny-action syscalls with `-EPERM` via BPF LSM where a hook exists (needs `enforce` + a kernel with BPF LSM; kill fallback otherwise) |
| `agent.isolate` | `"off"` | `off` \| `dryrun` \| `on` → appends `--isolate=<mode>`; `on` quarantines a pod after a confirmed terminal mitigation (label + deny-all NetworkPolicy), `dryrun` labels only. NetworkPolicy enforcement is done by the CNI (Cilium/Calico); see `agent.isolateFallback` for CNIs that don't |
| `agent.isolateFallback` | `"off"` | `off` \| `evict` → appends `--isolate-fallback=<mode>`; `evict` deletes a quarantined pod to cut its network on CNIs that ignore NetworkPolicy (e.g. kindnet). Destructive; only with `isolate: on` |
| `agent.sinkUrl` | `""` | where the agent pushes audit; empty + console on → the console backend svc |
| `agent.policySync` | `true` | poll the console for a newer policy bundle and hot-swap it without an image rebuild (control plane, F7); needs a sink URL. `false` appends `--policy-sync=false` to pin the baked-in bundle |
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
helm upgrade ariguard deploy/helm/ariguard -n ariguard --set agent.enforce=true
helm uninstall ariguard -n ariguard
```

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
  `make helm-install`, `make helm-uninstall`.
