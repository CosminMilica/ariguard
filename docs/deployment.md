# Deployment & development

## How it deploys

The eBPF object and the compiled rules are **baked into the agent image** — there is no
separate "BPF deployment". The agent runs as a privileged **DaemonSet** (one pod per node)
and, at startup, loads the object and attaches the programs into that node's kernel,
covering every pod on the node. One `helm install` brings up the agent and the monitoring
console; images are published on GHCR.

```mermaid
flowchart LR
  ghcr[("GHCR images")] -->|helm install| K
  subgraph K["Kubernetes cluster"]
    subgraph nd["each node · agent DaemonSet"]
      ag["ariguard-agent<br/>(privileged)"] -->|load + attach| kn["kernel<br/>FSM engine + maps"]
      wl["workload pods"] -. syscalls .-> kn
      ag ==>|SIGKILL on terminal| wl
    end
    co["console<br/>backend · SQLite · frontend"]
    ag -->|audit + metrics| co
  end
  usr(["browser"]) --> co
```

**Modes** (Helm values): detect (the default, `agent.enforce=false`) observes only, enforce
(`agent.enforce=true`) kills at the terminal step, and
`agent.isolate` (default `off`; `off|dryrun|on`) appends `--isolate=<mode>` so that on a confirmed
terminal mitigation the agent **autonomously quarantines the pod** — it labels it
`ariguard.io/quarantine=true` and, in mode `on`, applies a namespace-scoped deny-all NetworkPolicy
(`ariguard-quarantine`); `dryrun` labels only. This needs extra RBAC on the agent ClusterRole
(`pods: get,patch` and `networking.k8s.io/networkpolicies: get,list,create,update`), which the
chart and the `deploy/k8s/base/rbac.yaml` base already grant. Policy can be hot-swapped in place
(SIGHUP). The chart refuses to render without a control-plane token and a policy-signing public
key unless `dev=true` (throwaway installs only). The full chart and all values are documented in
[deploy/helm/ariguard](../deploy/helm/ariguard/README.md).

```sh
ariguard-ctl keygen --out ariguard-policy
helm upgrade --install ariguard deploy/helm/ariguard -n ariguard --create-namespace \
  --set auth.token="$(openssl rand -hex 32)" \
  --set-file agent.policySigning.publicKey=ariguard-policy.pub
kubectl -n ariguard port-forward svc/ariguard-console-frontend 8080:80   # open http://localhost:8080
```

## Technology stack

| Layer | Choice |
|---|---|
| eBPF data plane | **Rust + [Aya](https://aya-rs.dev/)** (`aya-ebpf`, `no_std`, zero-alloc) |
| Kernel hooks | tracepoints (`sys_enter_*`); **BPF LSM** (`lsm/*`): `sb_mount`/`move_mount` for `-EPERM` deny, `file_open`/`bprm_check_security`/`socket_connect`/`unix_stream_connect` for the TOCTOU re-check |
| Node agent / loader | **Go + [cilium/ebpf](https://github.com/cilium/ebpf)**, DaemonSet |
| Console | **Go + SQLite** backend, **Vue 3 + Vite** frontend |
| Cluster control plane | **Go + controller-runtime** (CRDs, distribution) — phase 3 |
| Rule compiler | **Python** — sequence mining (ML) + optional LLM for NL→FSM |
| Local dev / demo | **Linux VM** (Lima) + **kind** single-node cluster |

The eBPF objects are authored in Rust (`aya-ebpf`) but loaded by the Go agent
(`cilium/ebpf`); shared layouts live in `bpf/ariguard-common` and are mirrored in `pkg/fsm`
with size/offset tests. Design decisions are in [architecture.md](architecture.md).

## Repository layout

```
ariguard/
├── bpf/                      # eBPF data plane — Rust (no_std, zero-alloc)
│   ├── ariguard-ebpf/        #   kernel programs + FSM engine
│   └── ariguard-common/      #   shared ABI types / map layouts
├── agent/                    # node DaemonSet — Go, cilium/ebpf (loader, audit, sink, metrics, podsync)
├── console/                  # monitoring console — Go+SQLite backend, Vue frontend (separate module)
├── control-plane/            # cluster operator — Go (phase 3)
├── pkg/fsm/                  # shared Go ABI mirror (size/offset tests)
├── compiler/                 # threat-intel → FSM tables — Python (ML/LLM)
├── proto/                    # gRPC contract (agent ↔ control-plane)
├── deploy/
│   ├── docker/               # agent image Dockerfile
│   ├── kind/, lima/          # local cluster + VM
│   ├── k8s/                  # raw manifests (base + detect/enforce/console overlays)
│   └── helm/ariguard/        # umbrella chart (agent + console)
├── testdata/                 # benign + attack workloads, golden bundle, checker
├── docs/                     # how-it-works, deployment, architecture, threat-model
└── Makefile                  # Rust / Go / Python / Helm orchestration
```

## Requirements

- Linux kernel **≥ 5.8** (BPF ringbuf) with BTF (`/sys/kernel/btf/vmlinux`); `CONFIG_BPF_LSM=y` with `bpf`
  in `/sys/kernel/security/lsm` for the `-EPERM` deny (kill fallback otherwise). Per arch and
  kernel: [edr-plan.md §5.2](edr-plan.md#52-kernel-and-architecture-matrix).
- Autonomous isolation (`--isolate=on`) is **CNI-agnostic** and does not require Cilium: a
  NetworkPolicy-enforcing CNI (**Cilium/Calico**) makes the deny-all policy cut traffic (pod stays
  up for investigation); on a CNI that ignores NetworkPolicy (kindnet, kind's default) use
  `--isolate-fallback=evict`, which deletes the pod to cut its network instead.
- Rust toolchain + `bpf-linker`; Go ≥ 1.27; Python ≥ 3.11.
- macOS dev: a Linux VM (Lima) + kind.

## Local quickstart (dev)

```sh
make dev-up                       # Lima VM + kind + kubeconfig
make golden                       # compiler/rules/*.yml -> testdata/golden/policy.bin
# in the VM (limactl shell ariguard), from the repo:
make build-bpf build-agent image kind-load
kubectl apply -k deploy/k8s/overlays/enforce     # or overlays/isolate (--enforce --isolate=on), or overlays/console
testdata/scripts/phase1-exit-check.sh            # benign + attack workloads, asserted
```

CI gates (all green): `make ci` (hygiene, unit+coverage, contract, console, helm, security,
bpf), the kernel matrix 5.15→stable, and the kind e2e. See the Makefile `ci-*` targets.
