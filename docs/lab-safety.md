# Lab safety

Realistic attack tests (runc CVEs, PwnKit, IMDS theft) must never leave the lab. Every Robot
scenario carries one `safety:` tag (T.1); the runner refuses a scenario whose tier the current
machine does not satisfy, and the test fails with `refused: <reason>` instead of running.

## Tiers

| Tag | Runs on | Allowed | Refused unless |
|---|---|---|---|
| `safety:ci` | CI runner, kind, dev VM | simulations only: no PoC code, network only to sinks inside the cluster | — |
| `safety:vm-ephemeral` | a throwaway VM made for the run (`make lab-vm-up`) | pinned PoCs with the payload replaced | `systemd-detect-virt --vm` reports a VM and `/etc/ariguard-lab-vm` exists and is younger than 24 h |
| `safety:cloud-lab` | the isolated AWS lab (`make lab-up`) | cloud scenarios: IMDS theft, cloud APIs | IMDS reports the instance tag `ariguard-lab=true` and the account is in `deploy/lab/aws/accounts` |

Never on the GitHub runner itself, whatever the tier above `ci`: it has internet access and a
`GITHUB_TOKEN`. The dev VM (`deploy/lima/ariguard.yaml`) is not ephemeral either: it mounts the
checkout writable and lives for weeks. The lab VM (`deploy/lima/lab.yaml`) mounts nothing, uses
user-mode networking and writes the marker when it is created; `make lab-vm-down` deletes it.

## Proof-of-concept code

- Listed in `tests/lab/pocs.yaml`: upstream repo, a 40-hex commit, the sha256 of the source
  archive, and the patch that replaces the payload.
- The payload is replaced by a marker write (`/tmp/ariguard-marker-<run nonce>`); the scenario
  asserts the marker is absent (blocked) or present (missed). No shell, no persistence, no callback
  outside the lab sinks.
- Built from source on the lab machine as `lab.local/<name>`; never pushed to a registry.
- `tests/meta/test_lab_safety.py` enforces the pinning, the image prefix and that nothing under
  `tests/lab` or `deploy/lab` pushes an image.

## Cloud lab

```
lab account (one region)
├── baseline (OpenTofu, applied once)   deploy/lab/aws/baseline
│   ├── artifact bucket                  read only through the lab VPC endpoint
│   ├── egress VPC + Squid proxy         domain allowlist, the only way out
│   ├── decoy role                       deny-all; what an IMDS theft steals
│   ├── reaper Lambda, every 15 min      deletes lab stacks past ttl-expires
│   └── budget alarm                     $30/month
└── lab run (CloudFormation, one stack)  deploy/lab/aws/lab-vpc.yaml
    ├── VPC, private subnet only         no IGW, no NAT
    ├── peering to the egress VPC        route to the proxy only
    ├── S3 + SSM endpoints               artifacts in, shell via SSM
    ├── node                             agent, kind, scenarios; IMDS hop limit 1
    └── sink                             C2/exfil listener and IMDS victim, decoy role
```

- Every stack is tagged `ariguard-lab=true` and `ttl-expires=<RFC 3339>`; a stack without a valid
  TTL counts as expired. Deleting the stack removes everything in dependency order.
- No real credentials enter the lab. The node role can only read the artifact bucket and talk to
  SSM, and its pods cannot reach its IMDS. The sink's IMDS is reachable (hop limit 2) and returns
  the decoy role, which denies everything: that is what an IMDS theft scenario steals.
- Apply the baseline once with credentials for the lab account
  (`tofu -chdir=deploy/lab/aws/baseline apply -var alert_email=...`), then list the account id in
  `deploy/lab/aws/accounts` so `cloud-lab` scenarios are allowed there.

```sh
make lab-vm-up                  # throwaway VM for vm-ephemeral; prints its name
make lab-vm-down NAME=<name>
make lab-up TTL=4h              # cloud lab run (at most 24h); prints the stack name
make lab-down STACK=<name>      # or let the reaper do it
make scenarios                  # refuses tiers this machine does not satisfy
```

## Rules for new scenarios

- Pick the lowest tier that still exercises the behaviour; a `ci` simulation beats a VM PoC.
- A new PoC goes into `tests/lab/pocs.yaml` with its payload patch in the same change.
- Sinks are lab hosts; never an external domain, never a paste or webhook service.
