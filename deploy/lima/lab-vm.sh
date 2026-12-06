#!/usr/bin/env bash
# Throwaway lab VM for safety:vm-ephemeral scenarios (docs/lab-safety.md). Built from the dev
# template without host mounts; the repo is copied in, and the creation marker is written once.
#
#   deploy/lima/lab-vm.sh up      -> prints the VM name
#   deploy/lima/lab-vm.sh down <name>
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)

case "${1:-}" in
up)
  name="ariguard-lab-$(date +%Y%m%d%H%M%S)"
  # The marker is the VM's creation time (RFC 3339); provision scripts run on every boot, so keep it.
  limactl create --tty=false --name="$name" \
    --set '.mounts = [] | .provision += [{"mode": "system", "script": "#!/bin/bash\n[ -e /etc/ariguard-lab-vm ] || date -u +%FT%T+00:00 >/etc/ariguard-lab-vm\n"}]' \
    "$root/deploy/lima/ariguard.yaml" >&2
  limactl start --tty=false --timeout=20m "$name" >&2
  limactl stop "$name" >&2 && limactl start --tty=false --timeout=20m "$name" >&2 # BPF LSM cmdline
  git -C "$root" archive --format=tar HEAD | limactl shell "$name" -- bash -c 'mkdir -p ~/ariguard && tar -xf - -C ~/ariguard'
  echo "$name"
  ;;
down)
  name="${2:?usage: $0 down <name>}"
  [[ $name == ariguard-lab-* ]] || { echo "refusing to delete $name: not a lab VM" >&2; exit 1; }
  limactl delete --force "$name"
  ;;
*)
  echo "usage: $0 up | down <name>" >&2
  exit 2
  ;;
esac
