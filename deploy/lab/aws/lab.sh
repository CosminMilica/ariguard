#!/usr/bin/env bash
# Cloud lab runs (docs/lab-safety.md). Needs the baseline applied and credentials for the lab account.
#
#   deploy/lab/aws/lab.sh up [TTL] [LAB_CIDR]   TTL like 30m or 4h (default 4h, at most 24h); prints the stack
#   deploy/lab/aws/lab.sh down <stack>
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)

case "${1:-}" in
up)
  expires=$(
    python3 - "${2:-4h}" <<'PY'
import datetime, re, sys
m = re.fullmatch(r"(\d+)([mh])", sys.argv[1])
if not m:
    sys.exit("TTL must look like 30m or 4h")
ttl = datetime.timedelta(**{"minutes" if m[2] == "m" else "hours": int(m[1])})
if ttl > datetime.timedelta(hours=24):
    sys.exit("TTL is at most 24h")
print((datetime.datetime.now(datetime.UTC) + ttl).replace(microsecond=0).isoformat())
PY
  )
  out=$(tofu -chdir="$here/baseline" output -json)
  val() { python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]]["value"])' "$1" <<<"$out"; }
  name="ariguard-lab-$(date -u +%Y%m%d%H%M%S)"
  aws cloudformation create-stack --stack-name "$name" \
    --template-body "file://$here/lab-vpc.yaml" \
    --role-arn "$(val stack_role_arn)" \
    --tags Key=ariguard-lab,Value=true Key=ttl-expires,Value="$expires" \
    --parameters \
    ParameterKey=LabCidr,ParameterValue="${3:-10.77.0.0/24}" \
    ParameterKey=EgressVpcId,ParameterValue="$(val egress_vpc_id)" \
    ParameterKey=EgressRouteTableId,ParameterValue="$(val egress_route_table_id)" \
    ParameterKey=EgressCidr,ParameterValue="$(val egress_cidr)" \
    ParameterKey=ProxyIp,ParameterValue="$(val proxy_ip)" \
    ParameterKey=S3PrefixListId,ParameterValue="$(val s3_prefix_list_id)" \
    ParameterKey=NodeProfile,ParameterValue="$(val node_profile)" \
    ParameterKey=DecoyProfile,ParameterValue="$(val decoy_profile)" >&2
  aws cloudformation wait stack-create-complete --stack-name "$name" >&2
  echo "$name (expires $expires)" >&2
  echo "$name"
  ;;
down)
  name="${2:?usage: $0 down <stack>}"
  [[ $name == ariguard-lab-* ]] || { echo "refusing to delete $name: not a lab stack" >&2; exit 1; }
  aws cloudformation delete-stack --stack-name "$name"
  aws cloudformation wait stack-delete-complete --stack-name "$name"
  ;;
*)
  echo "usage: $0 up [TTL] [LAB_CIDR] | down <stack>" >&2
  exit 2
  ;;
esac
