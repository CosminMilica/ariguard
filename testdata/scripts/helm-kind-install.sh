#!/usr/bin/env bash
# P.6: install the chart on a kind cluster whose default Pod Security level is baseline. The release
# namespace is labeled restricted, so the console must pass restricted; the agent namespace must
# carry its own privileged labels. Installs production-style (P.7): a generated token and policy key,
# policy sync on, detect-only, and rulegen signing with the matching private key: one rulegen run
# must push a signed bundle that the agent verifies and hot-swaps (#107). Expects the images
# ariguard-agent, ariguard-console-backend, ariguard-console-frontend and ariguard-rulegen tagged
# $TAG in the local docker (make ci-helm-install builds them).
set -euo pipefail

CLUSTER=${CLUSTER:-ariguard-psa}
NS=${NS:-ariguard}
AGENT_NS=${AGENT_NS:-ariguard-agent}
TAG=${TAG:-ci}
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
token=$(openssl rand -hex 32)
pf=

cleanup() {
  if [[ -n $pf ]]; then kill "$pf" 2>/dev/null || true; fi
  if [[ -z ${KEEP:-} ]]; then
    kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  kubectl get pods -A -o wide >&2 || true
  kubectl get events -A --field-selector type=Warning >&2 || true
  kubectl -n "$AGENT_NS" logs -l app.kubernetes.io/name=ariguard-agent --tail=50 >&2 || true
  exit 1
}

cat >"$work/admission.yaml" <<'EOF'
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
  - name: PodSecurity
    configuration:
      apiVersion: pod-security.admission.config.k8s.io/v1
      kind: PodSecurityConfiguration
      defaults:
        enforce: baseline
        enforce-version: latest
        warn: restricted
        warn-version: latest
      exemptions:
        namespaces: [kube-system, local-path-storage]
EOF

cat >"$work/cluster.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    extraMounts:
      - hostPath: $work
        containerPath: /etc/kubernetes/psa
        readOnly: true
    kubeadmConfigPatches:
      - |
        kind: ClusterConfiguration
        apiServer:
          extraArgs:
            admission-control-config-file: /etc/kubernetes/psa/admission.yaml
          extraVolumes:
            - name: psa
              hostPath: /etc/kubernetes/psa
              mountPath: /etc/kubernetes/psa
              readOnly: true
              pathType: Directory
EOF

kind create cluster --name "$CLUSTER" --config "$work/cluster.yaml" --wait 120s
kubectl config use-context "kind-$CLUSTER"

# The default level is live: a privileged pod in an unlabeled namespace is rejected.
kubectl create namespace psa-probe
if kubectl -n psa-probe run probe --image=busybox --restart=Never \
  --overrides='{"spec":{"containers":[{"name":"probe","image":"busybox","securityContext":{"privileged":true}}]}}' 2>"$work/probe.err"; then
  fail "a privileged pod was admitted under the baseline default"
fi
grep -q 'violates PodSecurity "baseline' "$work/probe.err" || fail "unexpected probe error: $(cat "$work/probe.err")"
kubectl delete namespace psa-probe --wait=false

for img in ariguard-agent ariguard-console-backend ariguard-console-frontend ariguard-rulegen; do
  kind load docker-image "$img:$TAG" --name "$CLUSTER"
done

kubectl create namespace "$NS"
kubectl label namespace "$NS" pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/warn=restricted

(cd "$root" && go run ./control-plane/cmd/ariguard-ctl keygen --out "$work/policy")
kubectl -n "$NS" create secret generic ariguard-policy-signing --from-file=policy.key="$work/policy.key"
helm install ariguard "$root/deploy/helm/ariguard" -n "$NS" \
  --set image.registry=docker.io/library --set image.tag="$TAG" --set image.pullPolicy=Never \
  --set auth.token="$token" --set-file agent.policySigning.publicKey="$work/policy.pub" \
  --set rulegen.enabled=true --set rulegen.signingKey.existingSecret=ariguard-policy-signing \
  --wait --timeout 6m 2>&1 | tee "$work/helm.out" || fail "helm install"
if grep -qi 'PodSecurity' "$work/helm.out"; then
  fail "Pod Security warnings during install"
fi

[[ $(kubectl get namespace "$AGENT_NS" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}') == privileged ]] ||
  fail "$AGENT_NS is not labeled privileged"

# helm --wait counts a DaemonSet ready at desired - maxUnavailable, which is 0 on one node.
kubectl -n "$AGENT_NS" rollout status daemonset/ariguard-agent --timeout=3m || fail "agent rollout"

pod=$(kubectl -n "$AGENT_NS" get pod -l app.kubernetes.io/name=ariguard-agent -o jsonpath='{.items[0].metadata.name}')
for path in healthz readyz; do
  out=$(kubectl get --raw "/api/v1/namespaces/$AGENT_NS/pods/$pod:9102/proxy/$path") || fail "agent /$path: $out"
  echo "agent /$path: $out"
done
[[ $(kubectl -n "$AGENT_NS" get pod "$pod" -o jsonpath='{.spec.priorityClassName}') == ariguard-agent ]] ||
  fail "agent pod has no ariguard-agent priority class"
[[ $(kubectl -n "$AGENT_NS" get pod "$pod" -o jsonpath='{.spec.containers[0].args}') != *--enforce* ]] ||
  fail "the default install enforces"
grep -q 'policy signature verification enabled' <<<"$(kubectl -n "$AGENT_NS" logs "$pod")" ||
  fail "the agent did not load the policy key"

# The console requires the token on its whole API, so the agent only shows up if its token works.
kubectl -n "$NS" port-forward svc/ariguard-console-frontend :80 >"$work/pf.out" 2>&1 &
pf=$!
for _ in $(seq 30); do
  port=$(sed -n 's/^Forwarding from 127.0.0.1:\([0-9]*\).*/\1/p' "$work/pf.out")
  [[ -n $port ]] && break
  sleep 1
done
[[ -n $port ]] || fail "port-forward to the console: $(cat "$work/pf.out")"
api=http://127.0.0.1:$port/api/nodes
node=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')
for _ in $(seq 30); do
  nodes=$(curl -fsS -H "Authorization: Bearer $token" "$api" 2>/dev/null || true)
  [[ $nodes == *"$node"* ]] && break
  sleep 2
done
[[ $nodes == *"$node"* ]] || fail "console never saw the agent on $node: $nodes"
echo "console sees agent on $node"
[[ $(curl -s -o /dev/null -w '%{http_code}' "$api") == 401 ]] || fail "the console API answers without the token"

# rulegen signs with the private key; the agent, holding the public key, must accept and hot-swap it.
kubectl -n "$NS" create job rulegen-ci --from=cronjob/ariguard-rulegen
if ! kubectl -n "$NS" wait --for=condition=complete job/rulegen-ci --timeout=5m; then
  kubectl -n "$NS" describe pods -l job-name=rulegen-ci >&2 || true
  kubectl -n "$NS" logs -l job-name=rulegen-ci --tail=50 >&2 || true
  fail "rulegen job did not complete"
fi
version=$(kubectl -n "$NS" logs job/rulegen-ci | sed -n 's/^pushed signed bundle -> .* (version \(.*\))$/\1/p')
[[ -n $version ]] || fail "rulegen did not push a signed bundle: $(kubectl -n "$NS" logs job/rulegen-ci --tail=5)"
echo "rulegen pushed signed bundle $version"
swapped="msg=\"policy hot-swapped from control plane\" version=$version"
for _ in $(seq 30); do
  grep -qF "$swapped" <<<"$(kubectl -n "$AGENT_NS" logs "$pod")" && break
  sleep 2
done
grep -qF "$swapped" <<<"$(kubectl -n "$AGENT_NS" logs "$pod")" ||
  fail "the agent did not hot-swap the signed bundle $version: $(kubectl -n "$AGENT_NS" logs "$pod" --tail=20)"
echo "agent verified and hot-swapped $version"

helm uninstall ariguard -n "$NS" --wait --timeout 3m
if kubectl get namespace "$AGENT_NS" -o jsonpath='{.status.phase}' 2>/dev/null | grep -q Active; then
  kubectl wait --for=delete "namespace/$AGENT_NS" --timeout=120s || fail "$AGENT_NS left behind after uninstall"
fi

echo "PASS: chart installs production-style under PSA baseline default, console restricted, agent privileged; rulegen signs and the agent hot-swaps its bundle"
