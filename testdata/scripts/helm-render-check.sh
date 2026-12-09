#!/usr/bin/env bash
# G8/P.7: render the chart in its supported configurations, validate them against the Kubernetes
# schemas, and check that unsafe or inconsistent configurations refuse to render.
set -euo pipefail

chart=${HELM_CHART:-deploy/helm/ariguard}
release=${HELM_RELEASE:-ariguard}
ns=${HELM_NS:-ariguard}
prod=(--set auth.token=ci --set agent.policySigning.publicKey=ci)

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

render() { helm template "$release" "$chart" -n "$ns" "$@"; }
validate() { kubeconform -strict -summary -ignore-missing-schemas -; }

must_fail() {
  local want=$1 out
  shift
  if out=$(render "$@" 2>&1); then
    fail "rendered without error: ${*:-defaults}"
  fi
  grep -qF -- "$want" <<<"$out" || fail "expected '$want' from ${*:-defaults}, got: $out"
}

must_fail 'auth.token (or auth.existingSecret) is required'
must_fail 'agent.policySigning.publicKey is required'
must_fail 'not both' "${prod[@]}" --set auth.existingSecret=tok
must_fail 'rulegen.signingKey.existingSecret is required' "${prod[@]}" --set rulegen.enabled=true

out=$(render --set dev=true)
validate <<<"$out"
! grep -q -- '--enforce' <<<"$out" || fail "dev=true rendered --enforce"
! grep -q ARIGUARD_TOKEN <<<"$out" || fail "dev=true rendered a token"

out=$(render "${prod[@]}")
validate <<<"$out"
! grep -q -- '--enforce' <<<"$out" || fail "the default install is not detect-only"
[[ $(grep -c 'name: ARIGUARD_TOKEN' <<<"$out") == 2 ]] || fail "the token does not reach the console and the agent"
grep -q -- '--policy-pubkey=' <<<"$out" || fail "the agent does not get the policy key"

out=$(render --set auth.existingSecret=tok --set agent.policySigning.publicKey=ci)
validate <<<"$out"
! grep -q 'name: ariguard-auth' <<<"$out" || fail "existingSecret still renders the chart's Secret"
grep -q 'name: tok' <<<"$out" || fail "existingSecret is not referenced"

out=$(render "${prod[@]}" --set rulegen.enabled=true --set rulegen.signingKey.existingSecret=sk)
validate <<<"$out"
job=$(awk '/^kind: CronJob/,/^---/' <<<"$out")
grep -q -- '--signing-key=/etc/ariguard/signing/policy.key' <<<"$job" || fail "rulegen does not get the signing key"
grep -q -- '--policy-pubkey=/etc/ariguard/pubkey/policy.pub' <<<"$job" || fail "rulegen does not check against the agents' key"
grep -q 'secretName: sk' <<<"$job" || fail "rulegen does not mount the signing Secret"
cms=$(grep -A1 '^  name: ariguard-policy-pubkey$' <<<"$out" | sed -n 's/^  namespace: //p' | sort | xargs)
[[ $cms == "$(printf '%s\n' "$ns" ariguard-agent | sort | xargs)" ]] || fail "public key ConfigMap in [$cms], want the release and the agent namespace"

render --set console.enabled=false >/dev/null
out=$(render --set dev=true --set auth.token=ci --set rulegen.enabled=true)
validate <<<"$out"
! grep -q -- '--signing-key' <<<"$out" || fail "rulegen signs without a signing key"
render "${prod[@]}" --set agent.prometheusRule.enabled=true --set-string agent.prometheusRule.labels.release=prom | validate
echo "PASS: chart renders safe defaults and refuses unsafe configurations"
