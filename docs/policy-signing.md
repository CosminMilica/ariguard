# Policy bundle signing (C2)

The agent hot-swaps policy bundles from the console into the kernel. Signing makes that bundle
**authentic**: a stolen control-plane token (present on every node) or a compromised console cannot
push a bundle that strips `kill` actions or whitelists an attacker's chain. ed25519 (asymmetric) — the
signing pusher holds the **private** key; agents carry only the **public** key and verify.

## Keys
```
ariguard-ctl keygen --out ariguard-policy    # writes ariguard-policy.key (private) + .pub (public)
```
Keep `.key` secret (the signing host / CI only). The `.pub` is safe to distribute.

## Agent (verify)
Give agents the public key via Helm; they then verify every control-plane bundle before loading it:
```
helm upgrade ... --set-file agent.policySigning.publicKey=ariguard-policy.pub   # or paste the base64
```
This mounts the key and adds `--policy-pubkey=/etc/ariguard/policy.pub`. Verification is **fail-closed**:
a bad or missing signature on a control-plane push is rejected and the agent keeps its last-good policy.
The baked `--bundle` file is verified only if a `<bundle>.sig` sidecar is present (it ships inside the
trusted immutable image); a present-but-invalid sidecar is fatal.

The chart requires the key whenever `agent.policySync` is on and agents talk to a console; it
renders without one only with `agent.policySync=false` or `dev=true`. An agent started without
`--policy-pubkey` (outside the chart) does no verification.

## Signing pusher (sign + push)
Build the bundle, then sign and push it with the private key instead of an unsigned push:
```
ariguard-ctl policy push --url http://console:8080 --token "$ARIGUARD_TOKEN" \
  --key ariguard-policy.key bundle.bin
```
`policy push` signs the bundle and PUTs it with the detached signature in the `X-Policy-Signature`
header; the console stores it and serves it back to agents. To sign only (e.g. for a baked bundle's
`.sig` sidecar): `ariguard-ctl policy sign --key ariguard-policy.key bundle.bin > bundle.bin.sig`.

## Rulegen (in-cluster sign + push)
The rulegen CronJob signs every bundle it pushes with the same `.key` (Python ed25519, identical
signatures to `ariguard-ctl policy sign`). Store the key in a Secret in the release namespace and
point the chart at it:
```
kubectl -n ariguard create secret generic ariguard-policy-signing --from-file=policy.key=ariguard-policy.key
helm upgrade ... --set rulegen.enabled=true --set rulegen.signingKey.existingSecret=ariguard-policy-signing
```
The job gets `--signing-key` and, when the agents have a public key, `--policy-pubkey`: it verifies
its own signature against the agents' key and pushes nothing on a mismatch. The chart refuses
`rulegen.enabled` with a public key unless the signing Secret is set. The private key now lives in the
cluster: limit who can read Secrets in the release namespace.

## Rotation
Generate a new keypair, roll the agents to the new `.pub` first (they accept only the new key), then
switch the pusher to the new `.key` (for rulegen, update the Secret). (A dual-key grace window is a
future enhancement.)

## Not yet (follow-ups)
- **Anti-rollback**: a valid but *old* signed bundle can still be replayed. A monotonic, signed version
  (rejecting a bundle with version ≤ the last applied) is the planned mitigation.
