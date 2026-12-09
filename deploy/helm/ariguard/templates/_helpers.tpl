{{- define "ariguard.tag" -}}
{{- .Values.image.tag | default .Chart.AppVersion -}}
{{- end -}}

{{- define "ariguard.image" -}}
{{- if .digest -}}
{{- printf "%s/%s@%s" .root.Values.image.registry .name .digest -}}
{{- else -}}
{{- printf "%s/%s:%s" .root.Values.image.registry .name (include "ariguard.tag" .root) -}}
{{- end -}}
{{- end -}}

{{- define "ariguard.labels" -}}
app.kubernetes.io/part-of: ariguard
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "ariguard.agentNamespace" -}}
{{- .Values.agentNamespace.name | default .Release.Namespace -}}
{{- end -}}

{{/* Pod/container security context that passes PSA restricted (console, rulegen). */}}
{{- define "ariguard.restrictedPod" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "ariguard.restrictedContainer" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{- define "ariguard.sinkUrl" -}}
{{- if .Values.agent.sinkUrl -}}
{{- .Values.agent.sinkUrl -}}
{{- else if .Values.console.enabled -}}
{{- printf "http://ariguard-console-backend.%s.svc:8080" .Release.Namespace -}}
{{- end -}}
{{- end -}}

{{/* Non-empty when the control-plane token is configured (inline or from an existing Secret). */}}
{{- define "ariguard.authEnabled" -}}
{{- if or .Values.auth.token .Values.auth.existingSecret -}}true{{- end -}}
{{- end -}}

{{- define "ariguard.authEnvVar" -}}
- name: ARIGUARD_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ .Values.auth.existingSecret | default "ariguard-auth" }}
      key: token
{{- end -}}

{{/* Fails the render on an unsafe or inconsistent configuration (P.7). */}}
{{- define "ariguard.validate" -}}
{{- $sink := include "ariguard.sinkUrl" . -}}
{{- $errs := list -}}
{{- if and .Values.auth.token .Values.auth.existingSecret -}}
{{- $errs = append $errs "set auth.token or auth.existingSecret, not both" -}}
{{- end -}}
{{- if not .Values.dev -}}
{{- if and (or .Values.console.enabled $sink .Values.rulegen.enabled) (not (include "ariguard.authEnabled" .)) -}}
{{- $errs = append $errs "auth.token (or auth.existingSecret) is required: without it the console accepts unauthenticated agents and policy pushes. Generate one with `openssl rand -hex 32`, or set dev=true for a throwaway install." -}}
{{- end -}}
{{- if and .Values.agent.policySync $sink (not .Values.agent.policySigning.publicKey) -}}
{{- $errs = append $errs "agent.policySigning.publicKey is required with agent.policySync: without it agents load unsigned policy from the console. Create a key pair with `ariguard-ctl keygen --out ariguard-policy` and pass --set-file agent.policySigning.publicKey=ariguard-policy.pub, set agent.policySync=false, or set dev=true for a throwaway install." -}}
{{- end -}}
{{- end -}}
{{- if and .Values.rulegen.enabled .Values.agent.policySigning.publicKey .Values.agent.policySync $sink (not .Values.rulegen.signingKey.existingSecret) -}}
{{- $errs = append $errs "rulegen.signingKey.existingSecret is required with rulegen.enabled and agent.policySigning.publicKey: agents reject unsigned bundles. Store the private key in a Secret: `kubectl -n <namespace> create secret generic ariguard-policy-signing --from-file=policy.key=ariguard-policy.key`, then set rulegen.signingKey.existingSecret=ariguard-policy-signing." -}}
{{- end -}}
{{- if $errs -}}
{{- fail (printf "\n- %s" (join "\n- " $errs)) -}}
{{- end -}}
{{- end -}}

{{- define "ariguard.consoleUrl" -}}
{{- if .Values.rulegen.consoleUrl -}}
{{- .Values.rulegen.consoleUrl -}}
{{- else -}}
{{- printf "http://ariguard-console-backend.%s.svc:8080" .Release.Namespace -}}
{{- end -}}
{{- end -}}
