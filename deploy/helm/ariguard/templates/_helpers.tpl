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

{{- define "ariguard.authEnvVar" -}}
- name: ARIGUARD_TOKEN
  valueFrom:
    secretKeyRef:
      name: ariguard-auth
      key: token
{{- end -}}

{{- define "ariguard.consoleUrl" -}}
{{- if .Values.rulegen.consoleUrl -}}
{{- .Values.rulegen.consoleUrl -}}
{{- else -}}
{{- printf "http://ariguard-console-backend.%s.svc:8080" .Release.Namespace -}}
{{- end -}}
{{- end -}}
