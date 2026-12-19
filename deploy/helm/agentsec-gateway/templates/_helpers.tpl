{{- define "agentsec.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "agentsec.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "agentsec.labels" -}}
app.kubernetes.io/name: {{ include "agentsec.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "agentsec.selector" -}}
app.kubernetes.io/name: {{ include "agentsec.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "agentsec.serviceAccount" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "agentsec.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "agentsec.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* gateway.yaml: the user's config, plus shared_state when Redis is configured. */}}
{{- define "agentsec.config" -}}
{{- $cfg := deepCopy .Values.config -}}
{{- if .Values.redis.existingSecret -}}
{{- $shared := default dict (get $cfg "shared_state") -}}
{{- $_ := set $shared "redis" "env:AGENTSEC_REDIS_URL" -}}
{{- $_ := set $cfg "shared_state" $shared -}}
{{- end -}}
{{- toYaml $cfg -}}
{{- end -}}
