{{- define "radosgw-pod-identity-webhook.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "radosgw-pod-identity-webhook.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "radosgw-pod-identity-webhook.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "radosgw-pod-identity-webhook.labels" -}}
helm.sh/chart: {{ include "radosgw-pod-identity-webhook.chart" . }}
{{ include "radosgw-pod-identity-webhook.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "radosgw-pod-identity-webhook.selectorLabels" -}}
app.kubernetes.io/name: {{ include "radosgw-pod-identity-webhook.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "radosgw-pod-identity-webhook.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "radosgw-pod-identity-webhook.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "radosgw-pod-identity-webhook.tlsSecretName" -}}
{{- default (printf "%s-tls" (include "radosgw-pod-identity-webhook.fullname" .)) .Values.tls.secretName }}
{{- end }}

{{- define "radosgw-pod-identity-webhook.roleMapConfigMapName" -}}
{{- default (printf "%s-role-map" (include "radosgw-pod-identity-webhook.fullname" .)) .Values.roleMap.configMapName }}
{{- end }}
