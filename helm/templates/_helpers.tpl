{{/*
Template helpers for the users chart.

The Service name is the bare chart name ("users"), NOT release-prefixed, so
other services (inventory-service, the GUI) can always reach http://users:8000.
Set fullnameOverride to change it.
*/}}

{{- define "users.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "users.fullname" -}}
{{- default (include "users.name" .) .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "users.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Common labels (metadata only). Call with the root context ($). */}}
{{- define "users.labels" -}}
helm.sh/chart: {{ include "users.chart" . }}
app.kubernetes.io/name: {{ include "users.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: tetherpack
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Selector labels of the app pods. */}}
{{- define "users.selectorLabels" -}}
app.kubernetes.io/name: {{ include "users.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: users
{{- end -}}

{{/* Selector labels of the in-cluster MySQL pod. */}}
{{- define "users.dbSelectorLabels" -}}
app.kubernetes.io/name: {{ include "users.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: users-db
{{- end -}}

{{/* Database host: the in-cluster service unless database.host overrides it. */}}
{{- define "users.dbHost" -}}
{{- if .Values.database.host -}}
{{- .Values.database.host -}}
{{- else -}}
{{- printf "%s-db" (include "users.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/* Name of the Secret holding DATABASE_URL and JWT_SECRET. */}}
{{- define "users.secretName" -}}
{{- if .Values.secret.manage -}}
{{- printf "%s-secret" (include "users.fullname" .) -}}
{{- else -}}
{{- required "secret.existingName is required when secret.manage is false" .Values.secret.existingName -}}
{{- end -}}
{{- end -}}
