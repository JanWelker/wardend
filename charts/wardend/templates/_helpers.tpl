{{/* Names and labels. */}}
{{- define "wardend.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "wardend.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Identity shared by everything the release creates. */}}
{{- define "wardend.commonSelector" -}}
app.kubernetes.io/name: {{ include "wardend.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* What the Service and the policies select: the server pod, not the helm test pod. */}}
{{- define "wardend.selectorLabels" -}}
{{ include "wardend.commonSelector" . }}
app.kubernetes.io/component: server
{{- end -}}

{{- define "wardend.labels" -}}
{{ include "wardend.commonSelector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{- define "wardend.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "wardend.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* repository@digest when a digest is set, else repository:tag (default: appVersion). */}}
{{- define "wardend.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end -}}

{{- define "wardend.claimName" -}}
{{- default (include "wardend.fullname" .) .Values.persistence.existingClaim -}}
{{- end -}}

{{/* Host name of `domain`, without port. */}}
{{- define "wardend.domainHost" -}}
{{- (urlParse .Values.domain).hostname -}}
{{- end -}}

{{/* Path prefix of `domain` without a trailing slash; empty for none. */}}
{{- define "wardend.domainPath" -}}
{{- (urlParse .Values.domain).path | trimSuffix "/" -}}
{{- end -}}

{{/* /alive below the path prefix: the server answers only below it. */}}
{{- define "wardend.alivePath" -}}
{{- printf "%s/alive" (include "wardend.domainPath" .) -}}
{{- end -}}

{{/* Route path: the given prefix, else the path of `domain`, else /. */}}
{{- define "wardend.routePath" -}}
{{- $p := .prefix | default (include "wardend.domainPath" .root) -}}
{{- if $p }}{{ $p }}{{ else }}/{{ end -}}
{{- end -}}

{{/*
Secret settings: values key -> environment variable. Each is passed as
<VAR>_FILE pointing into the mounted Secret.
*/}}
{{- define "wardend.secretVars" -}}
adminToken: WARDEND_ADMIN_TOKEN
smtpPassword: WARDEND_SMTP_PASSWORD
hibpApiKey: WARDEND_HIBP_API_KEY
pushInstallationKey: WARDEND_PUSH_INSTALLATION_KEY
duoSecretKey: WARDEND_DUO_SKEY
yubicoSecretKey: WARDEND_YUBICO_SECRET_KEY
ssoClientSecret: WARDEND_SSO_CLIENT_SECRET
{{- end -}}

{{/* Variables the chart sets itself; `config` may not carry them. */}}
{{- define "wardend.reservedVars" -}}
{{- $r := list "WARDEND_DOMAIN" "WARDEND_DATA_DIR" "WARDEND_LISTEN_ADDR" -}}
{{- if .Values.sso.enabled -}}
{{- $r = concat $r (list "WARDEND_SSO_ENABLED" "WARDEND_SSO_ONLY" "WARDEND_SSO_SIGNUPS_ALLOWED" "WARDEND_SSO_SIGNUPS_MATCH_EMAIL" "WARDEND_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION" "WARDEND_SSO_AUTHORITY" "WARDEND_SSO_CLIENT_ID" "WARDEND_SSO_SCOPES" "WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS" "WARDEND_SSO_PKCE" "WARDEND_SSO_AUDIENCE_TRUSTED" "WARDEND_SSO_MASTER_PASSWORD_POLICY" "WARDEND_SSO_AUTH_ONLY_NOT_SESSION" "WARDEND_SSO_CLIENT_CACHE_EXPIRATION" "WARDEND_SSO_ID_TOKEN_HMAC") -}}
{{- end -}}
{{- range $k, $v := (include "wardend.secretVars" . | fromYaml) -}}
{{- $r = append $r $v -}}
{{- $r = append $r (printf "%s_FILE" $v) -}}
{{- end -}}
{{- toJson $r -}}
{{- end -}}

{{/* The listed secret keys as {env, key} pairs; fails on secrets without a Secret. */}}
{{- define "wardend.secretItems" -}}
{{- $items := list -}}
{{- $vars := include "wardend.secretVars" . | fromYaml -}}
{{- range $k := keys $vars | sortAlpha -}}
{{- $key := get $.Values.secrets.keys $k -}}
{{- if $key -}}
{{- if not $.Values.secrets.existingSecret -}}
{{- fail (printf "secrets.keys.%s is set but secrets.existingSecret is empty" $k) -}}
{{- end -}}
{{- $items = append $items (dict "env" (get $vars $k) "key" $key) -}}
{{- end -}}
{{- end -}}
{{- toJson $items -}}
{{- end -}}

{{/* SSO settings as env entries; only when enabled, and only those that differ from the server default. */}}
{{- define "wardend.ssoEnv" -}}
{{- $s := .Values.sso -}}
{{- if $s.enabled }}
- name: WARDEND_SSO_ENABLED
  value: "true"
- name: WARDEND_SSO_AUTHORITY
  value: {{ required "sso.authority is required when sso.enabled" $s.authority | quote }}
- name: WARDEND_SSO_CLIENT_ID
  value: {{ required "sso.clientId is required when sso.enabled" $s.clientId | quote }}
{{- if $s.only }}
- name: WARDEND_SSO_ONLY
  value: "true"
{{- end }}
{{- if not $s.signupsAllowed }}
- name: WARDEND_SSO_SIGNUPS_ALLOWED
  value: "false"
{{- end }}
{{- if $s.signupsMatchEmail }}
- name: WARDEND_SSO_SIGNUPS_MATCH_EMAIL
  value: "true"
{{- end }}
{{- if $s.allowUnknownEmailVerification }}
- name: WARDEND_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION
  value: "true"
{{- end }}
{{- if and $s.scopes (ne $s.scopes "email profile") }}
- name: WARDEND_SSO_SCOPES
  value: {{ $s.scopes | quote }}
{{- end }}
{{- if $s.authorizeExtraParams }}
- name: WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS
  value: {{ $s.authorizeExtraParams | quote }}
{{- end }}
{{- if not $s.pkce }}
- name: WARDEND_SSO_PKCE
  value: "false"
{{- end }}
{{- if $s.audienceTrusted }}
- name: WARDEND_SSO_AUDIENCE_TRUSTED
  value: {{ $s.audienceTrusted | quote }}
{{- end }}
{{- if $s.masterPasswordPolicy }}
- name: WARDEND_SSO_MASTER_PASSWORD_POLICY
  value: {{ $s.masterPasswordPolicy | toJson | quote }}
{{- end }}
{{- if $s.authOnlyNotSession }}
- name: WARDEND_SSO_AUTH_ONLY_NOT_SESSION
  value: "true"
{{- end }}
{{- if and $s.clientCacheExpiration (ne $s.clientCacheExpiration "10m") }}
- name: WARDEND_SSO_CLIENT_CACHE_EXPIRATION
  value: {{ $s.clientCacheExpiration | quote }}
{{- end }}
{{- if $s.idTokenHmac }}
- name: WARDEND_SSO_ID_TOKEN_HMAC
  value: "true"
{{- end }}
{{- end }}
{{- end -}}

{{/* Environment of the container: chart-owned settings, then config, then extraEnv. */}}
{{- define "wardend.env" -}}
- name: WARDEND_DOMAIN
  value: {{ .Values.domain | quote }}
- name: WARDEND_DATA_DIR
  value: /data
- name: WARDEND_LISTEN_ADDR
  value: ":8080"
{{- $reserved := include "wardend.reservedVars" . | fromJsonArray }}
{{- range $k, $v := .Values.config }}
{{- if has $k $reserved }}
{{- fail (printf "config.%s is managed by the chart (domain, secrets.keys); remove it from config" $k) }}
{{- end }}
- name: {{ $k }}
  value: {{ $v | toString | quote }}
{{- end }}
{{- include "wardend.ssoEnv" . }}
{{- range $i := include "wardend.secretItems" . | fromJsonArray }}
- name: {{ $i.env }}_FILE
  value: {{ printf "%s/%s" $.Values.secrets.mountPath $i.key | quote }}
{{- end }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end -}}
