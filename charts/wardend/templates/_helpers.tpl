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

{{/*
Liveness path: a route that does not touch the database. /alive pings it, and a
restart cannot repair a database outage, so only readiness and startup use /alive.
*/}}
{{- define "wardend.livenessPath" -}}
{{- printf "%s/api/version" (include "wardend.domainPath" .) -}}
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
databaseUrl: WARDEND_DATABASE_URL
ssoClientSecret: WARDEND_SSO_CLIENT_SECRET
{{- end -}}

{{/* Variables the chart sets itself; `config` may not carry them. */}}
{{- define "wardend.reservedVars" -}}
{{- $r := list "WARDEND_DOMAIN" "WARDEND_DATA_DIR" "WARDEND_LISTEN_ADDR" "WARDEND_DATABASE_MAX_OPEN_CONNS" "WARDEND_DATABASE_MAX_IDLE_CONNS" "WARDEND_DATABASE_CONN_MAX_LIFETIME" "WARDEND_DATABASE_STARTUP_TIMEOUT" -}}
{{- if .Values.sso.enabled -}}
{{- $r = concat $r (list "WARDEND_SSO_ENABLED" "WARDEND_SSO_ONLY" "WARDEND_SSO_SIGNUPS_ALLOWED" "WARDEND_SSO_SIGNUPS_MATCH_EMAIL" "WARDEND_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION" "WARDEND_SSO_AUTHORITY" "WARDEND_SSO_CLIENT_ID" "WARDEND_SSO_SCOPES" "WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS" "WARDEND_SSO_MAX_AGE" "WARDEND_SSO_ACR_VALUES" "WARDEND_SSO_PKCE" "WARDEND_SSO_AUDIENCE_TRUSTED" "WARDEND_SSO_MASTER_PASSWORD_POLICY" "WARDEND_SSO_AUTH_ONLY_NOT_SESSION" "WARDEND_SSO_CLIENT_CACHE_EXPIRATION" "WARDEND_SSO_ID_TOKEN_HMAC" "WARDEND_SSO_ENDPOINT_HOSTS") -}}
{{- end -}}
{{- range $i := include "wardend.serverKeyItems" . | fromJsonArray -}}
{{- $r = append $r $i.env -}}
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

{{/*
Signing and code key from serverKeys.existingSecret, as {env, key} pairs; empty
without it. The server only reads these files (never creates or chmods them),
so they go on their own read-only secret volume outside /data.
*/}}
{{- define "wardend.serverKeyItems" -}}
{{- $k := .Values.serverKeys -}}
{{- $items := list -}}
{{- if $k.existingSecret -}}
{{- if not (or $k.signingKey $k.codeKey) -}}
{{- fail "serverKeys.existingSecret is set but serverKeys.signingKey and serverKeys.codeKey are both empty; name at least one key of the Secret" -}}
{{- end -}}
{{- $mp := trimSuffix "/" $k.mountPath -}}
{{- if or (eq $mp "/data") (hasPrefix "/data/" $mp) -}}
{{- fail "serverKeys.mountPath must be outside /data: the keys are kept off the data volume" -}}
{{- end -}}
{{- if or (eq $mp (trimSuffix "/" .Values.secrets.mountPath)) (eq $mp (include "wardend.databaseDir" .)) -}}
{{- fail "serverKeys.mountPath must differ from secrets.mountPath and the database directory: each is a volume of its own" -}}
{{- end -}}
{{- if and $k.signingKey (eq $k.signingKey $k.codeKey) -}}
{{- fail "serverKeys.signingKey and serverKeys.codeKey name the same key of the Secret; they are two different keys" -}}
{{- end -}}
{{- if $k.signingKey -}}{{- $items = append $items (dict "env" "WARDEND_RSA_KEY_FILE" "key" $k.signingKey) -}}{{- end -}}
{{- if $k.codeKey -}}{{- $items = append $items (dict "env" "WARDEND_CODE_KEY_FILE" "key" $k.codeKey) -}}{{- end -}}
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
{{- if $s.maxAge }}
- name: WARDEND_SSO_MAX_AGE
  value: {{ $s.maxAge | quote }}
{{- end }}
{{- if $s.acrValues }}
- name: WARDEND_SSO_ACR_VALUES
  value: {{ join " " $s.acrValues | quote }}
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
{{- if $s.endpointHosts }}
- name: WARDEND_SSO_ENDPOINT_HOSTS
  value: {{ join "," $s.endpointHosts | quote }}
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
{{- fail (printf "config.%s is managed by the chart (domain, secrets.keys, postgres); remove it from config" $k) }}
{{- end }}
- name: {{ $k }}
  value: {{ $v | toString | quote }}
{{- end }}
{{- include "wardend.ssoEnv" . }}
{{- range $i := include "wardend.secretItems" . | fromJsonArray }}
- name: {{ $i.env }}_FILE
  value: {{ printf "%s/%s" $.Values.secrets.mountPath $i.key | quote }}
{{- end }}
{{- range $i := include "wardend.serverKeyItems" . | fromJsonArray }}
- name: {{ $i.env }}
  value: {{ printf "%s/%s" (trimSuffix "/" $.Values.serverKeys.mountPath) $i.key | quote }}
{{- end }}
{{- include "wardend.databaseEnv" . }}
{{- include "wardend.checkExtraEnv" . }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/*
extraEnv may not set what the chart owns: a second entry of the same name wins
over the chart's own. A secret setting may come from a `valueFrom` reference
(a Secret the chart does not mount), and its `_FILE` form is only a path; a
literal secret `value` would end up in the release history and the pod spec.
*/}}
{{- define "wardend.checkExtraEnv" -}}
{{- $reserved := include "wardend.reservedVars" . | fromJsonArray -}}
{{- $secretEnv := values (include "wardend.secretVars" . | fromYaml) -}}
{{- $keyEnv := list -}}
{{- range $i := include "wardend.serverKeyItems" . | fromJsonArray -}}{{- $keyEnv = append $keyEnv $i.env -}}{{- end -}}
{{- range $e := .Values.extraEnv -}}
{{- if has $e.name $keyEnv -}}
{{- fail (printf "extraEnv %s is managed by the chart (serverKeys); remove it from extraEnv" $e.name) -}}
{{- end -}}
{{- if has $e.name $reserved -}}
{{- if not (has $e.name $secretEnv) -}}
{{- if not (hasSuffix "_FILE" $e.name) -}}
{{- fail (printf "extraEnv %s is managed by the chart (domain, data directory, listen address, database, SSO settings); remove it from extraEnv" $e.name) -}}
{{- end -}}
{{- end -}}
{{- if and (has $e.name $secretEnv) (or $e.value (not $e.valueFrom)) -}}
{{- fail (printf "extraEnv %s carries a secret as a literal value, which lands in the pod spec and the Helm release; put it in the Secret named by secrets.existingSecret and map it in secrets.keys, or use valueFrom" $e.name) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
PostgreSQL. The mode is "" (SQLite, or a URL from secrets.keys.databaseUrl),
"external" (postgres.external.existingSecret) or "cnpg" (postgres.cnpg.enabled).
Combining them fails the render: a pod has one database.
*/}}
{{- define "wardend.pgMode" -}}
{{- $ext := .Values.postgres.external.existingSecret -}}
{{- if and $ext .Values.postgres.cnpg.enabled -}}
{{- fail "postgres.cnpg.enabled and postgres.external.existingSecret are mutually exclusive: wardend uses one database; unset one of them" -}}
{{- end -}}
{{- if and .Values.secrets.keys.databaseUrl (or $ext .Values.postgres.cnpg.enabled) -}}
{{- fail "secrets.keys.databaseUrl cannot be combined with postgres.external or postgres.cnpg: use one way to set the database URL" -}}
{{- end -}}
{{- if $ext -}}external{{- else if .Values.postgres.cnpg.enabled -}}cnpg{{- end -}}
{{- end -}}

{{/* Name of the CloudNativePG Cluster. */}}
{{- define "wardend.cnpgName" -}}
{{- if .Values.postgres.cnpg.name -}}
{{- .Values.postgres.cnpg.name -}}
{{- else -}}
{{- printf "%s-db" (include "wardend.fullname" . | trunc 50 | trimSuffix "-") -}}
{{- end -}}
{{- end -}}

{{/* Non-empty when the Cluster has a backup method (backup, plugins, or the same through extraSpec). */}}
{{- define "wardend.cnpgBackupConfigured" -}}
{{- $c := .Values.postgres.cnpg -}}
{{- if or $c.backup $c.plugins $c.extraSpec.backup $c.extraSpec.plugins -}}yes{{- end -}}
{{- end -}}

{{/*
The data directory holds attachments and Send files in every database mode, and
the JWT signing key and the code key unless serverKeys mounts them from a Secret.
On an emptyDir a restart loses the files while the database rows survive (and,
without serverKeys, signs everyone out), so that is refused with PostgreSQL,
serverKeys or not. With SQLite the vault itself is lost; NOTES warns instead.
*/}}
{{- define "wardend.checkPersistence" -}}
{{- $envNames := list -}}
{{- range .Values.extraEnv -}}{{- $envNames = append $envNames .name -}}{{- end -}}
{{- $urlSet := or .Values.secrets.keys.databaseUrl (has "WARDEND_DATABASE_URL" $envNames) (has "WARDEND_DATABASE_URL_FILE" $envNames) -}}
{{- if and (or (include "wardend.pgMode" .) $urlSet) (not .Values.persistence.enabled) -}}
{{- fail "persistence.enabled=false with PostgreSQL (postgres.external, postgres.cnpg, secrets.keys.databaseUrl or a WARDEND_DATABASE_URL in extraEnv): the data directory still holds attachments and Send files (and the signing keys unless serverKeys is set), which an emptyDir loses at every restart; enable persistence" -}}
{{- end -}}
{{- end -}}

{{/* Where the projected `database` volume is mounted. */}}
{{- define "wardend.databaseDir" -}}/run/secrets/database{{- end -}}

{{/* Variables of the database connection (empty without postgres.external or postgres.cnpg). */}}
{{- define "wardend.databaseEnv" -}}
{{- $mode := include "wardend.pgMode" . -}}
{{- $pg := .Values.postgres -}}
{{- $sslMode := "" -}}
{{- if eq $mode "external" -}}{{- $sslMode = $pg.external.sslMode -}}
{{- else if eq $mode "cnpg" -}}{{- $sslMode = $pg.cnpg.sslMode -}}{{- end }}
{{- if $mode }}
- name: WARDEND_DATABASE_URL_FILE
  value: {{ printf "%s/uri" (include "wardend.databaseDir" .) | quote }}
{{- if $sslMode }}
- name: PGSSLMODE
  value: {{ $sslMode | quote }}
{{- end }}
{{- if include "wardend.databaseCA" . }}
- name: PGSSLROOTCERT
  value: {{ printf "%s/ca.crt" (include "wardend.databaseDir" .) | quote }}
{{- end }}
{{- end }}
{{- range $env, $v := dict "WARDEND_DATABASE_MAX_OPEN_CONNS" $pg.pool.maxOpenConns "WARDEND_DATABASE_MAX_IDLE_CONNS" $pg.pool.maxIdleConns "WARDEND_DATABASE_CONN_MAX_LIFETIME" $pg.pool.connMaxLifetime "WARDEND_DATABASE_STARTUP_TIMEOUT" $pg.pool.startupTimeout }}
{{- if ne (toString $v) "" }}
- name: {{ $env }}
  value: {{ $v | toString | quote }}
{{- end }}
{{- end }}
{{- end -}}

{{/* The CA source as JSON ({kind, name, key}), or empty when no CA is mounted. */}}
{{- define "wardend.databaseCA" -}}
{{- $mode := include "wardend.pgMode" . -}}
{{- if eq $mode "cnpg" -}}
{{- toJson (dict "kind" "secret" "name" (printf "%s-ca" (include "wardend.cnpgName" .)) "key" "ca.crt") -}}
{{- else if eq $mode "external" -}}
{{- $t := .Values.postgres.external.tls -}}
{{- if and $t.secretName $t.configMapName -}}
{{- fail "postgres.external.tls: set secretName or configMapName, not both" -}}
{{- end -}}
{{- if $t.secretName -}}
{{- toJson (dict "kind" "secret" "name" $t.secretName "key" $t.key) -}}
{{- else if $t.configMapName -}}
{{- toJson (dict "kind" "configMap" "name" $t.configMapName "key" $t.key) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Selector of the CloudNativePG pods. */}}
{{- define "wardend.cnpgSelector" -}}
cnpg.io/cluster: {{ include "wardend.cnpgName" . }}
{{- end -}}
