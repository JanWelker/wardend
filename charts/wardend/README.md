# wardend Helm chart

wardend, a Bitwarden-compatible server: one static Go binary with SQLite storage, run as a single pod with a persistent volume.

wardend keeps its SQLite database, attachments, Send files and key material
(the JWT signing key `rsa_key.pem` and `code.key`) in one data directory. The
chart therefore runs exactly one pod: a `Deployment` with the `Recreate`
strategy and a `ReadWriteOnce` volume. Two pods on one database are never
safe, so there is no `replicas` value and no HorizontalPodAutoscaler.

## Requirements and upgrades

The chart needs Kubernetes 1.29 or newer (`kubeVersion`). Upgrade with `helm upgrade` and the new
chart version; the pod is replaced (`Recreate`), so there is a short outage, and the server applies
database migrations at startup. Back up the volume first. Secrets come only from an existing
Secret, never from values. `image.tag` is empty by default and the image is the chart's
`appVersion`; a released chart pins the image digest, which wins over the tag.

## Install

The chart is published as a signed OCI artifact next to the image:

```sh
helm install wardend oci://ghcr.io/janwelker/charts/wardend \
  --version <version> \
  --namespace wardend --create-namespace \
  --set domain=https://vault.example.com
```

`domain` is the public `https://` URL clients use (`WARDEND_DOMAIN`). The
server speaks plain HTTP: terminate TLS in front of it with the `httpRoute` or
`ingress` below, or any proxy that forwards to the Service. Create the first
account with `config.WARDEND_SIGNUPS_ALLOWED: true`, then turn it off again.

The released chart pins the image of the same release by digest. From a
checkout of the repository the `appVersion` is a placeholder, so name an image:

```sh
helm install wardend charts/wardend --set image.tag=<version> --set domain=...
```

Verify a published chart:

```sh
cosign verify ghcr.io/janwelker/charts/wardend@<digest> \
  --certificate-identity https://github.com/JanWelker/wardend/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Configuration

Every `WARDEND_*` setting of [docs/configuration.md](../../docs/configuration.md)
goes into `config`, keyed by its full variable name:

```yaml
domain: https://vault.example.com
config:
  WARDEND_SIGNUPS_ALLOWED: false
  WARDEND_TRUSTED_PROXIES: 10.244.0.0/16
  WARDEND_SMTP_HOST: smtp.example.com
  WARDEND_SMTP_FROM: vault@example.com
```

The chart sets `WARDEND_DOMAIN`, `WARDEND_DATA_DIR` and `WARDEND_LISTEN_ADDR`
itself, and the secret settings below; naming any of them in `config` fails the
render. The chart does not know the other settings: the server validates them at
startup and refuses to start on a bad one.

### Secrets

Secret settings come from a Secret you manage (External Secrets, sealed
secrets, `kubectl create secret`), never from values. Name it in
`secrets.existingSecret` and map each setting to the key that holds it:

```yaml
secrets:
  existingSecret: wardend-config
  keys:
    adminToken: admin-token       # an Argon2id PHC string, see `wardend hash`
    smtpPassword: smtp-password
```

The chart mounts only the listed keys, read-only, below `secrets.mountPath`
and sets the matching `WARDEND_*_FILE` variable, so no secret appears in the
pod spec or the process environment. The server reads secrets at startup:
restart the pod after changing the Secret.

### Single sign-on (OpenID Connect)

`sso.enabled` turns on sign-in through an OpenID Connect provider. The chart
renders the `WARDEND_SSO_*` variables (only those that differ from the server
default) and takes the client secret from the Secret of `secrets.keys`
(`ssoClientSecret`, passed as `WARDEND_SSO_CLIENT_SECRET_FILE`).
`sso.authority`, `sso.clientId` and the secret are required when enabled.

Example with [authentik](https://goauthentik.io/):

1. Create an OAuth2/OpenID provider: client type confidential, redirect URI
   `https://vault.example.com/identity/connect/oidc-signin` with matching mode
   strict, a signing key (RS256), and the scopes `email`, `profile` and
   `offline_access`.
2. Create an application that uses the provider. Its issuer is
   `https://idp.example.com/application/o/<slug>/`; keep the trailing slash,
   the value must match the provider's `iss` exactly.
3. Store the client secret in your Secret and reference it:

```yaml
domain: https://vault.example.com
sso:
  enabled: true
  authority: https://idp.example.com/application/o/wardend/
  clientId: wardend
  scopes: email profile offline_access
secrets:
  existingSecret: wardend-config
  keys:
    ssoClientSecret: sso-client-secret
```

A first SSO login creates an account (`sso.signupsAllowed`). Matching an
existing account by e-mail address is off by default (`sso.signupsMatchEmail`):
turn it on only if the provider verifies e-mail addresses. `sso.only: true`
closes the password login, so make sure an SSO login works first and that
you can still reach the admin panel.

With `networkPolicy.egress.enabled` the chart also allows egress to the
provider. The `cilium` type uses the host and port of `sso.authority`, or
`sso.egress.fqdns`. The `kubernetes` type cannot match names: list the
provider's addresses in `sso.egress.cidrs`.

### Persistence

`persistence.enabled` (default) creates a PersistentVolumeClaim for `/data`;
`persistence.existingClaim` uses one you own instead, and the chart creates
none. With `enabled: false` the data directory is an `emptyDir` and every pod
restart wipes the vault: for tests only. Back up the volume with snapshots or
the admin panel's database backup; the database runs in WAL mode, so a file
copy of the running database is not a backup.

### Exposure

| Setting | What it renders |
| --- | --- |
| `httpRoute.enabled` | Gateway API `HTTPRoute` to the Service. Needs `httpRoute.parentRefs`. |
| `ingress.enabled` | `Ingress`; set `ingress.className`, annotations and `ingress.tls`. |

Both default to the host and path prefix of `domain`. WebSocket
notifications (`/notifications/hub`, `/notifications/anonymous-hub`) use the
same route and need no extra rule; make sure the proxy does not cut idle
upgraded connections early (`httpRoute.timeouts`, or your ingress controller's
timeout annotations). Set `config.WARDEND_TRUSTED_PROXIES` to the proxy's
address range, or every client looks like the proxy to the rate limits.

wardend exposes no metrics endpoint, so the chart has no ServiceMonitor.
`/alive` is the only health endpoint; all three probes use it, below the path
prefix of `domain` when it has one.

### Network policy

`networkPolicy.type` is `none` (default), `kubernetes` (a plain `NetworkPolicy`)
or `cilium` (a `CiliumNetworkPolicy`, which can match host names and always
admits the node's kubelet probes). Ingress is limited to the HTTP port.
Egress is restricted only with `networkPolicy.egress.enabled`; wardend calls
out to the SMTP server, icon sites (unless `WARDEND_ICON_SERVICE=none`), the
push relay, Have I Been Pwned, and Duo or Yubico when configured.

### Pod security

The defaults satisfy the `restricted` Pod Security Standard: uid and gid 65532,
`runAsNonRoot`, read-only root filesystem (a small `emptyDir` at `/tmp`), all
capabilities dropped, `RuntimeDefault` seccomp, no privilege escalation and no
service account token. The data volume is made writable through `fsGroup`.

## Tests

`helm test <release>` starts a pod from the same image that runs
`wardend healthcheck` against the Service, so it checks the Service, the
endpoints and `/alive` over the cluster network.

## Requirements

Kubernetes: `>=1.29.0-0`

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| affinity | object | `{}` | Affinity. |
| config | object | `{}` | `WARDEND_*` settings, keyed by variable name (see docs/configuration.md in the repository). Values may be strings, numbers or booleans. Not allowed here: `WARDEND_DOMAIN`, `WARDEND_DATA_DIR`, `WARDEND_LISTEN_ADDR` (the chart owns them) and the secret settings of `secrets.keys`. |
| deploymentAnnotations | object | `{}` | Annotations of the Deployment. |
| domain | string | `"https://vault.example.com"` | Public base URL clients use (`WARDEND_DOMAIN`): an absolute `https://` URL without credentials, query or fragment (`http` only for localhost). A path prefix is supported (`https://example.com/vault`) and is used for the probes and the default route path. Replace the placeholder. |
| extraEnv | list | `[]` | Extra environment variables for the container (a list of `name`/`value` or `valueFrom` entries). Prefer `config` and `secrets`. |
| extraEnvFrom | list | `[]` | Extra `envFrom` sources (ConfigMaps or Secrets) for the container. |
| extraVolumeMounts | list | `[]` | Extra volume mounts for the container. |
| extraVolumes | list | `[]` | Extra volumes for the pod. |
| fullnameOverride | string | `""` | Overrides the full resource name. |
| httpRoute.annotations | object | `{}` | Route annotations. |
| httpRoute.enabled | bool | `false` | Render a Gateway API HTTPRoute. |
| httpRoute.filters | list | `[]` | Rule filters, for example a `ResponseHeaderModifier` for security headers. |
| httpRoute.hostnames | list | `[]` | Route hostnames; empty uses the host of `domain`. |
| httpRoute.parentRefs | list | `[]` | Gateways the route attaches to (required when enabled). `group` and `kind` default to `gateway.networking.k8s.io` and `Gateway`. |
| httpRoute.pathPrefix | string | `""` | Path prefix to match; empty uses the path of `domain`, or `/`. |
| httpRoute.timeouts | object | `{}` | Rule timeouts (Gateway API 1.2+), for example `request: 0s` to keep WebSocket connections from being cut by a request timeout. |
| image.digest | string | `""` | Image digest (`sha256:...`). Wins over `image.tag`; the release sets it in the packaged chart. |
| image.pullPolicy | string | `"IfNotPresent"` | Image pull policy. |
| image.repository | string | `"ghcr.io/janwelker/wardend"` | Image repository. |
| image.tag | string | `""` | Image tag; empty uses the chart's `appVersion`. Ignored when `image.digest` is set. |
| imagePullSecrets | list | `[]` | Secrets for pulling the image from a private registry. |
| ingress.annotations | object | `{}` | Ingress annotations (timeouts for WebSocket, body size for attachments). |
| ingress.className | string | `""` | Ingress class name. |
| ingress.enabled | bool | `false` | Render an Ingress. |
| ingress.hosts | list | `[]` | Ingress hosts; empty uses the host of `domain`. |
| ingress.pathPrefix | string | `""` | Path prefix to match; empty uses the path of `domain`, or `/`. |
| ingress.tls | list | `[]` | Ingress TLS entries (`secretName`, `hosts`). |
| livenessProbe | object | `{"failureThreshold":3,"periodSeconds":30,"timeoutSeconds":5}` | Liveness probe timing. |
| nameOverride | string | `""` | Overrides the chart name in resource names. |
| networkPolicy.egress.allowDns | bool | `true` | Allow DNS lookups to the cluster DNS. Turn off where the platform grants them cluster-wide. |
| networkPolicy.egress.cidrs | list | `[]` | Address ranges the pod may reach. Entries: `cidr`, optional `except` list, and `ports` (default `[443]`). |
| networkPolicy.egress.enabled | bool | `false` | Restrict egress to what is listed here (plus DNS). Off: egress is not limited by this chart. |
| networkPolicy.egress.fqdns | list | `[]` | `cilium` type: outside names the pod may reach. Entries: `name` or `pattern` (a wildcard such as `*.example.com`), and `ports` (default `[443]`). |
| networkPolicy.ingress.entities | list | `["ingress"]` | `cilium` type: entities allowed to reach the HTTP port besides `host` and `remote-node` (always allowed for the probes). `ingress` is Cilium's Gateway and Ingress proxy. |
| networkPolicy.ingress.from | list | `[]` | `kubernetes` type: peers (NetworkPolicyPeer) allowed to reach the HTTP port. Empty allows every source. |
| networkPolicy.type | string | `"none"` | `none`, `kubernetes` (NetworkPolicy) or `cilium` (CiliumNetworkPolicy). |
| nodeSelector | object | `{}` | Node selector. |
| persistence.accessModes | list | `["ReadWriteOnce"]` | Access modes of the created claim. Keep `ReadWriteOnce`: one pod owns the database. |
| persistence.annotations | object | `{}` | Annotations of the created claim (for example `argocd.argoproj.io/sync-options: Prune=false`). |
| persistence.enabled | bool | `true` | Keep `/data` on a PersistentVolumeClaim. With `false` it is an `emptyDir` and the vault is lost when the pod restarts: tests only. |
| persistence.existingClaim | string | `""` | Use this existing PersistentVolumeClaim; the chart then creates none. |
| persistence.size | string | `"5Gi"` | Size of the created claim. |
| persistence.storageClass | string | `""` | Storage class of the created claim; empty uses the cluster default. |
| podAnnotations | object | `{}` | Pod annotations. |
| podLabels | object | `{}` | Extra pod labels. |
| podSecurityContext | object | `{"fsGroup":65532,"fsGroupChangePolicy":"OnRootMismatch","runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}}` | Pod security context. fsGroup makes the data volume writable for uid 65532. |
| priorityClassName | string | `""` | Priority class of the pod. |
| readinessProbe | object | `{"periodSeconds":10,"timeoutSeconds":5}` | Readiness probe timing. |
| resources | object | `{"limits":{"memory":"512Mi"},"requests":{"cpu":"20m","memory":"64Mi"}}` | Container resources. No CPU limit: it only throttles. The memory limit leaves room for the 64 MiB import bodies. |
| secrets.existingSecret | string | `""` | Name of an existing Secret holding the secret settings. Empty mounts no secrets. The chart never creates a Secret. |
| secrets.keys.adminToken | string | `""` | Key of `WARDEND_ADMIN_TOKEN` (an Argon2id PHC string); empty leaves the admin panel off. |
| secrets.keys.duoSecretKey | string | `""` | Key of `WARDEND_DUO_SKEY`. |
| secrets.keys.hibpApiKey | string | `""` | Key of `WARDEND_HIBP_API_KEY`. |
| secrets.keys.pushInstallationKey | string | `""` | Key of `WARDEND_PUSH_INSTALLATION_KEY`. |
| secrets.keys.smtpPassword | string | `""` | Key of `WARDEND_SMTP_PASSWORD`. |
| secrets.keys.ssoClientSecret | string | `""` | Key of `WARDEND_SSO_CLIENT_SECRET`; required when `sso.enabled`, unless the secret comes from `extraEnv`. |
| secrets.keys.yubicoSecretKey | string | `""` | Key of `WARDEND_YUBICO_SECRET_KEY`. |
| secrets.mountPath | string | `"/run/secrets/wardend"` | Directory the Secret keys are mounted at (read-only). |
| securityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"seccompProfile":{"type":"RuntimeDefault"}}` | Container security context. |
| service.annotations | object | `{}` | Service annotations. |
| service.port | int | `80` | Service port; it forwards to the container's port 8080. |
| service.type | string | `"ClusterIP"` | Service type. |
| serviceAccount.annotations | object | `{}` | ServiceAccount annotations. |
| serviceAccount.create | bool | `true` | Create a dedicated ServiceAccount. |
| serviceAccount.name | string | `""` | Name of the ServiceAccount; empty uses the release's full name. |
| sso.allowUnknownEmailVerification | bool | `false` | Accept identities whose provider sends no `email_verified` claim (`WARDEND_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION`). `email_verified: false` is always refused. |
| sso.audienceTrusted | string | `""` | Regular expression for audiences an ID token may carry besides the client ID; it must match a whole audience (`WARDEND_SSO_AUDIENCE_TRUSTED`). |
| sso.authOnlyNotSession | bool | `false` | Use the provider only to authenticate, not to end the session (`WARDEND_SSO_AUTH_ONLY_NOT_SESSION`). |
| sso.authority | string | `""` | Issuer URL of the provider (`WARDEND_SSO_AUTHORITY`), for example `https://idp.example.com/application/o/wardend/`. Must match the `iss` of the provider's tokens exactly, including a trailing slash. Required when enabled. |
| sso.authorizeExtraParams | string | `""` | URL-encoded query string appended to the authorize request (`WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS`), for example `acr_values=mfa`. |
| sso.clientCacheExpiration | string | `"10m"` | How long the provider's discovery document and keys are cached, a Go duration (`WARDEND_SSO_CLIENT_CACHE_EXPIRATION`). |
| sso.clientId | string | `""` | OAuth2 client ID (`WARDEND_SSO_CLIENT_ID`). Required when enabled. |
| sso.egress.cidrs | list | `[]` | Address ranges of the provider (`cidr`, optional `except`, `ports` default `[443]`), for both types. The `kubernetes` type allows nothing to the provider unless this or `networkPolicy.egress.cidrs` covers it. |
| sso.egress.fqdns | list | `[]` | Egress to the provider, used when `sso.enabled` and `networkPolicy.egress.enabled` are both on. `cilium` type: names the pod may reach (`name` or `pattern`, and `ports`, default `[443]`). Empty allows the host of `sso.authority` on its port (default 443). The `kubernetes` type cannot match names and fails on this list; use `cidrs`. |
| sso.enabled | bool | `false` | Enable single sign-on with an OpenID Connect provider (`WARDEND_SSO_*`). The variables below are rendered only when this is `true`, and only when they differ from the server default. Needs `sso.authority`, `sso.clientId` and `secrets.keys.ssoClientSecret`. |
| sso.idTokenHmac | bool | `false` | Accept ID tokens signed with HMAC using the client secret, when the provider announces them (`WARDEND_SSO_ID_TOKEN_HMAC`). Anyone who knows the secret can forge such a token; prefer an asymmetric signing key. |
| sso.masterPasswordPolicy | object | `{}` | Master password policy for SSO users (`WARDEND_SSO_MASTER_PASSWORD_POLICY`), an object that the chart renders as JSON. |
| sso.only | bool | `false` | Close the password login: every user signs in through the provider (`WARDEND_SSO_ONLY`). |
| sso.pkce | bool | `true` | Use PKCE (`WARDEND_SSO_PKCE`). |
| sso.scopes | string | `"email profile"` | Space separated scopes (`WARDEND_SSO_SCOPES`); `openid` is always added. |
| sso.signupsAllowed | bool | `true` | Let a first SSO login create the account (`WARDEND_SSO_SIGNUPS_ALLOWED`). |
| sso.signupsMatchEmail | bool | `false` | Link a first SSO login to an existing account with the same verified e-mail address (`WARDEND_SSO_SIGNUPS_MATCH_EMAIL`). Off: such a login fails. |
| startupProbe | object | `{"failureThreshold":60,"periodSeconds":5}` | Startup probe timing (the handler is `GET <prefix>/alive`). |
| terminationGracePeriodSeconds | int | `30` | Seconds the pod may take to stop; the server drains for up to 20 s. |
| tolerations | list | `[]` | Tolerations. |
