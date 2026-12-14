# wardend Helm chart

wardend, a Bitwarden-compatible server: one static Go binary with SQLite or PostgreSQL (external or CloudNativePG) storage, run as a single pod with a persistent volume.

wardend keeps its SQLite database, attachments, Send files and key material
(the JWT signing key `rsa_key.pem` and `code.key`, unless `serverKeys` moves
them into a Secret) in one data directory. The chart therefore runs exactly one
pod: a `Deployment` with the `Recreate` strategy and a `ReadWriteOnce` volume. Keep `Recreate`: a rolling update
would start the new pod while the old one runs, and the server would log that another instance uses its
data (see "A second instance" in docs/configuration.md). Two pods on one database are never
safe, so there is no `replicas` value and no HorizontalPodAutoscaler.

## Requirements and upgrades

The chart needs Kubernetes 1.29 or newer (`kubeVersion`). Upgrade with `helm upgrade` and the new
chart version; the pod is replaced (`Recreate`), so there is a short outage, and the server applies
database migrations at startup. Back up the volume first. Secrets come only from an existing
Secret, never from values. `image.tag` is empty by default and the image is the chart's
`appVersion`; a released chart pins the image digest, which wins over the tag.

## Upgrading

The chart and the image share one version number, and a chart-only change is
released with the next server release. Below 1.0 a **minor** bump (0.x to
0.y) may contain breaking chart changes: renamed values, new render failures,
changed names. Before pinning a new `--version`, read the
[release notes](https://github.com/JanWelker/wardend/releases) of every release
in between: they are built from commit subjects, so a chart change may not be
flagged as breaking there; this section is the authoritative list. `helm template` with your values against the new chart shows what changes.
This section lists the changes that need an operator's attention, newest first.

- **DNS egress is limited to the cluster DNS pods.** With
  `networkPolicy.egress.enabled` and `allowDns` the `kubernetes` type used to
  admit port 53 of every pod in `kube-system`; it now admits the pods labelled
  `k8s-app: kube-dns` there, as the `cilium` type does. A cluster whose DNS pods
  carry another label, or that resolves through NodeLocal DNSCache, sets
  `networkPolicy.egress.dnsTo` (see "Network policy"). The pods also set
  `enableServiceLinks: false`, so the Service environment variables
  (`WARDEND_SERVICE_HOST`, `WARDEND_PORT`, ...) are no longer injected.
- **New render failures:** `persistence.enabled: false` now fails with every
  way of using PostgreSQL, including `secrets.keys.databaseUrl` and a
  `WARDEND_DATABASE_URL` in `extraEnv`. `extraEnv` can no longer set the
  variables the chart owns (`WARDEND_DOMAIN`, `WARDEND_DATA_DIR`,
  `WARDEND_LISTEN_ADDR`, the database pool and SSO settings) and no longer
  carries a secret setting as a literal `value`; use `secrets.keys`, or a
  `valueFrom` reference to a Secret.
- **Probes** (data-safety and network follow-ups): the liveness probe now
  requests `<prefix>/api/version` instead of `/alive`, so the pod is replaced
  once on upgrade. A database outage no longer restarts wardend; readiness
  still follows the database.
- **PostgreSQL needs persistence.** `persistence.enabled: false` together with
  `postgres.external` or `postgres.cnpg` now fails the render, because the data
  directory holds the signing keys, attachments and Send files. Enable
  persistence before upgrading; a release that ran this way has lost its
  attachments at every restart already.
- **`scheduledBackup.enabled` needs `backup` or `plugins`.** Without either the
  render fails; add the backup configuration or turn the ScheduledBackup off.
- **`extraSpec.bootstrap` replaces the chart's `initdb`** instead of being
  merged into it (see "Restore from a backup"). After a restore, remove it
  again.
- **The data volume claim is kept on uninstall** (`persistence.keep`, default
  `true`). On an upgrade the annotation is added to the live claim in place;
  nothing is recreated. `helm uninstall` then leaves the claim, and a
  reinstall under the same name needs it deleted or named in
  `persistence.existingClaim`. Set `persistence.keep: false` for the old
  behaviour.
- **New opt-in values, no action needed:** `networkPolicy.ingress.fromEndpoints`,
  `postgres.cnpg.networkPolicy.extraIngress`, `service.externalTrafficPolicy`,
  `loadBalancerSourceRanges`, `loadBalancerClass`, `nodePort`.
- **Stricter values schema:** a typo in `securityContext`, `podSecurityContext`,
  `resources`, `affinity` or a probe, an `extraEnv` entry without `name`, and an
  `http://` `domain` that is not localhost now fail `helm lint` and
  `helm template` instead of at install or at start-up.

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
gh attestation verify oci://ghcr.io/janwelker/charts/wardend@<digest> --repo JanWelker/wardend \
  --signer-workflow JanWelker/wardend/.github/workflows/release.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners
```

The build provenance attestation exists for charts released after 0.1.3; see
[docs/verifying.md](../../docs/verifying.md).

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

`extraEnv` is not a place for secrets: a literal `value` lands in the pod
spec, in the Helm release Secret and in `helm get values`. The render fails
when `extraEnv` names a variable the chart owns, or sets a secret setting
(`WARDEND_SMTP_PASSWORD`, `WARDEND_DATABASE_URL` and the others in
`secrets.keys`) with a `value`. Put the secret in the Secret and map it in
`secrets.keys`; a `valueFrom` reference to another Secret is accepted.

### Signing and code keys

The server signs tokens and links with `rsa_key.pem` and protects short codes
and SSO provider tokens with `code.key`. By default it creates both on the data
volume at the first start, next to the database and attachments, so whoever
can read the volume, a snapshot or a file-level backup holds the keys.
`serverKeys` keeps them in a Secret instead, with its own access control,
encryption at rest and external secret stores:

```yaml
serverKeys:
  existingSecret: wardend-keys   # keys rsa_key.pem and code.key
```

The chart mounts the two keys read-only at `serverKeys.mountPath` (outside
`/data`, mode `0440`, readable through the pod's `fsGroup`) and sets
`WARDEND_RSA_KEY_FILE` and `WARDEND_CODE_KEY_FILE`. The server only reads them:
it never creates, rewrites or changes the mode of these files, and it refuses
to start when one is missing, malformed, too weak or readable by others
([configuration.md](../../docs/configuration.md#signing-and-code-keys)). Set
`serverKeys.signingKey` or `serverKeys.codeKey` to `""` to keep that one key
on the volume. The Secret holds the files as they are: the PEM of
`rsa_key.pem` and the hex line of `code.key`. Back the Secret up in place of
the two files ([backup.md](https://github.com/JanWelker/wardend/blob/main/docs/backup.md)).

For a new installation, create the keys before the first install:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_key.pem
openssl rand -hex 32 > code.key
kubectl -n wardend create secret generic wardend-keys --from-file=rsa_key.pem --from-file=code.key
rm rsa_key.pem code.key
```

**Moving an existing installation.** The keys stay the same, so no user is
signed out and every token and link stays valid. The image has no shell; the
commands below read the volume through an ephemeral container that runs as the
server's user (uid 65532) and sees its files at `/proc/1/root/data`.

```sh
NS=wardend
POD=$(kubectl -n $NS get pod -l app.kubernetes.io/instance=wardend,app.kubernetes.io/component=server \
  -o jsonpath='{.items[0].metadata.name}')
echo '{"securityContext":{"runAsUser":65532,"runAsGroup":65532,"runAsNonRoot":true}}' > keycopy.json
# 1. Copy the two files from the volume into a Secret.
kubectl -n $NS debug "$POD" --image=busybox:1.37 --target=wardend --container=keycopy \
  --profile=restricted --custom=keycopy.json -- sleep 600
kubectl -n $NS exec "$POD" -c keycopy -- cat /proc/1/root/data/rsa_key.pem > rsa_key.pem
kubectl -n $NS exec "$POD" -c keycopy -- cat /proc/1/root/data/code.key > code.key
kubectl -n $NS create secret generic wardend-keys --from-file=rsa_key.pem --from-file=code.key
rm rsa_key.pem code.key
# 2. Set the value; the upgrade restarts the pod.
helm upgrade wardend oci://ghcr.io/janwelker/charts/wardend -n $NS --reuse-values \
  --set serverKeys.existingSecret=wardend-keys
# 3. The log must say the keys are unchanged, and warn about the copies left on the volume.
kubectl -n $NS logs deploy/wardend | grep -E 'server keys unchanged|still in the data directory'
# 4. Delete the files from the volume.
POD=$(kubectl -n $NS get pod -l app.kubernetes.io/instance=wardend,app.kubernetes.io/component=server \
  -o jsonpath='{.items[0].metadata.name}')
kubectl -n $NS debug "$POD" --image=busybox:1.37 --target=wardend --container=keycopy \
  --profile=restricted --custom=keycopy.json -- rm /proc/1/root/data/rsa_key.pem /proc/1/root/data/code.key
```

(Not run against a cluster; `--custom` needs kubectl 1.30 or newer. The chart's
e2e test runs the same move on a kind cluster, reading the files from the node
instead.) If step 3 shows `every user was signed out` instead, the Secret holds
other keys than the volume did: the users log in again, nothing else is lost.
Do not delete the files before step 3 succeeded: until then they are the only
copy of the keys the sessions were issued under. Old volume snapshots and
backups still contain the keys; if they were read by someone who should not
have them, replace the keys instead ([security model](https://github.com/JanWelker/wardend/blob/main/docs/security-model.md)).

The chart does not generate the Secret. A chart-generated key needs `lookup`
to keep it across upgrades, and `lookup` returns nothing under `helm template`,
which GitOps tools such as Argo CD use: every sync would render a new key and
sign every user out. Create it once with the commands above, or with your
secret store.

Without persistence (`persistence.enabled: false`, tests only) and without
`serverKeys`, every pod restart creates new keys and signs every user out;
NOTES warns about it. With PostgreSQL the render still requires persistence,
`serverKeys` or not: attachments and Send files stay on the volume.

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
restart wipes the vault: for tests only. Back up the volume with snapshots,
or with a copy that leaves it. The admin panel's database backup is a
consistent copy, but it is written to `backups/` on the same volume, so it is
lost with the volume and is not an off-volume backup; the image has no `tar`,
so `kubectl cp` cannot fetch it. Copy it out with an ephemeral debug container
that mounts the volume (one that has `tar`), or snapshot the volume; the
database runs in WAL mode, so a file copy of the running database is not a
backup. With PostgreSQL the volume still holds the keys and files, see below,
and `enabled: false` fails the render, however the database URL is set
(`postgres.external`, `postgres.cnpg`, `secrets.keys.databaseUrl` or
`extraEnv`).

```sh
kubectl debug -n wardend <pod> -it --image=alpine --target=wardend -- sh
# the volume is at /proc/1/root/data; copy backups/ out with tar
```

(Not run against a cluster.)

Do not copy the data directory to a place others can read: it holds the
signing keys, see [Backup and restore](https://github.com/JanWelker/wardend/blob/main/docs/backup.md).

Do not use `helm rollback` after an upgrade that changed the database schema.
There are no down migrations: an older server refuses to start on a newer
schema (versions up to 0.1.1 start without checking); restore the volume and the database from the backup taken before the
upgrade, then install the older chart version. See
[Upgrading](https://github.com/JanWelker/wardend/blob/main/docs/upgrading.md#downgrading).

The claim the chart creates carries `helm.sh/resource-policy: keep`
(`persistence.keep`, default `true`): `helm uninstall` leaves it and its data in
place, and Helm lists it as kept. Remove it yourself with
`kubectl delete pvc <name>` when the data should go; set `persistence.keep:
false` for throwaway installs. The claim is named after the release's full
name, so **a new release name, `fullnameOverride` or `nameOverride` creates a
new, empty claim** next to the old one (which is kept, not deleted). To go on
with the old data set `persistence.existingClaim` to the old claim's name. A
reinstall under the same name fails on the kept claim until you delete it or
point `existingClaim` at it. On an upgrade of an existing release the
annotation is added to the live claim in place; nothing is recreated and the
pod is not restarted by it.

### PostgreSQL

By default wardend keeps its SQLite database in the data directory. It can use
PostgreSQL instead, through an external server (`postgres.external`) or a
[CloudNativePG](https://cloudnative-pg.io/) cluster the chart renders
(`postgres.cnpg`). The two are mutually exclusive, and so is
`secrets.keys.databaseUrl` (the raw `WARDEND_DATABASE_URL` secret key): the
render fails when more than one is set.

The data directory and its volume stay in both modes: they hold the RSA
signing key and the code key (unless `serverKeys` moves them into a Secret),
attachments, Send files and the icon cache. Only
the database file is gone, so back up the PostgreSQL database (the admin
panel's backup button points you to `pg_dump` or your operator's backups) and
the volume. **`replicas` stays one** here too: the websocket hub and the rate
limiters live in the process's memory, and the volume is `ReadWriteOnce`;
PostgreSQL does not change that. The connection pool (`postgres.pool`) maps to
`WARDEND_DATABASE_MAX_OPEN_CONNS`, `..._MAX_IDLE_CONNS`, `..._CONN_MAX_LIFETIME`
and `..._STARTUP_TIMEOUT`: at start-up wardend retries the connection with
backoff until the timeout, but an authentication error, an unknown database, an
invalid setting or a TLS certificate error fails at once.

**Switching an existing release does not move its data.** Turning on
`postgres.external` or `postgres.cnpg` for a release that has accounts in
SQLite gives an empty PostgreSQL database; nothing copies the SQLite data. To
keep that from coming up as an empty vault, wardend refuses to start when the
data volume holds a SQLite database with accounts and the PostgreSQL database
has none. Set `config.WARDEND_DATABASE_IGNORE_SQLITE: "true"` only if starting
empty is what you want. The same applies the other way: changing
`fullnameOverride` or `postgres.cnpg.name` on a release renders a new, empty
`Cluster` (the old one is kept, see below), and wardend then starts on it.

#### External server

Put the URL in a Secret you manage; the URL never goes into values:

```sh
kubectl -n wardend create secret generic wardend-database \
  --from-literal=uri='postgres://wardend:CHANGE-ME@db.example.com:5432/wardend'
```

```yaml
postgres:
  external:
    existingSecret: wardend-database   # key `uri` by default (postgres.external.key)
    sslMode: verify-full               # PGSSLMODE for what the URL does not set
    tls:
      secretName: database-ca          # or configMapName; mounted, PGSSLROOTCERT is set
      key: ca.crt
networkPolicy:
  type: kubernetes
  egress:
    enabled: true
    database:                          # with egress on, say where the server is
      cidrs: [10.20.0.0/24]
      port: 5432
```

TLS defaults to `verify-full`: the server's certificate must chain to a trusted
CA (the system roots, or the one in `tls`) and name the host in the URL. A
weaker `sslMode`, or an `sslmode` in the URL, sends the database password and
vault data unverified or in plaintext, and wardend logs a warning at start-up.
Connect to PostgreSQL directly or through a pooler in session mode: a pooler
in transaction mode breaks the session settings wardend relies on.

The key is mounted read-only and passed as `WARDEND_DATABASE_URL_FILE`. With
`networkPolicy.egress.enabled` the render fails unless `egress.database` names
the server (`cidrs`, `pods`, and `fqdns` with the `cilium` type).

#### CloudNativePG

The chart renders a `postgresql.cnpg.io/v1` `Cluster`; it does not install the
operator, whose CRDs must exist first (install the operator from its
[documentation](https://cloudnative-pg.io/documentation/current/installation_upgrade/)).
A minimal example:

```yaml
postgres:
  cnpg:
    enabled: true
    instances: 1
    storage:
      size: 10Gi
      storageClass: standard
    parameters:
      max_connections: "100"
```

wardend reads the connection URI from the Secret `<cluster>-app` (key `uri`)
that the operator creates, and verifies the server certificate against the CA in
`<cluster>-ca` (key `ca.crt`): `PGSSLMODE=verify-full` and `PGSSLROOTCERT` are
set (`postgres.cnpg.sslMode` changes the mode). Both are mounted into the pod,
so on a first install the pod waits in `ContainerCreating` until the operator
has created the Secrets, and wardend's own start-up retry then covers the
database becoming ready. There is no init container.

The values model instances, `imageName` (the operator default when empty),
storage, resources, `postgresql.parameters`, the database and owner (both
`wardend`), `enablePDB` and `affinity`. Everything else goes through
pass-through values: `backup`, `plugins` (for example the barman-cloud
plugin), `extraSpec` (merged over the rendered `spec`), and `annotations` and
`labels` of the Cluster, such as Argo CD sync waves and options.

```yaml
postgres:
  cnpg:
    enabled: true
    plugins:
      - name: barman-cloud.cloudnative-pg.io
        isWALArchiver: true
        parameters:
          barmanObjectName: wardend-backups   # an ObjectStore you create
    annotations:
      argocd.argoproj.io/sync-wave: "-1"
    podMonitor:
      enabled: true                  # needs the Prometheus operator
      labels:
        release: prometheus
    scheduledBackup:
      enabled: true
      method: plugin
      pluginConfiguration:
        name: barman-cloud.cloudnative-pg.io
```

`scheduledBackup.enabled` needs `backup` or `plugins` (the render fails
otherwise), and an install without either prints a warning in its notes: such
a database cannot be restored.

#### Restore from a backup

`postgres.cnpg.extraSpec.bootstrap` replaces the chart's `initdb` bootstrap
(CloudNativePG takes one method; the chart refuses two). To restore into a new
`Cluster`, delete the lost one (`kubectl delete cluster <name>`, if it still
exists) and upgrade with a recovery. With the barman-cloud plugin:

```yaml
postgres:
  cnpg:
    enabled: true
    plugins:
      - name: barman-cloud.cloudnative-pg.io
        isWALArchiver: true
        parameters:
          barmanObjectName: wardend-backups
          serverName: wardend-db-2       # a NEW archive path, not the one restored from
    extraSpec:
      bootstrap:
        recovery:
          source: origin
          # database and owner default to postgres.cnpg.database and .owner
      externalClusters:
        - name: origin
          plugin:
            name: barman-cloud.cloudnative-pg.io
            parameters:
              barmanObjectName: wardend-backups
              serverName: <name of the lost cluster>   # its archive path
```

The operator creates `<cluster>-app` from the recovery's database and owner;
wardend reads its `uri`, so keep them at `wardend` (the chart sets them when
you leave them out). Give the new cluster its own archive path
(`serverName`), because CloudNativePG will not archive into a non-empty one.
Once the cluster is up, remove the `bootstrap` and `externalClusters` keys
again; a later upgrade does not re-run the recovery. The data volume (signing
keys, attachments) is not part of this backup: restore it from its own
snapshots or keep the claim (`persistence.keep`). A restore to a point in
time is `recovery.recoveryTarget` as in the CloudNativePG documentation.

With a network policy (`networkPolicy.type` `kubernetes` or `cilium`), the
chart adds a second policy for the database pods that admits wardend and the
cluster's own pods on 5432, the operator namespace
(`postgres.cnpg.networkPolicy.operatorNamespace`, default `cnpg-system`) on
5432 and the status port 8000, and, with the PodMonitor, Prometheus
(`postgres.cnpg.networkPolicy.prometheus`) on the metrics port 9187. wardend's
own egress policy gains a rule for the database pods. The egress of the
database pods is not restricted.

**Deleting the release does not delete the database.** The `Cluster` carries
`helm.sh/resource-policy: keep`, so `helm uninstall` leaves it, with its data.
To remove it on purpose:

```sh
kubectl -n wardend delete cluster <release>-wardend-db
```

What happens to its volumes and backups then follows the operator's rules (the
PVCs are owned by the Cluster and go with it; object-store backups stay until
you delete them). A reinstall under the same release name fails on the leftover Cluster until you
delete it or adopt it into the release with Helm's ownership labels and annotations.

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

The WebSocket URL (`/notifications/hub?access_token=...`) and the attachment
and Send download URLs carry a token in the query string. Most ingress
controllers log the whole request line, so their access logs then hold tokens
that are valid for hours. Log the path without the query string (for
ingress-nginx, a `log-format-upstream` that prints `$uri` instead of `$request`)
or switch the access log off for these routes; see
[Reverse proxy](https://github.com/JanWelker/wardend/blob/main/docs/reverse-proxy.md#access-logs).

wardend exposes no metrics endpoint, so the chart has no ServiceMonitor.
`/alive` is the health endpoint and it pings the database. The startup and
readiness probes use it, so a database outage takes the pod out of the Service.
The liveness probe uses `/api/version` instead, which does not touch the
database: restarting wardend cannot repair a database that is down, it only
adds restarts. A hung process that still answers nothing is still restarted.
All probes sit below the path prefix of `domain` when it has one.

`service.externalTrafficPolicy: Local` (with `type: LoadBalancer` or
`NodePort`) keeps the client address, which the per-IP rate limits need; the
default `Cluster` policy shows every client as a node. `loadBalancerSourceRanges`,
`loadBalancerClass` and `nodePort` are rendered only when set.

### Network policy

`networkPolicy.type` is `none` (default), `kubernetes` (a plain `NetworkPolicy`)
or `cilium` (a `CiliumNetworkPolicy`, which can match host names and always
admits the node's kubelet probes). Ingress is limited to the HTTP port.
Egress is restricted only with `networkPolicy.egress.enabled`; wardend calls
out to the SMTP server, icon sites (unless `WARDEND_ICON_SERVICE=none`), the
push relay, Have I Been Pwned, and Duo or Yubico when configured.

Who may reach the HTTP port: with `kubernetes`, `networkPolicy.ingress.from`
(empty admits every source). With `cilium`, the default admits only Cilium's own
Gateway and Ingress proxy (`entities: [ingress]`). A Gateway or ingress
controller that runs as ordinary pods (nginx, Traefik, Envoy Gateway) is not
that proxy and gets timeouts; name its pods in `networkPolicy.ingress.fromEndpoints`
(a `matchLabels` with the label `k8s:io.kubernetes.pod.namespace`), or, less
tight, set `entities: [cluster]`.

DNS lookups (`networkPolicy.egress.allowDns`, default on) go to the cluster DNS
pods: namespace `kube-system`, label `k8s-app: kube-dns`. If your DNS pods carry
another label, or the node resolves through NodeLocal DNSCache (a link-local
address that is not a pod), replace the destination: `networkPolicy.egress.dnsTo`
takes `NetworkPolicyPeer` entries for the `kubernetes` type and
`networkPolicy.egress.dnsToEndpoints` endpoint selectors for `cilium`. For
example, `dnsTo: [{ipBlock: {cidr: 169.254.20.10/32}}]`.

Egress with the `kubernetes` type cannot match names, so list address ranges,
per feature. Ports default to `[443]`. The icon fetcher also dials port 80 for
sites without https, and SMTP uses the port of `WARDEND_SMTP_PORT` (587 or 465
usually). A blocked connection fails without a message in the pod log. An
example: every public address (not the private ranges, which the server refuses
anyway) on the ports of icons, push, HIBP and mail:

```yaml
networkPolicy:
  type: kubernetes
  ingress:
    from:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: ingress-nginx
  egress:
    enabled: true
    cidrs:
      - cidr: 0.0.0.0/0
        except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
        ports: [80, 443, 587]   # 80: icons of http-only sites; 587: SMTP submission
```

Drop a port you do not need, or narrow the range to your mail provider with a
second entry. The database pods of `postgres.cnpg` get their own policy; its
ingress admits wardend, the cluster, the operator and Prometheus. For other
peers (a replica cluster or an `externalClusters` source in another
namespace) add rules to `postgres.cnpg.networkPolicy.extraIngress`, written in
the syntax of the policy type.

### Pod security

The defaults satisfy the `restricted` Pod Security Standard: uid and gid 65532,
`runAsNonRoot`, read-only root filesystem (a small `emptyDir` at `/tmp`), all
capabilities dropped, `RuntimeDefault` seccomp, no privilege escalation and no
service account token. The data volume is made writable through `fsGroup`.
When the kubelet changes the volume's ownership (always with
`fsGroupChangePolicy: Always`, after a restore with `OnRootMismatch`), the key
files become group-readable (`0660`); the server sets them back to `0600` at
start and logs a warning.

That result holds for the default `podSecurityContext` and `securityContext`.
The values schema accepts the fields an operator may need to loosen (for
example `runAsUser`, `capabilities` or `seccompProfile`), so a changed security
context can leave the profile; CI scans the rendering of every `ci/*-values.yaml`
file against `restricted`, not an operator's own values. `hostUsers` (unset by
default, which leaves the cluster default) set to `false` runs the pods in a
user namespace on clusters that support it. The pods set
`automountServiceAccountToken: false` and `enableServiceLinks: false`.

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
| domain | string | `"https://vault.example.com"` | Public base URL clients use (`WARDEND_DOMAIN`): an absolute `https://` URL without credentials, query or fragment (`http` only for localhost, `*.localhost` and loopback addresses; the server refuses any other `http` domain). A path prefix is supported (`https://example.com/vault`) and is used for the probes and the default route path. Replace the placeholder. |
| extraEnv | list | `[]` | Extra environment variables for the container (a list of `name`/`value` or `valueFrom` entries). Prefer `config` and `secrets`. Names the chart owns fail the render, and so does a literal `value` for a secret setting: it would land in the pod spec and the Helm release. |
| extraEnvFrom | list | `[]` | Extra `envFrom` sources (ConfigMaps or Secrets) for the container. |
| extraVolumeMounts | list | `[]` | Extra volume mounts for the container. |
| extraVolumes | list | `[]` | Extra volumes for the pod. |
| fullnameOverride | string | `""` | Overrides the full resource name. |
| hostUsers | string | `nil` | Run the pods in a user namespace (`hostUsers: false`), where the cluster supports it (Kubernetes 1.33 and later by default). Unset leaves the cluster default; the field is omitted from the pods. |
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
| livenessProbe | object | `{"failureThreshold":3,"periodSeconds":30,"timeoutSeconds":5}` | Liveness probe timing (the handler is `GET <prefix>/api/version`, which does not touch the database: a restart does not repair a database outage). |
| nameOverride | string | `""` | Overrides the chart name in resource names. |
| networkPolicy.egress.allowDns | bool | `true` | Allow DNS lookups to the cluster DNS. Turn off where the platform grants them cluster-wide. |
| networkPolicy.egress.cidrs | list | `[]` | Address ranges the pod may reach. Entries: `cidr`, optional `except` list, and `ports` (default `[443]`). |
| networkPolicy.egress.database.cidrs | list | `[]` | Address ranges of the database server (strings such as `10.20.0.0/24`). |
| networkPolicy.egress.database.fqdns | list | `[]` | `cilium` type: host names of the database server. |
| networkPolicy.egress.database.pods | list | `[]` | Pods of the database in the cluster: entries `namespace` (default: the release namespace) and `labels` (a pod label map). |
| networkPolicy.egress.database.port | int | `5432` | Database port. |
| networkPolicy.egress.dnsTo | list | `[]` | `kubernetes` type: where DNS lookups may go (NetworkPolicyPeer entries), port 53 over UDP and TCP. Empty allows the cluster DNS pods: namespace `kube-system`, label `k8s-app: kube-dns` (CoreDNS carries it too). Set it where the DNS pods are labelled differently, or for NodeLocal DNSCache, which listens on a link-local address: `[{ipBlock: {cidr: 169.254.20.10/32}}]`. |
| networkPolicy.egress.dnsToEndpoints | list | `[]` | `cilium` type: the same for endpoint selectors (`matchLabels`, with the namespace as `k8s:io.kubernetes.pod.namespace`). Empty allows the cluster DNS pods as above. |
| networkPolicy.egress.enabled | bool | `false` | Restrict egress to what is listed here (plus DNS). Off: egress is not limited by this chart. |
| networkPolicy.egress.fqdns | list | `[]` | `cilium` type: outside names the pod may reach. Entries: `name` or `pattern` (a wildcard such as `*.example.com`), and `ports` (default `[443]`). |
| networkPolicy.ingress.entities | list | `["ingress"]` | `cilium` type: entities allowed to reach the HTTP port besides `host` and `remote-node` (always allowed for the probes). `ingress` is Cilium's Gateway and Ingress proxy. |
| networkPolicy.ingress.from | list | `[]` | `kubernetes` type: peers (NetworkPolicyPeer) allowed to reach the HTTP port. Empty allows every source. |
| networkPolicy.ingress.fromEndpoints | list | `[]` | `cilium` type: endpoint selectors (`matchLabels`) of pods allowed to reach the HTTP port, for a Gateway or ingress controller that runs as ordinary pods (nginx, Traefik, Envoy Gateway). Add the namespace as the label `k8s:io.kubernetes.pod.namespace`. `entities: [cluster]` admits every pod of the cluster instead. |
| networkPolicy.type | string | `"none"` | `none`, `kubernetes` (NetworkPolicy) or `cilium` (CiliumNetworkPolicy). |
| nodeSelector | object | `{}` | Node selector. |
| persistence.accessModes | list | `["ReadWriteOnce"]` | Access modes of the created claim. Keep `ReadWriteOnce`: one pod owns the database. |
| persistence.annotations | object | `{}` | Annotations of the created claim (for example `argocd.argoproj.io/sync-options: Prune=false`). |
| persistence.enabled | bool | `true` | Keep `/data` on a PersistentVolumeClaim. With `false` it is an `emptyDir` and the vault is lost when the pod restarts: SQLite tests only; the render fails together with any PostgreSQL setup (`postgres.external`, `postgres.cnpg`, `secrets.keys.databaseUrl`), because attachments and Send files would be lost, `serverKeys` or not. |
| persistence.existingClaim | string | `""` | Use this existing PersistentVolumeClaim; the chart then creates none. |
| persistence.keep | bool | `true` | Keep the created claim when the release is uninstalled (`helm.sh/resource-policy: keep`). It holds the SQLite vault, or with PostgreSQL the attachments, and the signing keys unless `serverKeys` is set. A reinstall under another name does not find it: point `existingClaim` at it. Set `false` for throwaway installs. |
| persistence.size | string | `"5Gi"` | Size of the created claim. |
| persistence.storageClass | string | `""` | Storage class of the created claim; empty uses the cluster default. |
| podAnnotations | object | `{}` | Pod annotations. |
| podLabels | object | `{}` | Extra pod labels. |
| podSecurityContext | object | `{"fsGroup":65532,"fsGroupChangePolicy":"OnRootMismatch","runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}}` | Pod security context. The defaults meet the Pod Security Standards Restricted profile; the schema lets you loosen them, and the profile no longer holds then. fsGroup makes the data volume writable for uid 65532. |
| postgres.cnpg.affinity | object | `{}` | `spec.affinity` of the Cluster. |
| postgres.cnpg.annotations | object | `{}` | Annotations of the Cluster (for example Argo CD `argocd.argoproj.io/sync-wave` and `sync-options`). `helm.sh/resource-policy: keep` is always added. |
| postgres.cnpg.backup | object | `{}` | `spec.backup` of the Cluster (barman object store, retention, volume snapshots). |
| postgres.cnpg.database | string | `"wardend"` | Name of the database. |
| postgres.cnpg.enablePDB | string | `nil` | Create the PodDisruptionBudget; empty leaves the operator default. |
| postgres.cnpg.enabled | bool | `false` | Render a CloudNativePG `Cluster` and connect wardend to it (URI from the operator's `<cluster>-app` Secret, server verified with `<cluster>-ca`). |
| postgres.cnpg.extraSpec | object | `{}` | Anything else of `spec`, merged over what the chart renders (for example `externalClusters`, `inheritedMetadata`, `walStorage`). Keys set here win. `bootstrap` replaces the chart's `initdb`; set `bootstrap.recovery` to restore from a backup (README, "Restore from a backup"). |
| postgres.cnpg.imageName | string | `""` | PostgreSQL image; empty uses the operator's default. |
| postgres.cnpg.instances | int | `1` | Number of PostgreSQL instances. |
| postgres.cnpg.labels | object | `{}` | Extra labels of the Cluster. |
| postgres.cnpg.name | string | `""` | Cluster name; empty uses `<release full name>-db`. |
| postgres.cnpg.networkPolicy.enabled | bool | `true` | With `networkPolicy.type` other than `none`: also render a policy for the database pods (admits wardend, the cluster's own pods, the operator and, with the PodMonitor, Prometheus). Their egress is not restricted. |
| postgres.cnpg.networkPolicy.extraIngress | list | `[]` | Extra ingress rules for the database pods, appended as written in the syntax of the `networkPolicy.type` (`NetworkPolicyIngressRule`: `from`, `ports`; or Cilium `fromEndpoints`/`fromEntities`, `toPorts`). Needed for `extraSpec.externalClusters` or a replica cluster in another namespace. |
| postgres.cnpg.networkPolicy.operatorNamespace | string | `"cnpg-system"` | Namespace of the CloudNativePG operator. |
| postgres.cnpg.networkPolicy.prometheus.namespace | string | `"monitoring"` | Namespace of Prometheus, which scrapes port 9187. |
| postgres.cnpg.networkPolicy.prometheus.podLabels | object | `{}` | Labels its pods must carry; empty admits every pod of the namespace. |
| postgres.cnpg.owner | string | `"wardend"` | Owner of the database (the application user). |
| postgres.cnpg.parameters | object | `{}` | `postgresql.parameters` (for example `max_connections: "100"`). |
| postgres.cnpg.plugins | list | `[]` | `spec.plugins` of the Cluster (for example the `barman-cloud.cloudnative-pg.io` plugin). |
| postgres.cnpg.podMonitor.enabled | bool | `false` | Render a `monitoring.coreos.com/v1` PodMonitor for the database pods (needs the Prometheus operator). |
| postgres.cnpg.podMonitor.interval | string | `""` | Scrape interval; empty uses the Prometheus default. |
| postgres.cnpg.podMonitor.labels | object | `{}` | Extra labels of the PodMonitor (for example the `release` label your Prometheus selects on). |
| postgres.cnpg.resources | object | `{}` | Resources of the PostgreSQL pods (requests and limits). |
| postgres.cnpg.scheduledBackup.annotations | object | `{}` | Annotations of the ScheduledBackup. |
| postgres.cnpg.scheduledBackup.enabled | bool | `false` | Render a `ScheduledBackup`. Needs `backup` or `plugins`; the render fails without. |
| postgres.cnpg.scheduledBackup.immediate | bool | `true` | Take a backup right away. |
| postgres.cnpg.scheduledBackup.method | string | `""` | Backup method (`barmanObjectStore`, `volumeSnapshot`, `plugin`); empty uses the operator default. |
| postgres.cnpg.scheduledBackup.pluginConfiguration | object | `{}` | `pluginConfiguration` for `method: plugin` (for example `name: barman-cloud.cloudnative-pg.io`). |
| postgres.cnpg.scheduledBackup.schedule | string | `"0 0 2 * * *"` | Schedule, six fields with seconds (CloudNativePG cron). |
| postgres.cnpg.sslMode | string | `"verify-full"` | `PGSSLMODE` wardend uses. `verify-full` checks the server certificate against the cluster CA. |
| postgres.cnpg.storage.size | string | `"5Gi"` | Size of each instance's volume. |
| postgres.cnpg.storage.storageClass | string | `""` | Storage class; empty uses the cluster default. |
| postgres.external.existingSecret | string | `""` | Name of an existing Secret that holds the database URL (`postgres://user:password@host:5432/db`). Setting it selects this mode; the URL never goes into values. The key is mounted and passed as `WARDEND_DATABASE_URL_FILE`. |
| postgres.external.key | string | `"uri"` | Key of the URL in that Secret. |
| postgres.external.sslMode | string | `"verify-full"` | `PGSSLMODE` for what the URL does not set (`disable`, `allow`, `prefer`, `require`, `verify-ca`, `verify-full`). `verify-full` checks the server's certificate and name; a weaker mode sends the database password and vault data unverified or in plaintext (wardend logs a warning). Empty leaves wardend's default, which is also `verify-full`. |
| postgres.external.tls.configMapName | string | `""` | ConfigMap holding that CA certificate instead. |
| postgres.external.tls.key | string | `"ca.crt"` | Key of the CA certificate in the Secret or ConfigMap. |
| postgres.external.tls.secretName | string | `""` | Secret holding the CA certificate that signed the server certificate (mounted, `PGSSLROOTCERT` set). Not together with `configMapName`. |
| postgres.pool.connMaxLifetime | string | `""` | Longest age of a connection, a Go duration (server default `30m`). |
| postgres.pool.maxIdleConns | string | `""` | Idle connections kept (server default 5). |
| postgres.pool.maxOpenConns | string | `""` | Open connections at most (server default 10). |
| postgres.pool.startupTimeout | string | `""` | How long start-up retries the connection, a Go duration (server default `2m`). Authentication errors and an unknown database fail at once. |
| priorityClassName | string | `""` | Priority class of the pod. |
| readinessProbe | object | `{"periodSeconds":10,"timeoutSeconds":5}` | Readiness probe timing (`GET <prefix>/alive`, which pings the database: the pod leaves the Service while the database is down). |
| resources | object | `{"limits":{"memory":"512Mi"},"requests":{"cpu":"20m","memory":"64Mi"}}` | Container resources. No CPU limit: it only throttles. The memory limit leaves room for the 64 MiB import bodies. |
| secrets.existingSecret | string | `""` | Name of an existing Secret holding the secret settings. Empty mounts no secrets. The chart never creates a Secret. |
| secrets.keys.adminToken | string | `""` | Key of `WARDEND_ADMIN_TOKEN` (an Argon2id PHC string); empty leaves the admin panel off. |
| secrets.keys.databaseUrl | string | `""` | Key of `WARDEND_DATABASE_URL` (a `postgres://` URL). Prefer `postgres.external` or `postgres.cnpg`, which also set the TLS defaults; the three cannot be combined. |
| secrets.keys.duoSecretKey | string | `""` | Key of `WARDEND_DUO_SKEY`. |
| secrets.keys.hibpApiKey | string | `""` | Key of `WARDEND_HIBP_API_KEY`. |
| secrets.keys.pushInstallationKey | string | `""` | Key of `WARDEND_PUSH_INSTALLATION_KEY`. |
| secrets.keys.smtpPassword | string | `""` | Key of `WARDEND_SMTP_PASSWORD`. |
| secrets.keys.ssoClientSecret | string | `""` | Key of `WARDEND_SSO_CLIENT_SECRET`; required when `sso.enabled`, unless the secret comes from `extraEnv`. |
| secrets.keys.yubicoSecretKey | string | `""` | Key of `WARDEND_YUBICO_SECRET_KEY`. |
| secrets.mountPath | string | `"/run/secrets/wardend"` | Directory the Secret keys are mounted at (read-only). |
| securityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"seccompProfile":{"type":"RuntimeDefault"}}` | Container security context (the defaults meet the Restricted profile, as above). |
| serverKeys.codeKey | string | `"code.key"` | Key of the code key in the Secret; empty leaves the code key on the data volume. |
| serverKeys.existingSecret | string | `""` | Name of an existing Secret holding the JWT signing key and the code key (the contents of `rsa_key.pem` and `code.key`, unchanged). Set: the keys are mounted read-only at `serverKeys.mountPath` and passed as `WARDEND_RSA_KEY_FILE` and `WARDEND_CODE_KEY_FILE`; the server only reads them and refuses to start when one is missing or unusable. Empty: both keys are created on the data volume at the first start. The chart never creates this Secret. Moving an existing installation: chart README, "Signing and code keys". |
| serverKeys.mountPath | string | `"/run/secrets/wardend-keys"` | Directory the keys are mounted at; outside `/data` and not the directory of `secrets.mountPath`. |
| serverKeys.signingKey | string | `"rsa_key.pem"` | Key of the signing key in the Secret; empty leaves the signing key on the data volume. |
| service.annotations | object | `{}` | Service annotations. |
| service.externalTrafficPolicy | string | `""` | `Local` keeps the client address (and so the per-IP rate limits correct) behind a `LoadBalancer` or `NodePort`; empty leaves the cluster default (`Cluster`, which hides client addresses behind the node's). |
| service.loadBalancerClass | string | `""` | `LoadBalancer` only: the load balancer implementation to use. |
| service.loadBalancerSourceRanges | list | `[]` | `LoadBalancer` only: restrict the client ranges that may connect. |
| service.nodePort | string | `nil` | `NodePort` or `LoadBalancer`: fixed node port; empty lets Kubernetes choose. |
| service.port | int | `80` | Service port; it forwards to the container's port 8080. |
| service.type | string | `"ClusterIP"` | Service type. |
| serviceAccount.annotations | object | `{}` | ServiceAccount annotations. |
| serviceAccount.create | bool | `true` | Create a dedicated ServiceAccount. |
| serviceAccount.name | string | `""` | Name of the ServiceAccount; empty uses the release's full name. |
| sso.acrValues | list | `[]` | Authentication context classes the login must reach (`WARDEND_SSO_ACR_VALUES`), for example `[phr]`. Sent as `acr_values`; the ID token's `acr` must be one of them. |
| sso.allowUnknownEmailVerification | bool | `false` | Accept identities whose provider sends no `email_verified` claim (`WARDEND_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION`). `email_verified: false` is always refused. |
| sso.audienceTrusted | string | `""` | Regular expression for audiences an ID token may carry besides the client ID; it must match a whole audience (`WARDEND_SSO_AUDIENCE_TRUSTED`). |
| sso.authOnlyNotSession | bool | `false` | Use the provider only to authenticate, not to end the session (`WARDEND_SSO_AUTH_ONLY_NOT_SESSION`). |
| sso.authority | string | `""` | Issuer URL of the provider (`WARDEND_SSO_AUTHORITY`), for example `https://idp.example.com/application/o/wardend/`. Must match the `iss` of the provider's tokens exactly, including a trailing slash. Required when enabled. |
| sso.authorizeExtraParams | string | `""` | URL-encoded query string appended to the authorize request (`WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS`), for example `prompt=login`. Sent, not checked: use `maxAge` and `acrValues` for `max_age` and `acr_values`. |
| sso.clientCacheExpiration | string | `"10m"` | How long the provider's discovery document and keys are cached, a Go duration (`WARDEND_SSO_CLIENT_CACHE_EXPIRATION`). |
| sso.clientId | string | `""` | OAuth2 client ID (`WARDEND_SSO_CLIENT_ID`). Required when enabled. |
| sso.egress.cidrs | list | `[]` | Address ranges of the provider (`cidr`, optional `except`, `ports` default `[443]`), for both types. The `kubernetes` type allows nothing to the provider unless this or `networkPolicy.egress.cidrs` covers it. |
| sso.egress.fqdns | list | `[]` | Egress to the provider, used when `sso.enabled` and `networkPolicy.egress.enabled` are both on. `cilium` type: names the pod may reach (`name` or `pattern`, and `ports`, default `[443]`). Empty allows the host of `sso.authority` on its port (default 443) and the `sso.endpointHosts`. The `kubernetes` type cannot match names and fails on this list; use `cidrs`. |
| sso.enabled | bool | `false` | Enable single sign-on with an OpenID Connect provider (`WARDEND_SSO_*`). The variables below are rendered only when this is `true`, and only when they differ from the server default. Needs `sso.authority`, `sso.clientId` and `secrets.keys.ssoClientSecret`. |
| sso.endpointHosts | list | `[]` | Hosts besides the issuer's on which the provider's discovery document may place its endpoints, each `host` (port 443) or `host:port` (`WARDEND_SSO_ENDPOINT_HOSTS`). Entra ID: `[graph.microsoft.com]`; Google: `[oauth2.googleapis.com, openidconnect.googleapis.com, www.googleapis.com]`. The default `cilium` egress (empty `egress.fqdns`) allows them too. |
| sso.idTokenHmac | bool | `false` | Accept ID tokens signed with HMAC using the client secret, when the provider announces them (`WARDEND_SSO_ID_TOKEN_HMAC`). Anyone who knows the secret can forge such a token; prefer an asymmetric signing key. |
| sso.masterPasswordPolicy | object | `{}` | Master password policy for SSO users (`WARDEND_SSO_MASTER_PASSWORD_POLICY`), an object that the chart renders as JSON. |
| sso.maxAge | string | `""` | Longest time since the user authenticated at the provider, as a duration in whole seconds (`WARDEND_SSO_MAX_AGE`), for example `12h`; `0s` asks for a fresh authentication. Sent as `max_age` and checked against the ID token's `auth_time`. Empty: not sent. |
| sso.only | bool | `false` | Close the password login: every user signs in through the provider (`WARDEND_SSO_ONLY`). |
| sso.pkce | bool | `true` | Use PKCE (`WARDEND_SSO_PKCE`). |
| sso.scopes | string | `"email profile"` | Space separated scopes (`WARDEND_SSO_SCOPES`); `openid` is always added. |
| sso.signupsAllowed | bool | `true` | Let a first SSO login create the account (`WARDEND_SSO_SIGNUPS_ALLOWED`). |
| sso.signupsMatchEmail | bool | `false` | Link a first SSO login to an existing account with the same verified e-mail address (`WARDEND_SSO_SIGNUPS_MATCH_EMAIL`). Off: such a login fails. |
| startupProbe | object | `{"failureThreshold":60,"periodSeconds":5}` | Startup probe timing (the handler is `GET <prefix>/alive`). |
| terminationGracePeriodSeconds | int | `60` | Seconds the pod may take to stop. The server today shuts down within one shared 20 s budget; the per-step budgets of the next server release add up to 39 s in the worst case (HTTP drain 10 s, jobs 12 s, mail 12 s, database 5 s), and a kill before the mail queue drains or the database closes loses work. 60 leaves headroom over both. |
| tolerations | list | `[]` | Tolerations. |
