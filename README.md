# wardend

wardend is a Bitwarden-compatible server written in Go. It is one static binary with SQLite
storage (or PostgreSQL), and it ships as a `FROM scratch` container image that includes the web vault. The
official Bitwarden clients (browser extension, desktop, mobile, CLI and web vault) talk to it.

It is a port of the API surface of [bitwarden/server](https://github.com/bitwarden/server),
using [vaultwarden](https://github.com/dani-garcia/vaultwarden) as the reference for which
endpoints a self-hosted server needs. wardend is not affiliated with Bitwarden Inc.

> **Warning: young project, not audited.** wardend has not had an independent security review
> and has little production history. Review the code and the [security policy](SECURITY.md)
> before you trust it with real secrets. Keep backups, and keep your vault exports somewhere else.

## Features

Implemented:

- Accounts: registration (open, by invitation, by email domain, or with email verification),
  login, master password and email change, KDF settings, API key, account deletion, devices,
  login with device, key rotation.
- Vault: ciphers of all types, folders, favorites, archive, trash, attachments, import,
  `/api/sync`, equivalent domains.
- Sends: text and file Sends with password, expiry, access count and email-address restriction.
- Organizations: collections, members, invitations, groups, policies, custom roles, audit
  events, password reset, public API import. Optional (see `docs/configuration.md`). A member
  joins only by accepting their invitation; without mail the inviter hands the invitation link
  over (admin panel or API), where vaultwarden would add existing accounts at once.
- Two-factor: authenticator app (TOTP), email codes, WebAuthn security keys, Duo Universal
  Prompt (the legacy iframe prompt is not supported), YubiKey OTP (with YubiCloud API
  credentials), recovery code. Passkey (WebAuthn) login.
- Single sign-on through an OpenID Connect provider, optionally as the only way in
  (`WARDEND_SSO_*`). The master password still decrypts the vault.
- Emergency access, with a minimum waiting time and notices to the grantor.
- Storage in SQLite (default, a file in the data directory) or PostgreSQL 15 or newer
  (`WARDEND_DATABASE_URL`, see `docs/configuration.md`; TLS verifies the server unless told otherwise).
- Admin panel at `/admin` (users with their KDF settings, organizations, diagnostics, database backup on SQLite, test mail).
- WebSocket notifications at `/notifications/hub`.
- Mobile push through Bitwarden's push relay (optional, needs an installation id and key from
  bitwarden.com/host). Privacy: device push tokens, user ids and event metadata are sent to
  Bitwarden's relay; vault data is not. See `docs/configuration.md`.
- Site icons: fetched by the server, or redirected to an external service.
- Outbound mail over SMTP (STARTTLS, implicit TLS or plain for local relays).
- Rate limits on login, unauthenticated endpoints, admin login and two-factor.

Not implemented:

- Key Connector and trusted-device encryption (SSO without a master password), per-organization
  SSO configuration (one provider per instance), SCIM provisioning.
- MySQL and MariaDB.
- Moving data between databases (SQLite to PostgreSQL, or from vaultwarden). Pointing an
  existing install at PostgreSQL starts an empty database; wardend refuses to start that way while
  the data directory still holds a SQLite database with accounts.
- More than one instance: the websocket hub and the rate limiters live in memory, so even
  with PostgreSQL the server runs as a single process.
- Editing configuration at runtime from the admin panel. Configuration is environment
  variables only.
- The organization "My Items" default collections.

## Quick start

wardend listens on plain HTTP. The Bitwarden clients require HTTPS, so run it behind a
reverse proxy that terminates TLS (see below). `WARDEND_DOMAIN` is required and must be the
public URL clients use; `http` is accepted only for `localhost`.

```sh
docker run -d --name wardend \
  --read-only --cap-drop=ALL --security-opt no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  -v wardend-data:/data \
  -p 127.0.0.1:8080:8080 \
  -e WARDEND_DOMAIN=https://vault.example.com \
  -e WARDEND_SIGNUPS_ALLOWED=true \
  ghcr.io/janwelker/wardend:latest
```

Pin a version or a digest instead of `latest` for anything you care about. Register your
account, then set `WARDEND_SIGNUPS_ALLOWED` back to `false` (or remove it) and recreate the
container. The image runs as user 65532; a bind mount for `/data` must be owned by that user.

Compose:

```yaml
services:
  wardend:
    image: ghcr.io/janwelker/wardend:latest
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs: ["/tmp:rw,noexec,nosuid,size=16m"]
    ports: ["127.0.0.1:8080:8080"]
    volumes: ["wardend-data:/data"]
    environment:
      WARDEND_DOMAIN: https://vault.example.com
      WARDEND_SIGNUPS_ALLOWED: "false"
      WARDEND_ADMIN_TOKEN_FILE: /run/secrets/admin_token
    secrets: [admin_token]

secrets:
  admin_token:
    file: ./admin_token   # contains the output of `wardend hash`

volumes:
  wardend-data:
```

The image has a health check (`wardend healthcheck`, a request to `/alive`).

### Kubernetes (Helm)

A Helm chart is published with every release as a signed OCI artifact. It runs a single pod
(the server keeps state in memory; with SQLite also the database) with a persistent volume, restricted Pod Security settings, and
optional `HTTPRoute`, `Ingress` and network policies. Secrets (admin token, SMTP password) are
read from a Secret you manage.

```sh
helm install wardend oci://ghcr.io/janwelker/charts/wardend --version <version> \
  --namespace wardend --create-namespace \
  --set domain=https://vault.example.com
```

Needs Kubernetes 1.29 or newer. The chart README documents every value, secrets, persistence,
exposure, network policy and upgrades: [charts/wardend/README.md](charts/wardend/README.md).
Secrets come only from an existing Secret (`secrets.existingSecret`, `secrets.keys`), never
from values. For PostgreSQL the chart reads the connection URI from an existing Secret, or
creates the database with the CloudNativePG operator (`postgres.*` values). `image.tag` is empty by default, so the image is the one of the chart's release
(a released chart pins its digest). Back up the data volume before an upgrade.

### Admin token

The admin panel is off until you set `WARDEND_ADMIN_TOKEN` (or `WARDEND_ADMIN_TOKEN_FILE`) to an
Argon2id hash. Plain-text tokens are refused. Create the hash from a password of 12 or more
characters:

```sh
echo 'a long admin password' | docker run --rm -i ghcr.io/janwelker/wardend:latest hash
```

The result is a string starting with `$argon2id$`. Put it in a file and use the `_FILE`
variable. In an environment file or compose `environment:` entry, `$` needs escaping.

### Reverse proxy

- Terminate TLS at the proxy and forward to port 8080. Official clients refuse plain HTTP,
  and `WARDEND_DOMAIN` has to match the public `https://` URL.
- Forward WebSocket upgrades for `/notifications/hub` (and `/notifications/anonymous-hub`).
- Set `WARDEND_TRUSTED_PROXIES` to the proxy's address or network, so that rate limits see the
  real client address from `X-Forwarded-For` (change the header with `WARDEND_CLIENT_IP_HEADER`).
  Without it every client looks like the proxy.
- A path prefix works: `WARDEND_DOMAIN=https://example.com/vault`.

Every variable is listed in [docs/configuration.md](docs/configuration.md).

## Building from source

Go 1.27 or newer (see `go.mod`), no C compiler needed.

```sh
make build          # bin/wardend, static, CGO-free
make docker         # image for this host as ghcr.io/janwelker/wardend:dev
WARDEND_DOMAIN=http://localhost:8000 WARDEND_SIGNUPS_ALLOWED=true ./bin/wardend
```

The web vault is added by the Dockerfile (a pinned, checksummed release of
[bw_web_builds](https://github.com/dani-garcia/bw_web_builds)). A plain binary serves the API
only unless `WARDEND_WEB_VAULT_DIR` points at a web vault directory.

## Security model

- Zero-knowledge as in Bitwarden: the server stores encrypted vault data and a hash of the
  client-derived master password hash; it never sees the master password or the vault key.
- Configuration fails closed: unknown values, plain-text admin tokens, `http` for a public
  domain and over-broad trusted proxy ranges stop the server from starting.
- Tokens and passwords are stored hashed. Admin panel: no JavaScript, CSRF tokens, own CSP,
  off unless configured. No outbound calls except the ones you enable (mail, icon fetching,
  breach report).
- The image is `FROM scratch`, runs as a non-root user and supports a read-only root filesystem.
- Encrypted values are validated when they are written, and writes that change a user's keys
  or vault data are guarded against concurrent changes.

Where wardend is stricter than bitwarden/server or vaultwarden, or behaves in a way operators
notice, it is listed in [docs/differences.md](docs/differences.md).

What the server cannot protect you from is described in [SECURITY.md](SECURITY.md), which also
explains how to report a vulnerability.

## Verifying releases

Release images and binaries are built by the release workflow, signed with cosign (keyless) and
carry SLSA build provenance attestations. The release notes list the digest.

```sh
cosign verify ghcr.io/janwelker/wardend@sha256:<digest> \
  --certificate-identity https://github.com/JanWelker/wardend/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/janwelker/wardend@sha256:<digest> --repo JanWelker/wardend
```

A release also publishes the Helm chart as `oci://ghcr.io/janwelker/charts/wardend`. The
`chart` job of the release workflow packages it with the release version, pins the image digest
of the same release into its values, and signs the chart with cosign (keyless, same identity as
the image). It creates no SLSA attestation for the chart. `helm pull oci://ghcr.io/janwelker/charts/wardend --version <version>` prints the `Digest:` to
use:

```sh
cosign verify ghcr.io/janwelker/charts/wardend@sha256:<digest> \
  --certificate-identity https://github.com/JanWelker/wardend/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Binary archives, the SPDX SBOM and `SHA256SUMS` are attested too:

```sh
gh attestation verify wardend_<version>_linux_amd64.tar.gz --repo JanWelker/wardend
sha256sum -c --strict SHA256SUMS
```

## Development

```sh
export PATH=/usr/local/go/bin:$PATH   # wherever Go lives
make help           # list targets
make check          # fmt, vet, lint, test, vuln (the PR gate without Docker)
make test           # unit tests, race detector, shuffled, coverage
make fuzz           # every Fuzz* target for 20s each (FUZZTIME=1m to change)
make hadolint       # lint the Dockerfile (needs hadolint)
make chart          # Helm chart: lint, kubeconform, helm-unittest, README check
make chart-docs     # regenerate charts/wardend/README.md after editing values.yaml
make chart-e2e      # install on a kind cluster with a local image, then helm test (needs docker and kind)
```

`make test` runs against SQLite; set `WARDEND_TEST_DATABASE_URL` to a PostgreSQL URL to run the
same suite against PostgreSQL (each test gets its own schema; see `CLAUDE.md`).
`make chart` needs helm with the unittest plugin, helm-docs and kubeconform; `make chart-e2e`
also needs docker and kind. CI runs the same targets (the `chart` and `chart-e2e` jobs among
them), plus an end-to-end job that registers an account and drives a container with the
official Bitwarden CLI. See `CLAUDE.md` for the code layout and conventions.

## Upstream tracking

A scheduled workflow watches bitwarden/server and vaultwarden for changes that matter here and
opens pull requests with ports. A human reviews every one. See
[docs/upstream-sync.md](docs/upstream-sync.md).

## Licence

AGPL-3.0, see [LICENSE](LICENSE). vaultwarden, the behavioural reference, is AGPL-3.0 as well.
