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
> 0.1.0 is the first release.

## Features

Implemented:

- Accounts: registration (open, by invitation, by email domain, or with email verification),
  login, master password and email change, KDF settings, API key, account deletion, devices,
  login with device, key rotation.
- Vault: ciphers of all types, folders, favorites, archive, trash, attachments, import,
  `/api/sync`, equivalent domains.
- Sends: text and file Sends with password, expiry, access count and email-address restriction.
- Organizations: collections, members, invitations, groups, policies, custom roles, audit
  events, password reset, public API import (the directory connector's sync of members and groups). Optional (see `docs/configuration.md`). A member
  joins only by accepting their invitation; without mail the inviter hands the invitation link
  over (admin panel or API), where vaultwarden would add existing accounts at once.
- Two-factor: authenticator app (TOTP), email codes, WebAuthn security keys, Duo Universal
  Prompt (the legacy iframe prompt is not supported), YubiKey OTP (with YubiCloud API
  credentials), recovery code. Passkey (WebAuthn) login.
- Single sign-on through an OpenID Connect provider, optionally as the only way in
  (`WARDEND_SSO_*`). The master password still decrypts the vault.
- Emergency access, with a minimum waiting time and notices to the grantor. A contact joins only
  by accepting their invitation; without mail the grantor hands the invitation link over.
- Storage in SQLite (default, a file in the data directory) or PostgreSQL 15 or newer
  (`WARDEND_DATABASE_URL`, see `docs/configuration.md`; TLS verifies the server unless told otherwise).
- Admin panel at `/admin` (users with their KDF settings, organizations, diagnostics, database backup on SQLite, test mail).
- WebSocket notifications at `/notifications/hub`.
- Mobile push through Bitwarden's push relay (optional, needs an installation id and key from
  bitwarden.com/host). Privacy: device push tokens, user ids and event metadata are sent to
  Bitwarden's relay; vault data is not. See `docs/configuration.md`.
- Site icons: fetched by the server, or redirected to an external service.
- Outbound mail over SMTP (STARTTLS, implicit TLS or plain for local relays), including a notice to the account when a security setting changes.
- Rate limits on login, unauthenticated endpoints, admin login and two-factor.

Not implemented:

- Key Connector and trusted-device encryption (two Bitwarden ways to use SSO without ever setting
  a master password; here the master password always stays), per-organization SSO configuration
  (one provider per instance), SCIM provisioning (automatic creation of users and groups by an
  identity provider).
- MySQL and MariaDB.
- Moving data between databases (SQLite to PostgreSQL, or from vaultwarden). There is no tool
  for it: the only way is to export from a client and import into the new instance. Pointing an
  existing install at an empty PostgreSQL database would start an empty vault, so wardend refuses
  to start that way while the data directory still holds a SQLite database with accounts.
  The error names two ways out: unset `WARDEND_DATABASE_URL` to keep using SQLite, or set
  `WARDEND_DATABASE_IGNORE_SQLITE=true` to start with the empty PostgreSQL database (the old
  SQLite database then stays unused, nothing is copied).
- More than one instance: the websocket hub and the rate limiters live in memory, so even
  with PostgreSQL the server runs as a single process.
- Editing configuration at runtime from the admin panel. Configuration is environment
  variables only.
- The organization "My Items" default collections (a personal collection that Bitwarden can create
  for every member of an organization).

## Compatibility

- The bundled web vault is v2026.10.1 (see `WEB_VAULT_VERSION` in the `Dockerfile`).
- The project's automated end-to-end test drives the official Bitwarden CLI, version 2026.11.1
  (`.github/bw-cli/package.json`). The browser extension, the desktop and the mobile apps are
  not part of that test.
- An account that uses the newer (version 2) account cryptography can log in only from a client
  that sends its version and is at least 2026.10.1 (desktop 2026.10.2). An older client gets
  `invalid_client_version` with the message "Please update your app to continue using this
  server". Accounts that do not use it are not checked.

## Quick start

wardend listens on plain HTTP. The Bitwarden clients require HTTPS, so run it behind a
reverse proxy that terminates TLS (see [Reverse proxy](#reverse-proxy)). To try it on your own
machine first, with a login at the end, follow [docs/quick-start.md](docs/quick-start.md).
`WARDEND_DOMAIN` is required and must be the
public URL clients use; `http` is accepted only for `localhost`, `*.localhost` and loopback addresses.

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

A Helm chart is published with every release as an OCI artifact, signed with cosign and, from
the release after 0.1.3 on, with a build provenance attestation (see
[docs/verifying.md](docs/verifying.md)). It runs a single pod with a
persistent volume, restricted Pod Security settings, and optional `HTTPRoute`, `Ingress` and
network policies. Secrets (admin token, SMTP password) are read from a Secret you manage.

```sh
helm install wardend oci://ghcr.io/janwelker/charts/wardend --version <version> \
  --namespace wardend --create-namespace \
  --set domain=https://vault.example.com
```

Needs Kubernetes 1.29 or newer. The chart README documents every value, secrets, persistence,
exposure, network policy, PostgreSQL and upgrades: [charts/wardend/README.md](charts/wardend/README.md).
Back up the data volume before an upgrade.

### Admin token

The admin panel is off until you set `WARDEND_ADMIN_TOKEN` (or `WARDEND_ADMIN_TOKEN_FILE`) to an
Argon2id hash. Plain-text tokens are refused. Create the hash from a password of 12 or more
characters without spaces (`wardend hash` reads one word from the first line of its input and
exits with a usage message otherwise):

```sh
echo 'a-long-admin-password' | docker run --rm -i ghcr.io/janwelker/wardend:latest hash
```

The result is a string starting with `$argon2id$`. Put it in a file and use the `_FILE`
variable. In an environment file or compose `environment:` entry, `$` needs escaping.

### Reverse proxy

Terminate TLS at a proxy and forward to port 8080, with WebSocket upgrades for
`/notifications/hub`, a request body limit of at least the largest attachment or import you allow,
and `WARDEND_TRUSTED_PROXIES` set to the proxy's address. A complete Caddy and nginx
configuration, with the reasons for each line, is in
[docs/reverse-proxy.md](docs/reverse-proxy.md).

## Documentation

- [Quick start on your own machine](docs/quick-start.md), ending in a login.
- [Reverse proxy and TLS](docs/reverse-proxy.md).
- [Backup and restore](docs/backup.md).
- [Moving from vaultwarden, or from SQLite to PostgreSQL](docs/migrating.md).
- [Upgrading](docs/upgrading.md) and where breaking changes are announced.
- [Troubleshooting](docs/troubleshooting.md): the first errors and what they mean.
- [Configuration](docs/configuration.md): every variable.
- [Verifying releases](docs/verifying.md).
- [Differences from upstream](docs/differences.md): a reference for reviewers.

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
  off unless configured. No outbound calls except mail, push, single sign-on, the breach
  report when an API key is set, and icon fetching (on by default; `WARDEND_ICON_SERVICE=none`
  turns it off).
- The image is `FROM scratch`, runs as a non-root user and supports a read-only root filesystem.
- Encrypted values are validated when they are written, and writes that change a user's keys
  or vault data are guarded against concurrent changes.

Where wardend is stricter than bitwarden/server or vaultwarden, or behaves in a way operators
notice, it is listed in [docs/differences.md](docs/differences.md).

What the server stores, what a compromised server or database can do, and what you have to
protect yourself are described in [docs/security-model.md](docs/security-model.md).
[SECURITY.md](SECURITY.md) explains how to report a vulnerability.

## Verifying releases

The release workflow signs the container image and the Helm chart with cosign, and publishes
GitHub build provenance attestations (SLSA Build Level 2) for the image, the chart, the binary
archives, the SBOM and `SHA256SUMS`. The binaries and `SHA256SUMS` are not signed with cosign;
they are verified with `gh attestation verify`. The commands, and what the provenance records,
are in [docs/verifying.md](docs/verifying.md).

## Development

```sh
export PATH=/usr/local/go/bin:$PATH   # wherever Go lives
make help           # list targets
make check          # fmt, vet, lint, test, vuln (the PR gate without Docker)
make test           # unit tests, race detector, shuffled, coverage (the race detector needs cgo and a C compiler)
make fuzz           # every Fuzz* target for 20s each (FUZZTIME=1m to change)
make hadolint       # lint the Dockerfile (needs hadolint)
make chart          # Helm chart: lint, kubeconform, helm-unittest, README check
make chart-docs     # regenerate charts/wardend/README.md after editing values.yaml
make chart-e2e      # install on a kind cluster with a local image, then helm test (needs docker and kind)
```

`make test` and `make check` run `go test -race`, which needs a C compiler. Without one, run
`go test ./...` instead. The tests use SQLite; set `WARDEND_TEST_DATABASE_URL` to a PostgreSQL URL to run the
same suite against PostgreSQL (each test gets its own schema; see `CLAUDE.md`):

```sh
WARDEND_TEST_DATABASE_URL='postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable' go test ./...
```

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

The container image also contains the Bitwarden web vault, built by
[bw_web_builds](https://github.com/dani-garcia/bw_web_builds), which has its own licences, and
the Go dependencies of the binary, which keep theirs. The image's AGPL-3.0 label describes
wardend's own code. The SPDX SBOM published with each release lists the Go modules.
