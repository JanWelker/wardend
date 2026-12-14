# Configuration

wardend is configured only through `WARDEND_*` environment variables. There is no
configuration file and nothing can be changed at runtime, not even from the admin
panel. Every value is validated at startup; an invalid value, an out-of-range
number or an unsafe combination makes the server refuse to start and print the
reason.

An unknown variable name does not stop the server. A `WARDEND_` variable in the environment that
nothing in the server read while it started (`WARDEND_SIGNUP_ALLOWED`, missing the S, is the usual
case) only gets a warning in the log, one per name:
`WARDEND_ variable has no effect: misspelled, or its feature is not configured`, with the name in
`var` and never the value. The setting it was meant for stays at its default. A variable of a
feature that is not turned on can be reported as well. After a change, read the start-up log for
that warning; a start without it means every `WARDEND_` variable was read. Only names are checked:
a wrong value of a name the server reads is still an error that stops it.

This list is collected from the code (`internal/config/config.go` and the settings
readers of the modules). Run `grep -rhoE 'WARDEND_[A-Z0-9_]+' internal cmd | sort -u`
to check it against the source.

## Value formats

| Type | Format |
| --- | --- |
| bool | `true`, `false`, `1` or `0` (case-insensitive). Anything else is an error. |
| int | Decimal integer inside the range given in the table. |
| size | Integer number of bytes. |
| duration | Go duration such as `90s`, `20m`, `2h`, `720h`. There is no `d` unit; use hours. |
| list | Comma-separated, empty entries ignored. |

An empty variable counts as unset, so the default applies.

### Secrets and `_FILE`

`WARDEND_ADMIN_TOKEN`, `WARDEND_SMTP_PASSWORD`, `WARDEND_HIBP_API_KEY`,
`WARDEND_SSO_CLIENT_SECRET`, `WARDEND_PUSH_INSTALLATION_KEY` and `WARDEND_DATABASE_URL` also accept a
`_FILE` variant (`WARDEND_ADMIN_TOKEN_FILE=/run/secrets/admin_token`) that names a file
holding the value; trailing newlines are removed. Setting both the plain variable and
its `_FILE` variant is an error. Prefer `_FILE` (Docker or Kubernetes secrets) so that
the value does not show up in `docker inspect` or the process environment. The Helm chart
does this for you: it mounts the keys listed in `secrets.keys` from an existing Secret and sets
the `_FILE` variables (see the chart README).

`WARDEND_RSA_KEY_FILE` and `WARDEND_CODE_KEY_FILE` are not such variants: there is no
`WARDEND_RSA_KEY` or `WARDEND_CODE_KEY` with the key in the environment, and the files are read
with their own checks ([Signing and code keys](#signing-and-code-keys)).

## Core

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_DOMAIN` | none, required | Public base URL clients use, for example `https://vault.example.com` or `https://example.com/vault`. Must be an absolute URL without credentials, query or fragment. `http` is accepted only for `localhost`, `*.localhost` and loopback addresses; anything else needs `https`. A path prefix is supported. Used for links in mail, origins and CSP. |
| `WARDEND_LISTEN_ADDR` | `127.0.0.1:8000` | `host:port` the HTTP server listens on. The container image sets `:8080`. The server speaks plain HTTP; put a TLS terminating proxy in front. |
| `WARDEND_DATA_DIR` | `data` | Directory for the SQLite database, the signing keys (unless `WARDEND_RSA_KEY_FILE` and `WARDEND_CODE_KEY_FILE` name them elsewhere), attachments, Send files and the icon cache. The container image sets `/data`. Must be writable by the server user. Needed with PostgreSQL too: only the database moves. |
| `WARDEND_RSA_KEY_FILE` | empty | File holding the JWT signing key, instead of `rsa_key.pem` in the data directory; see [Signing and code keys](#signing-and-code-keys). |
| `WARDEND_CODE_KEY_FILE` | empty | File holding the code key, instead of `code.key` in the data directory; see [Signing and code keys](#signing-and-code-keys). |
| `WARDEND_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. Logs are JSON on stderr. At `info` and above a request line names the route pattern (`GET /icons/{domain}/icon.png`), never the path, the query string or a body: icon domains, Send access ids, download tokens and e-mail addresses stay out of the log, and mail errors are masked. Security events (failed logins, failed token checks, rate-limit refusals) carry the user id when the account is known; the last two are limited to ten lines a minute each. `debug` adds the real path and the icon fetcher's domain; do not keep debug logs. |
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | empty | Proxy for outbound requests to fixed or operator-configured hosts: push relay, SSO provider, YubiKey validation, Duo (`*.duosecurity.com`) and Have I Been Pwned. Lower-case forms work too; loopback hosts are never proxied. Icon downloads never use a proxy, because their address checks must apply to the site itself. |
| `WARDEND_WEB_VAULT_ENABLED` | `true` | Serve the web vault. Set to `false` to run the API only. |
| `WARDEND_WEB_VAULT_DIR` | `web-vault` | Directory with the web vault files. The container image sets `/web-vault`. |
| `WARDEND_ALLOWED_IFRAME_ANCESTORS` | empty | Extra `frame-ancestors` sources for the web vault CSP and for `webauthn-connector.html`, the one connector page clients embed in an iframe, space separated. May not contain `;`, `,`, quotes or newlines. |
| `WARDEND_ALLOWED_CONNECT_SRC` | empty | Extra `connect-src` sources for the web vault CSP, same format. |
| `WARDEND_CLIENT_FEATURE_FLAGS` | empty | List of extra client feature flags to turn on in `/api/config`. Names are lowercase letters, digits and dashes. |
| `WARDEND_CLIENT_SUPPRESS_ONBOARDING` | `false` | Ask clients to hide onboarding prompts. |
| `WARDEND_FILL_ASSIST_RULES_URL` | `https://fillassist.bitwarden.com` | Autofill rules URL advertised to clients. Must be an `https` URL. |
| `WARDEND_HIBP_API_KEY` (and `_FILE`) | empty | API key for the "Have I Been Pwned" breach report in the web vault. The server then calls haveibeenpwned.com on behalf of the client. |

### Signing and code keys

The server has two keys of its own: `rsa_key.pem` signs access tokens and the links it mails or
hands out, and `code.key` protects short codes and encrypts SSO provider tokens. By default both
live in the data directory and are created at the first start, with mode `0600`. Nothing changes
for an installation that sets neither variable below.

`WARDEND_RSA_KEY_FILE` and `WARDEND_CODE_KEY_FILE` name files outside the data directory, for
example a Kubernetes Secret, a Docker secret (`/run/secrets/...`) or a file a secret store
writes. The files have the same contents as the ones in the data directory, so an existing pair
is copied without conversion: `rsa_key.pem` is an RSA private key of at least 2048 bits in PEM
(`PRIVATE KEY`, as wardend writes it, or `RSA PRIVATE KEY`), `code.key` is 32 bytes as 64 hex
digits on one line. To make a new pair: `openssl genpkey -algorithm RSA -pkeyopt
rsa_keygen_bits:2048 -out rsa_key.pem` and `openssl rand -hex 32 > code.key`.

When a variable is set, the server only reads that file:

- It never creates, rewrites or changes the mode of the file. A missing file refuses the start
  instead of generating a key; so does a file that does not parse, an RSA key below 2048 bits or
  a code key of the wrong length. The message names the variable and says which.
- Symbolic links are followed (a Kubernetes secret volume links each key through `..data`), and
  the file reached must be a regular file of at most 64 KiB.
- Its mode must give others no access and nobody but the owner write access: `0400`, `0440`,
  `0600` or `0640` are accepted, `0444` or `0644` are refused. Group read is allowed because a
  secret volume with an `fsGroup` makes its files `0440`, owned by root and that group, and the
  server reads them through the group. The owner, the directory and the file system are not
  checked: they belong to whatever mounts the secret, and the mount may be read-only. A Docker
  secret is `0444` unless its `mode` says otherwise; set `mode: 0400` (or `0440` with a group
  the server user is in).
- The data directory must still exist and be writable: it keeps the database (SQLite),
  attachments, Send files and caches.

The two variables are independent: one key can come from a file while the other stays in the data
directory. They must not name the same file.

The server records an identifier of each key in the database and signs every user out when a key
differs from the recorded one (see [differences.md](differences.md)). The identifier depends on
the key, not on where it was read from: the same key moved into a secret keeps every session, and
the start logs `server keys unchanged since the last start` with the source of each key. A
different key signs everyone out, exactly like a replaced file in the data directory.

While a variable is set and the data directory still holds `rsa_key.pem` or `code.key`, the
server warns at every start: that file is not used, never preferred, and should be deleted (a copy
of the key in use: `still in the data directory`; another key: `differs from the one named by`).
The server does not delete it itself.

**Moving an existing installation.** 1. Copy `rsa_key.pem` and `code.key` from the data
directory into the secret, unchanged. 2. Set both variables to where the secret puts the files.
3. Restart and check that the log says `server keys unchanged since the last start` and does not
say `every user was signed out`. 4. Delete the two files from the data directory (and keep in
mind that older backups of it still hold the keys). Back up the secret from then on: see
[backup.md](backup.md). The Helm chart does this with `serverKeys`; its README has the commands.

## Database

SQLite in the data directory is the default and needs no setting. A PostgreSQL URL in
`WARDEND_DATABASE_URL` selects PostgreSQL instead; the migrations run at startup either way.
PostgreSQL 15 or newer is supported, built with ICU (the official images, distribution packages
and CloudNativePG images are): the schema uses a case-insensitive ICU collation for email
addresses. The database user needs to create tables, indexes and a collation in its schema (the
owner of the database, as CloudNativePG's `app` user is, has all of that).

There is no tool to move an existing SQLite database to PostgreSQL. So that switching an existing
install does not silently come up as an empty vault, wardend refuses to start on PostgreSQL when
the data directory holds a SQLite database (`db.sqlite3`) with accounts and the PostgreSQL database
has none. The message offers two ways out: unset `WARDEND_DATABASE_URL` to keep using SQLite, or set
`WARDEND_DATABASE_IGNORE_SQLITE=true` to start with the empty PostgreSQL database, which copies
nothing: the SQLite database is not deleted, but it stays in the data directory, unused. To bring
the data over, export it from the clients and import it into the PostgreSQL instance.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_DATABASE_URL` (and `_FILE`) | empty (SQLite) | `postgres://` or `postgresql://` URL, for example `postgresql://wardend:password@db.example.com:5432/wardend`. Any other scheme (including MySQL) is refused at startup. Secret: never logged, and error messages do not repeat it. Other query parameters are passed to the server as session settings (for example `search_path=wardend` to use a schema other than `public`, or a different `lock_timeout`); `default_transaction_isolation` is refused (see below). |
| `WARDEND_DATABASE_MAX_OPEN_CONNS` | `10` | Maximum open PostgreSQL connections (2 to 1000). SQLite keeps its own fixed pool. |
| `WARDEND_DATABASE_MAX_IDLE_CONNS` | `5` | Idle PostgreSQL connections kept open (0 to 1000, at most `MAX_OPEN_CONNS`). |
| `WARDEND_DATABASE_CONN_MAX_LIFETIME` | `30m` | A PostgreSQL connection is closed and replaced after this long (`0s` keeps it). Lets connections move after a failover. |
| `WARDEND_DATABASE_STARTUP_TIMEOUT` | `2m` | How long startup waits for PostgreSQL to accept connections (a database that starts together with wardend, as on Kubernetes). Each failed attempt is logged with host, database and the reason, never the password, and retried with backoff up to 10s. Errors only a configuration change fixes end the wait at once: a wrong password or role, an unknown database, an invalid setting, a TLS certificate the server does not pass. `0s` tries once. |
| `WARDEND_DATABASE_IGNORE_SQLITE` | `false` | Start on an empty PostgreSQL database although the data directory holds a SQLite database with accounts (which then stays unused). Only for a deliberate fresh start. |

**TLS** follows `sslmode`, as in libpq, with a safer default: when neither the URL nor
`PGSSLMODE` sets one, wardend uses `verify-full` (TLS, the certificate must be signed by a trusted
CA and name the host in the URL), never libpq's `prefer`, which accepts any certificate and falls
back to plaintext. The weaker modes need to be named: `verify-ca` (trusted CA, any host name),
`require` (TLS, certificate not verified), `prefer`, `allow` and `disable` (no TLS). With any of
the last four wardend logs a warning at startup that names every host reached that way (with
several hosts in the URL, each one is checked), except hosts on the local machine. The check reads
the TLS settings the driver actually built, so a mode from `PGSSLMODE` or a service file counts
as well. A URL that gives a parameter twice (`?sslmode=verify-full&sslmode=disable`), or uses
the `ssl=true` alias, is refused: the driver would read it differently than it looks. The trusted
CAs are the system's, or the one `sslrootcert` (or `PGSSLROOTCERT`) names; `sslcert` and
`sslkey` (or `PGSSLCERT`, `PGSSLKEY`) give a client certificate. The Helm chart sets these for
CloudNativePG and for `postgres.external.tls`.

The driver also reads libpq's other environment variables and files when the URL leaves a value
out: `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGOPTIONS`, `PGSERVICE`,
`~/.pgpass` and service files. Keep them out of wardend's environment unless you mean them.

Connect to PostgreSQL directly, or through a pooler in session mode. A pooler in transaction mode
(PgBouncer's default for many setups) breaks the session settings below and the per-connection
statement cache.

Session settings wardend sets on every connection, unless the URL sets them:

| Setting | Value | Why |
| --- | --- | --- |
| `lock_timeout` | `10s` | A write waits at most this long for the writer lock (below), as SQLite's busy timeout. |
| `idle_in_transaction_session_timeout` | `60s` | A transaction whose client went away (a killed pod, a lost network) holds the writer lock, and with it every write. No wardend transaction is idle that long; the server ends such a session. |
| `statement_timeout` | `5min` | No request runs a statement that long; migrations lift it. |
| `tcp_keepalives_idle`, `_interval`, `_count`, `tcp_user_timeout` | `30`, `10`, `3`, `60s` | The server notices a vanished client within about a minute, not the operating system's two hours. wardend's own connections send keepalives on the same schedule. |
| `default_transaction_isolation` | `read committed` | Always; see below. |

Differences an operator notices on PostgreSQL:

- The admin panel cannot write a backup (it uses SQLite's `VACUUM INTO`); back up with `pg_dump`
  or your operator's backups, and back up the data directory too.
- One write transaction at a time, as with SQLite: every write takes a transaction-scoped
  advisory lock of the schema (`pg_advisory_xact_lock`), waiting at most `lock_timeout`.
  Transactions always run at READ COMMITTED, whatever the database, role or `PGOPTIONS` default
  is: under REPEATABLE READ or SERIALIZABLE the lock would not make a transaction see the writes
  committed before it got the lock. Reads do not wait for the lock. Writes of the server queue for
  it inside the process first, without a pool connection (again at most `lock_timeout`), so
  writers waiting behind a long transaction leave the other `MAX_OPEN_CONNS` connections to reads;
  only the writer next in line holds one.
- An import or a key rotation writes its items in multi-row statements (up to 200 items each), so
  the transaction makes a few dozen round trips for a thousand items instead of several thousand.
  Each round trip still adds to the time other writes wait: keep the database close to wardend.
- Still a single instance: rate limits, the websocket hub and admin sessions live in process
  memory, so a second replica would split them. PostgreSQL does not change that. A second instance
  is not refused, but it is detected (below).

**A second instance** on the same data directory or the same PostgreSQL database and schema is not
supported. Each server holds a lock on `wardend.lock` in its data directory and, on PostgreSQL, a
session-level advisory lock of its schema on one extra connection (outside
`WARDEND_DATABASE_MAX_OPEN_CONNS`). A server that cannot take them logs an error naming what is
shared and shows a warning under "Other instances" on the admin panel's diagnostics page; the
check repeats every minute, so the warning ends when the other instance stops. It does not refuse
to start: a replaced server can overlap its successor for a moment (the database ends a vanished
connection's session only after about a minute), and a server that will not start is worse than a
warning. Stop the other instance when you see it.
- Text the database cannot hold (a NUL character, invalid UTF-8) is refused with 400 in any
  JSON or form body, on SQLite too. In a header, path or query value it is refused with 400 on
  PostgreSQL only; SQLite stores it or finds nothing.

## Accounts and signups

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_SIGNUPS_ALLOWED` | `false` | Allow anyone to register. Off by default: create the first account with this on, then turn it off. Admin and organization invitations and the domain list below still apply. An emergency-access invitation lets an address register only when it was mailed (the invite link, or the mailed verification with `WARDEND_SIGNUPS_VERIFY`); without mail it does not, since any user can send one. An address that already has an invited placeholder account (an organization invitation) registers only through its invitation link or a mailed verification; an account created by an SSO login gets its master password after the SSO login, never through registration. |
| `WARDEND_SIGNUPS_VERIFY` | `false` | Require a verified email address before the account is created. Needs SMTP. |
| `WARDEND_SIGNUPS_DOMAINS_ALLOWED` | empty | List of email domains. When set, only these domains may register, even if signups are open. |
| `WARDEND_INVITATIONS_ALLOWED` | `true` | Let invitations open registration for addresses without an account. When off, an organization or emergency-access invitation of an address without an account is still recorded and answered like one of an existing account (the answer does not tell whether the address has an account), but no mail goes out to it and no invitation lets an address register: only the signup rules do. |
| `WARDEND_INVITATION_ORG_NAME` | `wardend` | Organization name shown in invitation mails when none applies. |
| `WARDEND_INVITATION_LIFETIME` | `120h` | How long an invitation token is valid (1h to 2160h). |
| `WARDEND_EMAIL_CHANGE_ALLOWED` | `true` | Allow users to change their email address. |
| `WARDEND_PASSWORD_HINTS_ALLOWED` | `true` | Allow master password hints. |
| `WARDEND_SHOW_PASSWORD_HINT` | `false` | Show the hint in the API response when mail is not configured. Off by default because it gives the hint to anyone who knows the email address. |
| `WARDEND_EMERGENCY_ACCESS_ALLOWED` | `true` | Enable emergency access. |
| `WARDEND_EMERGENCY_ACCESS_MIN_DELAY` | `24h` | Cooling-off after an emergency contact is confirmed, or changed to more access (View to Takeover, or a shorter wait time): during it a request cannot be approved by hand, is not approved automatically, and an approved grant cannot be used. Automatic approval comes at the later of the contact's wait time and the end of the cooling-off. Protects against a stolen access token setting up a takeover in seconds (official clients send no master password on these routes). `0` turns it off (upstream behaviour); at most `720h`. Independent of this setting, the grantor is mailed at every step toward access, and changing the master password or deauthorizing sessions cancels pending recoveries and undoes confirmations still in their cooling-off. |
| `WARDEND_EMAIL_TOKEN_LIFETIME` | `24h` | Validity of email verification, account deletion and email change codes (5m to 168h). |
| `WARDEND_REQUIRE_DEVICE_EMAIL` | `false` | Refuse the login from a new device when the new-device notice mail to the owner cannot be sent; a retry is again a new device. With `false` the notice is still mailed when SMTP is configured, but a failure is only logged. Needs SMTP. The mail is a notice, not a code the user must enter. |
| `WARDEND_CLIENT_KDF_ITERATIONS` | `600000` | PBKDF2 iterations for new accounts and the answer for unknown email addresses (100000 to 2000000, the most a client may choose: a larger value would refuse every registration and KDF change, so the server does not start with one). This value is also the floor: registration and a KDF change are refused below it (so 600000 by default; lowering the variable lowers the floor), and PBKDF2 above 2000000 is refused. Argon2id is accepted with 2 to 10 iterations, 15 to 1024 MiB of memory and parallelism 1 to 16. The admin users page marks accounts whose stored settings are below these limits. |
| `WARDEND_PASSWORD_ITERATIONS` | `600000` | Server-side PBKDF2 rounds applied on top of the client's master password hash (100000 to 10000000). |
| `WARDEND_ACCESS_TOKEN_LIFETIME` | `2h` | Access token lifetime (5m1s to 24h). |
| `WARDEND_REFRESH_TOKEN_LIFETIME` | `720h` | Refresh token lifetime (1h to 8760h). May not be shorter than the access token lifetime. |
| `WARDEND_MOBILE_REFRESH_TOKEN_LIFETIME` | `2160h` | Refresh token lifetime for mobile clients (1h to 8760h). |
| `WARDEND_REFRESH_CHAIN_LIFETIME` | `2160h` | Absolute lifetime of a login's refresh token chain (1h to 87600h; may not be shorter than the access token lifetime): however often a device refreshes, it logs in again after this. Each refresh rotates the token; the previous token is accepted for 60 seconds after a rotation, and presenting an older one ends the device's session (a copy of the token is in other hands): the device is removed, so its access tokens stop working at once too, and it logs in again as a new device. The user's other devices are not affected. |

### Key derivation and password hashing minimums

The defaults meet the values ASVS 5.0 (Appendix C) names for password hashing and key derivation.
Some minimums the server enforces are lower than those values, and two of them an operator can
lower further. Sessions, tokens and what each lifetime does are in
[security-model.md](security-model.md#sessions-and-token-lifetimes).

| What | Default | Lowest the server accepts | ASVS 5.0 Appendix C |
| --- | --- | --- | --- |
| PBKDF2 iterations of a user's master key, chosen by the client (`WARDEND_CLIENT_KDF_ITERATIONS`) | 600000 | 100000, by lowering the setting: the value is also the floor for registration and KDF changes. A client may not choose more than 2000000, so the server does not start with the setting above that. | 600000 (PBKDF2-HMAC-SHA-256) |
| Server-side PBKDF2 rounds over the client's hash (`WARDEND_PASSWORD_ITERATIONS`) | 600000 | 100000, by lowering the setting. A stored count is never lowered; a raised setting is applied to an account at its next login. | 600000 |
| Argon2id of a user's master key, chosen by the client (not configurable) | none, the client chooses | 2 iterations, 15 MiB, parallelism 1. At most 10 iterations, 1024 MiB, parallelism 16. | 2 iterations need 19 MiB, 3 or more need 12 MiB, 1 iteration needs 46 MiB: 2 iterations at 15 MiB is below it |
| Argon2id of the admin token (`WARDEND_ADMIN_TOKEN`; not configurable) | `wardend hash` writes 64 MiB, 3 iterations, parallelism 4 | 19 MiB, 1 iteration, parallelism 1; up to 1 GiB, 20 iterations and parallelism 255. Salt of 8 bytes, hash of 16 to 128 bytes. | 1 iteration needs 46 MiB: 1 iteration at 19 MiB is below it |
| PBKDF2 of a Send password (not configurable) | 100000 | 100000 | 600000 |

A lowered setting lowers the floor for new accounts and KDF changes only. Accounts whose stored
settings are below the current floor stay as they are; the admin users page marks them. The server
hashes the client's hash, not the password, so its own rounds add little against guessing the master
password: that depends on the client's KDF settings and the password.

## Organizations

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_ORG_CREATION_USERS` | `all` | Who may create organizations: `all`, `none`, or a list of email addresses. |
| `WARDEND_ORG_GROUPS_ENABLED` | `true` | Enable groups in organizations. |
| `WARDEND_ORG_CUSTOM_ROLES` | `false` | Enable custom roles with per-permission settings. |
| `WARDEND_ORG_EVENTS_ENABLED` | `true` | Record organization audit events. |
| `WARDEND_EVENTS_DAYS_RETAIN` | `365` | Days to keep audit events; `0` keeps them forever (maximum 36500). |
| `WARDEND_ORG_ATTACHMENT_LIMIT` | `0` | Total attachment bytes per organization; `0` is unlimited. |
| `WARDEND_ATTACHMENT_PENDING_TTL` | `24h` | How long an announced attachment may wait for its file (1h to 720h). After that a background job removes it, which frees its share of the storage limit. |

## Vault, sends and attachments

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_SENDS_ALLOWED` | `true` | Enable Sends. |
| `WARDEND_MAX_ATTACHMENT_SIZE` | `104857600` (100 MiB) | Largest single attachment, in bytes. |
| `WARDEND_MAX_SEND_FILE_SIZE` | `104857600` (100 MiB) | Largest single file Send, in bytes. |
| `WARDEND_USER_ATTACHMENT_LIMIT` | `0` | Total attachment bytes per user; `0` is unlimited. |
| `WARDEND_USER_SEND_LIMIT` | `0` | Total Send file bytes per user; `0` is unlimited. |
| `WARDEND_SEND_ACCESS_ATTEMPTS_PER_MINUTE` | `3` | Password or email-code attempts per Send and client address per minute, after the burst. One client's wrong guesses never block other addresses. |
| `WARDEND_SEND_ACCESS_ATTEMPTS_BURST` | `5` | Burst of password or email-code attempts per Send and client address. |
| `WARDEND_SEND_ACCESS_SEND_ATTEMPTS_PER_HOUR` | `300` | Password or email-code attempts per Send (per Send and address for codes) over all clients together, after a burst of 60. Bounds guessing from many addresses; keep it above what one address can spend (`PER_MINUTE` x 60) so a single client cannot exhaust it. |
| `WARDEND_INVITE_RATE_LIMIT_PER_HOUR` | `20` | Invitation mails one user may trigger per hour (organization and emergency access count separately); `0` disables the limit. |
| `WARDEND_MAX_JSON_BODY` | `4194304` (4 MiB) | Largest JSON or form request body, in bytes (65536 to 536870912). |
| `WARDEND_MAX_IMPORT_BODY` | `67108864` (64 MiB) | Largest body for import, share and key rotation requests (65536 to 1073741824). Raised to `WARDEND_MAX_JSON_BODY` if that is larger. |
| `WARDEND_TRASH_AUTO_DELETE_DAYS` | `0` | Permanently delete trashed items after this many days; `0` keeps them until the user empties the trash (maximum 36500). |

## Security, limits and proxies

Rate limits are token buckets per client IP (and per account for logins). `BURST` is
the number of requests allowed at once, `PER_MINUTE` the refill rate. Both range from
1 to 1000000. Behind a proxy, set `WARDEND_TRUSTED_PROXIES`, or every client looks like
the proxy and shares one bucket.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_TRUSTED_PROXIES` | empty | List of IPs or CIDR ranges of reverse proxies whose client IP header is believed. Empty means the TCP peer address is always the client address. Ranges wider than `/8` are refused. IPv4-mapped IPv6 ranges (`::ffff:10.0.0.0/104`) are read as the IPv4 range they mean. When a loopback or private address that is not listed sends the client IP header, the header is ignored and the server logs one warning: that is usually your own proxy missing from this list. |
| `WARDEND_CLIENT_IP_HEADER` | `X-Forwarded-For` | Header the trusted proxy sets. One of `X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`, `Fly-Client-IP`. |
| `WARDEND_RATELIMIT_LOGIN_PER_MINUTE` / `_BURST` | `10` / `10` | Password and token requests on `/identity/connect/token` per IP; also the budget of failed logins per (account, IP) pair, so failures from one address never lock the owner out elsewhere. |
| `WARDEND_RATELIMIT_LOGIN_ACCOUNT_PER_MINUTE` / `_BURST` | `300` / `300` | Failed logins per account from all addresses together: a backstop against distributed guessing. Logins from a device the account already knows are exempt from it. |
| `WARDEND_LOGIN_LOCKOUT_THRESHOLD` | `5` | Persistent throttle of master password checks before login (password grant, two-step recovery form, e-mail code request), counted in the database per login address and kept across restarts and instances: this many failures in a row start a waiting window (3 to 100). An address without an account is counted and answered in the same way. A check is counted before the password is compared; requests refused earlier (malformed, or by the limits above) are not counted. During a window every attempt is refused with 429 and `Retry-After`, the correct password too: if a correct password got in, the window would not slow down guessing. After the window the address gets this many attempts again; a correct password resets everything. A device that has logged in to the account before is counted separately, on its own row with the same limits: the address's window does not apply to it, and its failures open a window for that device only. During an address window a new device cannot log in with the password, even the right one; devices that logged in before keep working, and so do login with device, passkey login, the personal API key and refresh tokens, which are not counted. |
| `WARDEND_LOGIN_LOCKOUT_BASE` | `1m` | Length of the first window; every further window without a correct password in between doubles it (1s to 1h). |
| `WARDEND_LOGIN_LOCKOUT_MAX` | `1h` | Upper bound for the doubled window (1s to 24h, not shorter than `WARDEND_LOGIN_LOCKOUT_BASE`). There is no permanent lock, and someone who only knows an address can keep only new devices waiting, since they cannot name a device the account knows. The owner can wait for the window to end, or log in on a device that has logged in before, with a passkey, or through login with device. With the defaults, windows reach the cap after 35 failures, and an address gets at most 5 attempts an hour from then on. The owner is mailed when the first window since the last correct password starts, for the address or for one of their devices (subject to `WARDEND_MAIL_PER_RECIPIENT_PER_HOUR`). |
| `WARDEND_LOGIN_LOCKOUT_RESET` | `24h` | An address without a failure for this long, and whose last window ended this long ago, is forgotten, so its next window is of base length again (1h to 720h, not shorter than `WARDEND_LOGIN_LOCKOUT_MAX`). |
| `WARDEND_LOGIN_LOCKOUT_MAX_ENTRIES` | `100000` | Upper bound on stored addresses (1000 to 10000000); rows of known devices are bounded by the devices and removed with them, so they do not count here. Rows hold a keyed hash of the address, never the address. Over the bound a new address replaces the least recently tried one that never reached a window; addresses with a window history are kept, and if only those are left a new address is limited by the in-memory limits alone (logged as a warning). Invalid `WARDEND_LOGIN_LOCKOUT_*` values stop the server at startup. |
| `WARDEND_RATELIMIT_UNAUTH_PER_MINUTE` / `_BURST` | `30` / `20` | Unauthenticated endpoints: prelogin, registration, password hints and similar. |
| `WARDEND_RATELIMIT_ADMIN_PER_MINUTE` / `_BURST` | `3` / `3` | Admin panel login, per IP. All addresses together get ten times this, in two separate budgets: one for addresses that entered a wrong token in the last hour, one for all others, so failures from a few addresses do not lock the operator out. At most one token verification of each kind runs at a time (Argon2id needs the token's memory cost, 64 MiB by default, for each). |
| `WARDEND_RATELIMIT_TWOFACTOR_PER_MINUTE` / `_BURST` | `10` / `10` | Two-factor verification and code mails. |
| `WARDEND_MAIL_PER_RECIPIENT_PER_HOUR` | `3` | Mails of one kind that unauthenticated requests (registration verification, delete-account link, password hint, login throttle notice) may send to one address per hour (1 to 1000). Beyond it the request answers as usual but no mail goes out. The same number caps the notices of changed security settings per event and address (they do not count against `WARDEND_MAIL_UNAUTH_PER_HOUR`). |
| `WARDEND_MAIL_UNAUTH_PER_HOUR` | `300` | Such mails to all addresses together per hour (1 to 1000000). |
| `WARDEND_UNAUTH_HASH_CONCURRENCY` | `0` (number of CPUs, at least 2) | How many master password hashes requests without an access token run at once (password login, registration, two-factor recovery, `send-email-login`), 0 to 1024. A request that finds no free slot within 2 seconds gets 503 with `Retry-After`. Logged-in users confirming their password hash in a separate pool of the same size, so a flood of logins does not hold them up. |
| `WARDEND_RATELIMIT_MAX_KEYS` | `100000` | Upper bound on tracked keys per limiter (100 to 10000000). |
| `WARDEND_HTTP_READ_HEADER_TIMEOUT` | `10s` | Time allowed to read request headers (1s to 5m). |
| `WARDEND_HTTP_READ_TIMEOUT` | `10m` | Time allowed to read a whole request, including uploads (10s to 24h). |
| `WARDEND_HTTP_BODY_READ_TIMEOUT` | `30s` | Time allowed to read a JSON or form request body (1s to 1h). Streamed uploads (attachments, file sends) and routes that opt out keep `WARDEND_HTTP_READ_TIMEOUT`. Unauthenticated endpoints also accept at most 64 KiB (256 KiB for registration), whatever `WARDEND_MAX_JSON_BODY` says. |
| `WARDEND_HTTP_WRITE_PROGRESS_TIMEOUT` | `60s` | How long a response may make no progress because the client takes no data (5s to 1h). The deadline renews with every chunk written, so large downloads on slow links and websockets are not cut; only a client that stops reading is. |
| `WARDEND_HTTP_IDLE_TIMEOUT` | `2m` | Keep-alive idle timeout (1s to 1h). |
| `WARDEND_HTTP_MAX_HEADER_BYTES` | `65536` | Largest request header block (4096 to 1048576). |
| `WARDEND_HTTP_MAX_CONNECTIONS` | `16384` | Open client connections the server holds at once, websocket notification connections included; 0 means no cap, otherwise at least 64. Past it, 16 more connections are accepted for the health routes only (`/alive`, `/api/alive`, `/livez`, `/readyz`, `/api/version`, so the orchestrator's probes still get through; other routes get 503 with `Retry-After`) and are closed after one answer. Beyond those, a new connection gets 503 and is closed at once. Behind a reverse proxy the server sees the proxy's connections: one per websocket plus the proxy's pool of keep-alive connections, so keep the proxy's own limit on client connections (and on upstream connections, e.g. nginx `max_conns`) at or below this value, and keep `WARDEND_WS_MAX_CONNECTIONS` below it. |
| `WARDEND_HTTP_SHUTDOWN_TIMEOUT` | `10s` | At SIGTERM or SIGINT, time allowed for in-flight requests before their connections are closed (1s to 10m). Jobs and the websocket hub (up to 12s), the mail queue (up to 12s) and closing the database (up to 5s) follow with their own budgets; a container's stop grace period should cover the sum. A second signal exits at once with status 1. |

## Admin panel

The panel at `/admin` exists only when an admin token is set; otherwise every `/admin`
route answers 404. The panel lists and manages users (invite, disable, deauthorize, remove two-factor, delete)
and organizations, lists each organization's pending invitations with their links, shows
diagnostics, sends a test mail and, on SQLite, writes a database backup into the data
directory. It does not edit configuration.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_ADMIN_TOKEN` (and `_FILE`) | empty (panel disabled) | Argon2id PHC string, for example `$argon2id$v=19$m=...`. Plain-text tokens are refused. Create one with `echo 'a-long-password' \| wardend hash` (12 characters or more, no spaces: the command reads one word and refuses anything else). |
| `WARDEND_ADMIN_SESSION_LIFETIME` | `20m` | Admin session lifetime (1m to 24h). Sessions are kept in memory on the server: logging out ends the session even for a copied cookie, and a restart or a changed `WARDEND_ADMIN_TOKEN` ends all of them. |

## SMTP

Mail is enabled when both `WARDEND_SMTP_HOST` and `WARDEND_SMTP_FROM` are set; setting
only one is an error. Without mail, features that need it (signup verification,
device email, email two-factor, account recovery, invitations by mail) are unavailable.

With mail enabled the owner of an account is also told when a security setting of it
changes: master password or KDF, email address (mailed to the old address, which is not told
the new one), key rotation, two-step login turned on, off, or a method added or removed
(also by the server administrator), passkey added or removed, recovery code viewed, personal API
key viewed or rotated, sessions deauthorized. Each mail names the event, the time (UTC), the
client address and the device type, and what to do if it was not the owner; it carries no code,
token or link. There is no setting to turn them off. At most
`WARDEND_MAIL_PER_RECIPIENT_PER_HOUR` mails per event and address go out per hour, so a client
that repeats an action cannot flood a mailbox. A full queue or a failed delivery is only logged.
Emergency-access takeovers and account-recovery resets by an organization administrator already
send their own mails.

Organization invitations work without mail, but nobody is added to an organization without
accepting: the invited member stays Invited until they open their invitation link, log in (or
register) and accept. Hand the link over yourself. Server admins find it in the admin panel
(Organizations, Invitations); members who manage users get it from
`GET /api/organizations/{orgId}/users/{memberId}/invite-link`, which returns a `loginUrl` for an
address that has an account and a `signupUrl` for one that has not (the inviter is not told
which applies). The link is valid for `WARDEND_INVITATION_LIFETIME` and works only for the
invited account. An invited address without an account registers through the `signupUrl`:
registering it any other way is refused while the invitation is pending, so nobody who merely
knows the address can register it first. With mail enabled the link goes out by mail only and
the invite-link routes (organizations and emergency access) answer 400: the mailed token proves
control of the address, so the inviter must not hold it.

Emergency access works without mail the same way: an invited contact stays Invited, also when
the address has an account, until they open the invitation link, log in (or register) and
accept. The grantor gets the link from `GET /api/emergency-access/{id}/invite-link` (`url`, valid
for `WARDEND_INVITATION_LIFETIME`, one link whether or not the address has an account) and hands
it over. Without mail an emergency-access invitation does not let the address register while
signups are closed: any user can send one to any address. The invited person registers like
anyone else (open signups, the domain list, or an admin or organization invitation) and then
accepts with the link.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_SMTP_HOST` | empty | SMTP server host name. |
| `WARDEND_SMTP_FROM` | empty | Sender address. |
| `WARDEND_SMTP_FROM_NAME` | `wardend` | Sender display name. |
| `WARDEND_SMTP_SECURITY` | `starttls` | `starttls`, `force_tls` (implicit TLS) or `off`. `off` together with a password is refused unless the host is local. |
| `WARDEND_SMTP_PORT` | `587` for `starttls`, `465` for `force_tls`, `25` for `off` | Port (1 to 65535). |
| `WARDEND_SMTP_USERNAME` | empty | Login user. Username and password must be set together. |
| `WARDEND_SMTP_PASSWORD` (and `_FILE`) | empty | Login password. |
| `WARDEND_SMTP_HELLO_NAME` | host of `WARDEND_DOMAIN` | Name sent in EHLO. |
| `WARDEND_SMTP_TIMEOUT` | `15s` | Dial timeout (1s to 5m). A whole session may take twice as long. |
| `WARDEND_SMTP_QUEUE_SIZE` | `256` | Mails that may wait for delivery before sending fails (1 to 100000). |
| `WARDEND_SMTP_PRIORITY_QUEUE_SIZE` | `64` | Separate queue for security-critical mails (2FA and protected-action codes, send codes, new-device and lockout alerts, emergency access notices to the grantor), so bulk mails cannot crowd them out (1 to 100000). One extra SMTP session serves only this queue, and every worker takes from it first. |
| `WARDEND_SMTP_WORKERS` | `2` | Concurrent SMTP sessions (1 to 32). |
| `WARDEND_SMTP_DRAIN_TIMEOUT` | `10s` | Time allowed to flush the queue at shutdown (1s to 5m). |
| `WARDEND_SMTP_RETRY_ATTEMPTS` | `4` | Delivery attempts per mail, the first one included (1 to 10; 1 turns retries off). Only transient failures are retried: 4xx replies and network errors. 5xx replies, certificate errors and refusals to send credentials without TLS are final. Bounces are not handled. A retried mail keeps its lane (security-critical or bulk). |
| `WARDEND_SMTP_RETRY_BACKOFF` | `30s` | Wait after the first failed attempt (1s to 1h); doubles with every further attempt, up to 16 times this value. Mails waiting for a retry are dropped at shutdown. |
| `WARDEND_SMTP_RETRY_MAX_AGE` | `1h` | No attempt starts later than this after the mail was queued (1m to 24h). Mails that carry a code or link are also limited by its validity and never delivered after it ran out: email 2FA and protected-action codes by `WARDEND_EMAIL_2FA_EXPIRATION`, Send codes by 5 minutes, verification and email-change mails by `WARDEND_EMAIL_TOKEN_LIFETIME`, invitations by `WARDEND_INVITATION_LIFETIME`. |
| `WARDEND_SMTP_ACCEPT_INVALID_CERTS` | `false` | Skip certificate verification of the SMTP server. Mail and credentials can then be intercepted; the server logs a warning. Do not use outside tests. |

## Two-factor authentication

Authenticator apps (TOTP), email codes, WebAuthn security keys, Duo (Universal Prompt),
recovery codes and passkey login are available. YubiKey OTP is available once its API
credentials are set.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_EMAIL_2FA_ENABLED` | `true` when SMTP is configured, otherwise `false` | Offer email codes as a two-factor method. |
| `WARDEND_EMAIL_2FA_EXPIRATION` | `10m` | Validity of an emailed code (1m to 24h). |
| `WARDEND_EMAIL_2FA_ATTEMPTS` | `3` | Wrong guesses allowed per emailed code (1 to 10). |
| `WARDEND_EMAIL_2FA_TOKEN_SIZE` | `6` | Digits of an emailed code (6 to 20). |
| `WARDEND_DUO_IKEY` | empty | Client ID of a Duo "Web SDK" application, used by every user who picks "use the global keys". Users can always enter the keys of their own Duo application instead. Set all three `WARDEND_DUO_*` or none. |
| `WARDEND_DUO_SKEY` (and `_FILE`) | empty | Client secret of that application. Never shown to users. |
| `WARDEND_DUO_HOST` | empty | API hostname of that application, `api-XXXXXXXX.duosecurity.com` (an `https://` prefix is accepted, `http` is not). Per-user hosts must match the same pattern. Duo redirects users back to the web vault's `duo-redirect-connector.html`, so the web vault must be served. Only the Universal Prompt is supported, not the legacy iframe prompt. |
| `WARDEND_INCOMPLETE_2FA_TIME_LIMIT_MINUTES` | `3` | Minutes after which a login that stopped at the two-factor step triggers a warning mail; `0` disables it (maximum 1440). Needs email two-factor to be enabled. |
| `WARDEND_AUTHENTICATOR_DISABLE_TIME_DRIFT` | `false` | Accept only the current TOTP time step instead of one step before and after. Stricter, but fails with clocks that are off by more than a few seconds. |
| `WARDEND_2FA_REMEMBER_LIFETIME` | `720h` | How long "remember this device" skips the two-factor step (1h to 8760h). |
| `WARDEND_DISABLE_2FA_REMEMBER` | `false` | Never offer "remember this device". |
| `WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD` | `5` | Second-factor guesses (after a correct password) that lock two-step login for a user (3 to 1000). A guess is counted before it is compared, so parallel requests cannot exceed the threshold; a correct code resets the count. A recovery code is not counted and still works while locked. |
| `WARDEND_TWO_FACTOR_LOCKOUT_BASE` | `15m` | Length of the first lockout; every further lockout without a successful two-step login in between doubles it (1m to 720h). |
| `WARDEND_TWO_FACTOR_LOCKOUT_MAX` | `24h` | Upper bound for the doubled lockout (1m to 8760h). Must not be shorter than `WARDEND_TWO_FACTOR_LOCKOUT_BASE`. Invalid values stop the server at startup. |
| `WARDEND_YUBICO_CLIENT_ID` | empty (YubiKey OTP off) | Numeric client id of a YubiCloud API key (get one at `https://upgrade.yubico.com/getapikey/`). Set together with the secret key. |
| `WARDEND_YUBICO_SECRET_KEY` (and `_FILE`) | empty | The base64 secret of that API key. Requests and answers are signed with it; unsigned or mismatched answers are refused. |
| `WARDEND_YUBICO_SERVER` | `https://api.yubico.com/wsapi/2.0/verify` | Verify endpoint of a validation server speaking protocol 2.0, for a self-hosted one. `https` only; the certificate is verified, no proxy and no redirects are used. |

## Single sign-on (OpenID Connect)

Users log in at an OpenID Connect provider (authentik, Keycloak, Authelia, Entra ID, ...)
instead of with their master password. As in vaultwarden, the provider only authenticates:
the master password still decrypts the vault. A user's first SSO login creates the account
(or links an existing one, see below) and the client then asks the user to set a master
password. All official clients (web vault, browser extension, desktop, mobile, CLI) use
the "Use single sign-on" button; the organization identifier they ask for is ignored, there
is one provider per instance.

At the provider, create a confidential OAuth2/OpenID client:

- Redirect URI: `<WARDEND_DOMAIN>/identity/connect/oidc-signin`, for example
  `https://vault.example.com/identity/connect/oidc-signin` (exact match).
- ID tokens signed with an asymmetric key (RS256, PS256, ES256, EdDSA, ...).
- Scopes `openid email profile`, plus `offline_access` (or whatever your provider needs to
  issue refresh tokens) unless `WARDEND_SSO_AUTH_ONLY_NOT_SESSION` is on.
- The token endpoint must accept `client_secret_basic` or `client_secret_post`.
- The endpoints in the provider's discovery document (authorization, token, keys, userinfo)
  must be on the issuer's host and port, or on a host listed in
  `WARDEND_SSO_ENDPOINT_HOSTS`. Providers that serve everything from the issuer's host
  (authentik, Keycloak, Authelia) need nothing. Some do not: Google
  (`WARDEND_SSO_AUTHORITY=https://accounts.google.com`) needs
  `WARDEND_SSO_ENDPOINT_HOSTS=oauth2.googleapis.com,openidconnect.googleapis.com,www.googleapis.com`,
  and Microsoft Entra ID (`https://login.microsoftonline.com/<tenant id>/v2.0`) needs
  `WARDEND_SSO_ENDPOINT_HOSTS=graph.microsoft.com` for its userinfo endpoint. When an endpoint
  is elsewhere, SSO logins answer that the provider is unavailable and the log says which
  endpoint is on which host; check the provider's `/.well-known/openid-configuration` before
  adding a host.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_SSO_ENABLED` | `false` | Offer SSO login. Needs the three variables below; the server does not start without them. |
| `WARDEND_SSO_ONLY` | `false` | Refuse every other way in: password login, passkey login and login with device (they use the password grant), the personal API key (refused even when valid; the CLI logs in with `bw login --sso` instead), registration, and the refresh of sessions that started with a password or passkey. Existing passkeys stay listed, new ones cannot be created. Accounts not yet linked to an SSO identity can log in only through SSO, which needs them linked in the admin panel (**Link SSO**) or `WARDEND_SSO_SIGNUPS_MATCH_EMAIL=true` (see there). Refresh tokens end at their next use when the provider revokes the session or the identity is unlinked (an admin unlink ends every session at once), but an access token already issued, including one from an API key login before this was switched on, stays valid until it expires (`WARDEND_ACCESS_TOKEN_LIFETIME`). Needs `WARDEND_SSO_ENABLED`. |
| `WARDEND_SSO_AUTHORITY` | none | The provider's issuer URL, exactly as the provider announces it in its discovery document, including a trailing slash if it has one (authentik: `https://idp.example.com/application/o/<slug>/`). `https`; `http` only for localhost. Discovery is fetched from `<issuer without trailing slash>/.well-known/openid-configuration` and its `issuer` must match byte for byte. |
| `WARDEND_SSO_CLIENT_ID` | none | The client id at the provider. |
| `WARDEND_SSO_CLIENT_SECRET` (and `_FILE`) | none | The client secret. Never logged, never sent to clients. |
| `WARDEND_SSO_SCOPES` | `email profile` | Space separated scopes requested besides `openid` (always sent). Add `offline_access` for providers that need it to issue a refresh token, and any custom scope. |
| `WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS` | empty | Extra parameters for the authorization request, URL-encoded (`prompt=login&ui_locales=de`). Parameters wardend sets itself (`client_id`, `redirect_uri`, `response_type`, `response_mode`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `request`, `request_uri`) are refused. They are sent, not checked: a `max_age` or `acr_values` here is passed through but the ID token is not checked against it (a warning at startup says so); use `WARDEND_SSO_MAX_AGE` and `WARDEND_SSO_ACR_VALUES` instead. Setting the same parameter in both places stops the server at startup. |
| `WARDEND_SSO_MAX_AGE` | unset | The longest time since the user last authenticated at the provider, as a duration in whole seconds (`15m`, `12h`, up to `8784h`; `0s` asks for a fresh authentication at every login). Sent as `max_age`, and the ID token must carry `auth_time` no older than this, with the one minute of clock skew allowed for the token's other times. A provider that leaves `auth_time` out fails every login (logged as `sso login failed: id token` with the reason; the client sees the generic SSO error). It bounds the login, not the session: the provider session check at refresh (`WARDEND_SSO_AUTH_ONLY_NOT_SESSION`) does not look at it, so a session lasts as long as the provider and wardend refresh tokens allow. |
| `WARDEND_SSO_ACR_VALUES` | empty | Authentication context classes the login must reach, separated by spaces or commas (`phr phrh`, `urn:example:mfa`; the values are the provider's). Sent as `acr_values`, and the ID token's `acr` must be one of them. A provider that leaves `acr` out, or answers with another class (OpenID Connect lets it ignore the request), fails the login, logged as above. |
| `WARDEND_SSO_PKCE` | `true` | Use PKCE (S256) towards the provider. Turn off only for a provider that rejects it. Clients always use PKCE towards wardend. |
| `WARDEND_SSO_SIGNUPS_ALLOWED` | `true` | Whether a first SSO login of an unknown email creates an account. Independent of `WARDEND_SIGNUPS_ALLOWED`; `WARDEND_SIGNUPS_DOMAINS_ALLOWED`, when set, decides instead. Invited addresses (organization or admin invitations) may always sign up; an emergency-access invitation does not count here (any user can send one to any address). |
| `WARDEND_SSO_SIGNUPS_MATCH_EMAIL` | `false` | Whether a first SSO login may link to an existing account with the same email. Off: such a login is refused and the account keeps working with its password, except under `WARDEND_SSO_ONLY`, where the password is refused too and the account cannot log in at all until it is linked (logged as a warning at startup). To move existing accounts to SSO without it, link each account in the admin panel: **Link SSO** on the users page takes the provider's subject (`sub`) of the user's identity; or turn this on until they have logged in through SSO once. On: the provider must say `email_verified: true`. An account already linked to another identity is never relinked. vaultwarden's default is `true`. |
| `WARDEND_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION` | `false` | Accept identities whose provider sends no `email_verified` claim (for creating and for linking accounts). `email_verified: false` is always refused. |
| `WARDEND_SSO_AUDIENCE_TRUSTED` | empty | Regular expression for additional audiences an ID token may carry besides the client id. It must match the whole audience (wardend anchors it, vaultwarden does not). |
| `WARDEND_SSO_MASTER_PASSWORD_POLICY` | empty | Master password policy for SSO users without an organization policy, as JSON: `{"minComplexity":3,"minLength":12,"requireLower":true,"requireUpper":true,"requireNumbers":true,"requireSpecial":true,"enforceOnLogin":false}` (any subset; unknown keys are refused). The clients enforce it when the password is set. |
| `WARDEND_SSO_AUTH_ONLY_NOT_SESSION` | `false` | Off: the wardend session follows the provider session. At every refresh of the wardend login (by default every `WARDEND_ACCESS_TOKEN_LIFETIME`) wardend refreshes the provider token, or without a refresh token checks the access token at the userinfo endpoint until it expires; a provider that ended the session ends the wardend session too. If the provider is unreachable the client is told to retry, the session is kept. On: the provider is used only for the login itself. |
| `WARDEND_SSO_CLIENT_CACHE_EXPIRATION` | `10m` | How long the discovery document and the signing keys are cached (1m to 24h). An unknown key id triggers one early refetch, at most every 30 seconds. vaultwarden's `0` (no cache) does not exist. |
| `WARDEND_SSO_ENDPOINT_HOSTS` | empty | Comma separated hosts, besides the issuer's, on which the discovery document may place the authorization, token, keys (`jwks_uri`) and userinfo endpoints: `host` (port 443) or `host:port`, no scheme, path or wildcard. An endpoint anywhere else, or on the issuer's host but another port, makes discovery fail, so the client secret, the provider's tokens and the keys that decide which ID tokens are believed only come from hosts you named. See the provider notes above for Google and Entra ID. The end-session endpoint is not used. |
| `WARDEND_SSO_ID_TOKEN_HMAC` | `false` | Accept ID tokens signed with HMAC (HS256/384/512) using the client secret, when the provider announces them. Off by default: such a token can be forged by anyone who knows the client secret. |

Provider tokens (refresh and access tokens) are stored encrypted with a key derived from the
server's code key, bound to the device and user; they are never logged. ID tokens are not
stored.

Requests to the provider go through their own HTTP client: TLS always verified, the proxy from
`HTTPS_PROXY`, 10 second timeout, 1 MiB answers at most, no redirects. Private and loopback
addresses are allowed (the provider usually runs next to wardend); this client is never used for
user-supplied hosts.

### Mapping from vaultwarden

| vaultwarden | wardend |
| --- | --- |
| `SSO_ENABLED` | `WARDEND_SSO_ENABLED` |
| `SSO_ONLY` | `WARDEND_SSO_ONLY` |
| `SSO_SIGNUPS_MATCH_EMAIL` | `WARDEND_SSO_SIGNUPS_MATCH_EMAIL` (default `false`, vaultwarden `true`) |
| `SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION` | `WARDEND_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION` |
| `SSO_AUTHORITY` | `WARDEND_SSO_AUTHORITY` |
| `SSO_SCOPES` | `WARDEND_SSO_SCOPES` |
| `SSO_AUTHORIZE_EXTRA_PARAMS` | `WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS` |
| `SSO_PKCE` | `WARDEND_SSO_PKCE` |
| `SSO_AUDIENCE_TRUSTED` | `WARDEND_SSO_AUDIENCE_TRUSTED` (anchored) |
| `SSO_CLIENT_ID` | `WARDEND_SSO_CLIENT_ID` |
| `SSO_CLIENT_SECRET` | `WARDEND_SSO_CLIENT_SECRET` (and `_FILE`) |
| `SSO_MASTER_PASSWORD_POLICY` | `WARDEND_SSO_MASTER_PASSWORD_POLICY` |
| `SSO_AUTH_ONLY_NOT_SESSION` | `WARDEND_SSO_AUTH_ONLY_NOT_SESSION` |
| `SSO_CLIENT_CACHE_EXPIRATION` | `WARDEND_SSO_CLIENT_CACHE_EXPIRATION` (a duration, never `0`) |
| `SSO_SIGNUPS_ALLOWED` (vaultwarden's `is_sso_signup_allowed`) | `WARDEND_SSO_SIGNUPS_ALLOWED` |
| none | `WARDEND_SSO_ID_TOKEN_HMAC` (vaultwarden accepts what its OIDC library accepts) |

Left out:

- `SSO_DEBUG_TOKENS`: would log provider tokens; wardend never logs tokens.
- `SSO_CALLBACK_PATH`: the callback is always `<WARDEND_DOMAIN>/identity/connect/oidc-signin`.
- `SSO_FRONTEND`, `SSO_TRUSTED_DEVICE_ENCRYPTION` and Key Connector: trusted-device
  encryption without a master password is not implemented.
- `PURGE_INCOMPLETE_SSO_AUTH` (a cron schedule): pending logins expire after 10 minutes and are
  deleted every 5 minutes.

## Icons

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_ICON_SERVICE` | `internal` | `internal` fetches site icons through the server and caches them; `none` disables icons. |
| `WARDEND_ICON_REDIRECT_URL` | empty | Redirect clients to an external icon service instead of fetching: a preset (`bitwarden`, `duckduckgo`, `google`) or an `https` URL with `{}` exactly once for the domain. Ignored when the service is `none`. The clients then contact that service directly. |
| `WARDEND_ICON_REDIRECT_CODE` | `302` | HTTP status for the redirect: 301, 302, 307 or 308. |
| `WARDEND_ICON_CACHE_TTL` | `720h` | How long a fetched icon is cached (0 to 8760h). |
| `WARDEND_ICON_CACHE_NEGTTL` | `72h` | How long a failed lookup is cached (0 to 8760h). Each registrable domain may hold 16 such entries at a time; further sub-domains of it are answered "no icon" without a lookup and with a 5-minute private `Cache-Control`, and the domain itself and its `www.` name are never refused for that reason. |
| `WARDEND_ICON_FETCH_TIMEOUT` | `10s` | Timeout for fetching one icon (1s to 1m); values above 8s are capped at 8s. |
| `WARDEND_ICON_MAX_CONCURRENT` | `8` | Concurrent icon fetches (1 to 256). |
| `WARDEND_ICON_MAX_CONCURRENT_PER_IP` | `2` | Concurrent icon fetches one client address may hold. |
| `WARDEND_ICON_CACHE_MAX_BYTES` | `268435456` | Total size budget of the icon cache (minimum 1 MiB); oldest entries are evicted first. |
| `WARDEND_ICON_CACHE_MAX_ENTRIES` | `20000` | Maximum number of cached icons. |
| `WARDEND_ICON_CACHE_MAX_PER_DOMAIN` | `64` | Maximum number of cached icons per registrable domain (`example.com` for `a.b.example.com`, by the public suffix list). Past it the oldest icons of that domain are evicted, the domain itself and its `www.` name last, so the sub-domains of one zone cannot push other sites out of the cache. |
| `WARDEND_ICON_DENY_REGEX` | empty | Regular expression; hosts that match are never contacted. It is checked against the requested domain, against every redirect hop and against every icon URL a page links to, at the same place as the private-address check, so an allowed domain cannot lead the server to a denied host. There is no allow list; a match anywhere ends that lookup with "no icon". |

## WebSocket notifications

Clients use `/notifications/hub` (and `/notifications/anonymous-hub` for login with
device) to get live sync updates. A reverse proxy must pass WebSocket upgrades on
these paths.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_WEBSOCKET_ENABLED` | `true` | Enable the notification hub. Clients fall back to polling when off. |
| `WARDEND_WS_MAX_CONNECTIONS` | `10000` | Total connections (1 to 1000000). |
| `WARDEND_WS_MAX_CONNECTIONS_PER_USER` | `20` | Connections per user (1 to 1000). |
| `WARDEND_WS_MAX_ANONYMOUS` | 10% of `WARDEND_WS_MAX_CONNECTIONS` | Unauthenticated connections in total (1 to `WARDEND_WS_MAX_CONNECTIONS`), so devices waiting for a login approval cannot take the slots of logged-in users. Such a connection is accepted only for a pending, unexpired login-with-device request. |
| `WARDEND_WS_MAX_ANONYMOUS_PER_IP` | `25` | Unauthenticated connections per client IP (1 to 1000). |
| `WARDEND_WS_SEND_QUEUE` | `64` | Queued frames per connection before a slow client is dropped (1 to 10000). |
| `WARDEND_WS_REVALIDATE_INTERVAL` | `2m` | How often a connection's access token is rechecked (1s to 1h). |

## Mobile push relay

The official mobile apps get push sync only through Bitwarden's push relay. Get an
installation id and key at <https://bitwarden.com/host> (choose your data region), then set
the id and key; push is off until both are set.

Privacy: the relay receives each mobile device's push token, user ids, device ids and event
metadata (event type, object id, revision date). Vault data (item contents, folder names,
Send contents) is never sent. The server contacts only the two hosts below, over https with
certificate verification, and follows no redirects.

| Variable | Default | Meaning |
| --- | --- | --- |
| `WARDEND_PUSH_INSTALLATION_ID` | empty | Installation id (a UUID). |
| `WARDEND_PUSH_INSTALLATION_KEY` | empty | Installation key. Secret; also accepts `_FILE`. Never logged. |
| `WARDEND_PUSH_ENABLED` | on when id and key are set | `false` switches push off while keeping the credentials; `true` demands id and key. |
| `WARDEND_PUSH_RELAY_URI` | `https://push.bitwarden.com` | Relay. EU region: `https://api.bitwarden.eu`. |
| `WARDEND_PUSH_IDENTITY_URI` | `https://identity.bitwarden.com` | Identity server that issues the relay token. EU region: `https://identity.bitwarden.eu`. |

Startup fails if only one of id and key is set, if the id is not a UUID, or if a URI is not a
plain https URL (no credentials, query or fragment). Delivery is best effort and never
slows or fails a request: events are queued (1024, four workers), dropped with a rate-limited
warning when the queue is full, retried a few times with backoff on network errors and 5xx
answers, and drained on shutdown. Mobile apps register their push token with
`PUT /api/devices/identifier/{id}/token`; devices that already have a token re-register at
login. Organization ciphers are not pushed (as in vaultwarden).
