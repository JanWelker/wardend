# Upgrading

## Versions

wardend uses plain semantic versions (`0.1.0`), and releases are computed from the commit messages
(git-cliff reads them; the rules are in [CLAUDE.md](../CLAUDE.md#git-and-releases)). While the
version is below 1.0:

- A change that breaks something for operators or users raises the **minor** number (0.1.x to
  0.2.0). A minor release is the signal to read the release notes before upgrading.
- A new feature raises only the **patch** number. So 0.1.1 can contain features, but is not
  meant to break anything.
- Fixes and all other changes are patch releases too.

Whether a change counts as breaking is decided by the commit author (a `!` after the type, or a
`BREAKING CHANGE` footer). The rule is only as good as that discipline; this is a one-person
project, so read the notes of every release anyway.

## Where breaking changes are announced

In the release notes of the release, on the
[releases page](https://github.com/JanWelker/wardend/releases). They are generated from the
commit messages; a breaking change carries the marker **breaking** in its line. There is no
separate `CHANGELOG.md` and no invented history: the release notes are the one place, so that
nothing has to be kept in sync by hand. The chart is released together with the image under the
same version.

## How to upgrade

1. Read the release notes of every release between yours and the new one.
2. Back up ([backup.md](backup.md)): the database and the data directory. This is not optional:
   see "Downgrading" below.
3. Pin the new version. Use a full version tag (`ghcr.io/janwelker/wardend:<version>`) or, better, a
   digest, and verify it ([verifying.md](verifying.md)). Do not follow `latest`. Do not follow the
   short tag `0` either: it moves on to every 0.x release, breaking ones included.
4. Replace the container (`docker pull`, then `docker rm -f` and `docker run` again, or
   `docker compose pull && docker compose up -d`) or run `helm upgrade` with the new chart
   version. The server applies the pending database migrations when it starts, each in its own
   transaction. The chart replaces the pod instead of rolling, so there is a short outage
   ([chart README](../charts/wardend/README.md)).
5. Check `/alive`, log in, and look at the log for warnings.

A chart-only change is released with the next change to the server itself, not alone.

## Downgrading

Do not. There are no down migrations. An older server that finds a database a newer one has
migrated refuses to start and names the schema version it found; it does not touch the database.
To go back, stop the server and restore the backup you made before the upgrade (database and data
directory together), then start the older version.

This includes `helm rollback` and pinning an older image tag after a failed upgrade: neither
changes the database, so the older server refuses to start. Versions up to 0.1.1 do not have
this check: they start on the newer schema without a message and ignore what a newer release
added. With the Helm chart, restore the volume and the database from the backup, then run
`helm upgrade --version <older version>`.

### Encrypted two-step login secrets

From the release that encrypts authenticator (TOTP) secrets and per-user Duo keys with `code.key`,
the first start encrypts the existing ones, in one transaction after the migrations, and logs how
many. From then on the database and `code.key` belong together: restore both from the same
backup ([backup.md](backup.md)).

This change has no schema migration, so an earlier version does not refuse such a database (its
check only catches a newer schema version). It does not read the encrypted values as clear ones
either: an authenticator login fails with a server error and Duo with per-user keys is not offered,
in both cases without skipping the second factor; the recovery code and the other methods still
work. Restore the backup from before the upgrade, or start the newer version again.

## Cookie names

With an `https://` `WARDEND_DOMAIN` the admin panel's session and login cookies and the cookie of a
pending SSO login are set and read under a `__Secure-` name prefix (`__Secure-wardend_admin`,
`__Secure-wardend_admin_login`, `__Secure-WARDEND_SSO_PENDING`). The old names are no longer
read, so after the upgrade:

- every admin panel session ends and the operator logs in once more;
- an SSO login that was started but not finished before the upgrade fails at the callback, and the
  user starts it again.

The old cookies are cleared at the next login or logout. Vault sessions use tokens, not cookies,
and are not affected. With an `http://` `WARDEND_DOMAIN` (local development) the names do not
change.

## Settings that changed

When a release adds, renames or changes the default of a `WARDEND_*` variable, it is described in
[configuration.md](configuration.md) and, if it can break an existing installation, in the release
notes. The server of release 0.1.0 does not report a misspelled or removed variable name; from
0.1.1 on it logs a warning for each (see [configuration.md](configuration.md)). It still starts, so
after an upgrade read the start-up log and compare your settings with the reference.

Changes worth checking after an upgrade:

- `WARDEND_INVITATIONS_ALLOWED=false` now also covers organization invitations: an invitation of
  an address without an account is recorded but mails nothing, and no organization invitation,
  also one sent before the upgrade, lets an address register while the setting is off. Pending
  invitees of such addresses register under the signup rules, or after you turn the setting on.
- `WARDEND_HTTP_MAX_CONNECTIONS` (default 16384) caps open connections. An installation that
  holds more WebSocket clients than that raises it.
- `WARDEND_CLIENT_KDF_ITERATIONS` above 2000000 (the most a client may choose) is refused at
  start-up, since such a value would refuse every registration and KDF change. Lower it before
  upgrading if you set it that high.

### SSO providers with endpoints on other hosts

The provider's endpoints from its discovery document (authorization, token, keys, userinfo) must
be on the issuer's host and port, or on a host listed in `WARDEND_SSO_ENDPOINT_HOSTS`. Releases
before this check used any host the document named. Providers that serve everything from the
issuer's host need nothing. Google and Microsoft Entra ID do not: set the variable before
upgrading (values in [configuration.md](configuration.md#single-sign-on-openid-connect)), or SSO
logins answer that the provider is unavailable and the log names the endpoint and its host.
Existing sessions are kept while discovery fails (their refresh answers "try again later").

### SSO `max_age` and `acr_values`

An installation that passes `max_age` or `acr_values` in `WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS`
keeps working as before (the parameters are sent, the ID token is not checked against them) and
now gets a warning at startup. To have them enforced, move them to `WARDEND_SSO_MAX_AGE` (as a
duration: `max_age=3600` becomes `1h`) and `WARDEND_SSO_ACR_VALUES`, and remove them from the
extra parameters: the server refuses to start with the same parameter in both. Check first that
the provider returns `auth_time` and `acr` in its ID tokens, or every SSO login fails.

## Notable behaviour changes

- **Second instance detected.** The server keeps `wardend.lock` in the data directory and, on
  PostgreSQL, one extra database connection that holds an advisory lock. Running two servers on
  the same data directory or database was never supported; it is now logged as an error and shown
  on the admin diagnostics page ([configuration.md](configuration.md#database)). Nothing is refused.
- **Uploads wait in `tmp/`.** An attachment or Send file is moved to its place only after its
  upload is recorded in the database; left-overs in `tmp/` older than 25 hours are removed by an
  hourly job.
- **Unused SQLite database next to PostgreSQL.** The start-up check of an unused `db.sqlite3` no
  longer creates `db.sqlite3-wal` and `db.sqlite3-shm` when they are not there. Files that are
  there belong to that database (the `-wal` file can hold its last commits): keep them with it.
- **Persistent login throttle** (migration 0008). Failed master password logins are now counted
  in the database per address: after 5 failures in a row, password logins for that address wait
  for a window of 1 minute, doubling up to 1 hour, and the owner gets one mail. During a window the
  correct password is refused too (429 with `Retry-After`). Users who mistype often may notice;
  devices that logged in before have their own count and are not held by a window someone else causes on the address; sessions, login with device and passkey login are not affected. Tune or loosen it with
  `WARDEND_LOGIN_LOCKOUT_*` ([configuration.md](configuration.md#security-limits-and-proxies)).
- **Pending codes and login requests end once.** Short-lived codes (mailed two-step and login codes,
  protected-action codes, Send codes, email-change codes) are stored as keyed hashes under
  `code.key`, and an approved login-with-device request is tied to the security stamp it was
  approved under (migration 0900; rows from before it never match). Upgrading an installation that
  holds such rows from an older build, or starting with a different `code.key`
  ([backup.md](backup.md)), makes them unusable: the user asks for a new code or starts the login
  with device again. Nothing else is lost, and each is valid for minutes only.
