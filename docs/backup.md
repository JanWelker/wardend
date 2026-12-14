# Backup and restore

A password manager you cannot restore is worse than none. Read this page before you put real
data into wardend, and try a restore once.

wardend keeps its state in two places: the database (SQLite file or PostgreSQL) and the data
directory (`WARDEND_DATA_DIR`, `/data` in the container). With PostgreSQL the data directory is
still needed: only the database moves. A backup has to cover both, taken at about the same time.

A client export of the vault is a useful extra copy, but it does not replace a backup of the
server: it carries less (see [migrating.md](migrating.md)) and it is readable by anyone if you
export it unencrypted. Keep exports offline and delete the unencrypted ones.

## What is in the data directory

These are the entries a first start creates, with what losing each one costs.

| Entry | What it is | If you lose it |
| --- | --- | --- |
| `db.sqlite3` (with `-wal` and `-shm` while the server runs) | The SQLite database. Not used with PostgreSQL. | Everything in it: accounts, vault items, organizations, settings. This is the vault. |
| `rsa_key.pem` | Key that signs access tokens and the links the server mails or hands out (invitations, verification, account deletion, downloads, admin session). Mode `0600`: the server sets a group- or world-readable file of its own back to `0600` with a warning, and refuses to start when it cannot. | A new key is created at the next start, and every user is signed out: all sessions, links signed with the old key and remembered two-step login devices end, and everyone logs in again with their master password. |
| `code.key` | Secret that protects short codes (mailed e-mail codes, Send codes) and encrypts the tokens the identity provider gave for SSO sessions, the users' authenticator (TOTP) secrets and their own Duo keys. Mode `0600`, handled like `rsa_key.pem`. | A new one is created at the next start, and every user is signed out as for `rsa_key.pem`. Pending codes stop working; SSO users log in again through the provider. Authenticator apps and per-user Duo keys stop working: the method stays on, the users log in with their recovery code or another method and set it up again, or an administrator removes their two-step login ([security-model.md](security-model.md#when-codekey-is-replaced)). A restored database needs the `code.key` of the same backup. |
| `attachments/` | Encrypted attachment files, by item. | The files. The items stay, their attachments cannot be downloaded. |
| `sends/` | Encrypted file Send files. | The same for file Sends. |
| `icon_cache/` | Site icons fetched by the server. | Nothing: they are fetched again. |
| `tmp/` | Uploads in progress: a received file waits here until its upload is recorded in the database, then moves to `attachments/` or `sends/`. Files nobody changed for 25 hours are left-overs of a crash and are removed by an hourly job. | Nothing. |
| `wardend.lock` | Lock held by the running server, to notice a second instance on the same data directory. | Nothing. |
| `removals/` | Markers for files whose database rows were deleted and that are being removed. | Files of deleted items may stay on disk until you remove them. |
| `backups/` | Database copies made by the admin panel button (SQLite only). | The copies. It lies inside the data directory, so it is lost with the volume: copy it elsewhere. |

With `WARDEND_RSA_KEY_FILE` and `WARDEND_CODE_KEY_FILE` (the Helm chart's `serverKeys`) the two
keys are not in the data directory: they live in your secret (a Kubernetes Secret, a Docker
secret, a secret store) and **the secret must be backed up in place of the files**, with the same
care. A restore then needs the secret and the database from the same time; a restore with other
keys signs every user out, as a lost key file does. The data directory backup then holds no keys
([configuration.md](configuration.md#signing-and-code-keys)). For a Kubernetes Secret,
`kubectl -n wardend get secret wardend-keys -o yaml` prints it (base64, not encrypted: encrypt
the copy); with an external secret store, back up the store.

The private keys (`rsa_key.pem`, `code.key`) are secrets. Whoever can read them can forge tokens
for every user or read stored provider tokens, so the backup is as sensitive as the server.
Encrypt it and keep it away from the server. If a backup or the data directory leaks, replace the
keys as [security-model.md](security-model.md#if-someone-reads-the-data-directory-or-a-backup)
describes. The vault items themselves are encrypted by the
users' keys and are not readable from a backup without the users' master passwords, but a copy of
the database still shows e-mail addresses, organization structure and other metadata.

## SQLite

The database runs in WAL mode, so copying `db.sqlite3` alone while the server runs can give a
file that is missing recent writes or is inconsistent. Use one of these instead.

**Stop the server, then copy the whole data directory.** This is the simplest consistent backup:

```sh
docker stop wardend
umask 077
docker run --rm -v wardend-data:/data:ro alpine tar cz -C /data . \
  | age -r age1yourpublickey... > wardend-$(date +%Y%m%d).tar.gz.age
docker start wardend
```

The archive holds the signing keys and the database, so it is written encrypted (here with
[age](https://age-encryption.org/); `gpg --encrypt` or `openssl enc` work as well) and with mode
`0600`: `umask 077` makes the file private, and the archive never touches the disk unencrypted.
Without an encryption step, run `chmod 600` on the file at once and encrypt it before it leaves
the host.

(Checked against the `Dockerfile`'s `VOLUME /data`; not run, there is no container runtime on the
machine where this page was written.)

**While the server runs.** Make a consistent copy of the database with SQLite's own tools, then
copy the files:

- In the admin panel, **Diagnostics**, the database backup button writes a consistent copy into
  `backups/` of the data directory (it uses SQLite's `VACUUM INTO`). The admin panel exists only
  when `WARDEND_ADMIN_TOKEN` is set ([README](../README.md#admin-token)). This copy lives on
  the same volume as the database: it is a consistent starting point, not an off-volume backup,
  and it is lost with the volume. Copy it out (and encrypt it) as below.
- Or, with the `sqlite3` command line tool on the host: `sqlite3 /path/to/db.sqlite3 ".backup '/backup/db.sqlite3'"`.

Copy the database copy first, then `rsa_key.pem`, `code.key` (or the secret that holds them),
`attachments/` and `sends/`. With
that order a file added in between is an extra file in the backup, which is harmless; the other
order can leave a database that points to a file the backup does not have.

## PostgreSQL

Back up the database with `pg_dump` (or your operator's backups), and the data directory as
above. Take both at about the same time.

```sh
umask 077
PGPASSFILE=$HOME/.pgpass pg_dump --format=custom \
  "postgresql://wardend@db.example.com/wardend?sslmode=verify-full" \
  | age -r age1yourpublickey... > wardend-$(date +%Y%m%d).dump.age
```

Do not put the password in the connection URL: it is visible to every user of the host in the
process list. Keep it in a password file (`~/.pgpass`, mode `0600`, one line
`db.example.com:5432:wardend:wardend:the-password`) or in `PGPASSWORD` read from a file, and name
only the host, user and database on the command line. The dump holds the whole database, so it is
encrypted and private like the data directory archive.

`pg_dump` and `pg_restore` of your PostgreSQL version are needed. The command was not run. The
admin panel's backup button does not work with PostgreSQL; it says so and points to `pg_dump`. The
data directory holds no database then, so it can be copied while the server runs, with the same
caveat about files added meanwhile. With the Helm chart and CloudNativePG, the operator's backups
cover the database only: see the [chart README](../charts/wardend/README.md) for how the volume of the
data directory is kept and restored.

## Restore

1. Stop the server.
2. Put the data directory back (empty target directory, same owner as the server user; the image
   runs as user 65532). With SQLite this includes `db.sqlite3`. A restored SQLite file from the
   admin panel or `.backup` is named differently; rename it to `db.sqlite3` and make sure no old
   `db.sqlite3-wal` or `db.sqlite3-shm` remains next to it.
3. With PostgreSQL, restore into an empty database: `pg_restore --no-owner --dbname "$DATABASE_URL" wardend-YYYYMMDD.dump`.
   The schema needs a case-insensitive ICU collation, which the dump should carry; PostgreSQL has to be
   built with ICU (see [configuration.md](configuration.md#database)).
4. Start the server **of the same or a newer version** than the one that made the backup. Pending
   migrations run at startup. Never start an older version on a newer backup: see
   [upgrading.md](upgrading.md).
5. Log in and check that your items and an attachment are there.

Restoring a data directory and a database from different moments mixes states: attachments added
after the database copy have no row and are never shown, rows added after the file copy have no
file.

### Try a restore

A backup you have not restored is a guess. Do it once on a spare machine or in a temporary
directory, on a different port and with a different `WARDEND_DOMAIN` (`http://localhost:8081`):
copy the backup into a new directory, start the server with `WARDEND_DATA_DIR` pointing to it, and
check that registering your own e-mail address is refused because the account already exists
(with `WARDEND_SIGNUPS_ALLOWED=true`; the answer is "Registration not allowed or user already
exists"). This was done for this page with the SQLite data directory of a running test instance,
copied while it was stopped: the copy came up with the account in it.

## What to keep, in short

- The database (SQLite file or PostgreSQL dump), `rsa_key.pem`, `code.key` (or the secret that
  holds them when `WARDEND_RSA_KEY_FILE` and `WARDEND_CODE_KEY_FILE` are set), `attachments/`, `sends/`.
- The admin password you made the admin token hash from, in your password manager (not in this server).
- The environment (`WARDEND_*` settings, SMTP and SSO secrets) in your own configuration management.
  The server does not store its configuration.
