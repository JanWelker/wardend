# Moving to wardend, and between databases

There is no tool that moves data into wardend or between its databases. Not from vaultwarden,
not from Bitwarden, and not from SQLite to PostgreSQL. The only way is the one every Bitwarden
client already has: export the vault from the old server, import it into the new one. This page
says how, and what that carries over and what it loses.

wardend is new and unaudited. Move a copy first, keep the old server running until you have
checked the new one, and keep a [backup](backup.md) of both.

## From vaultwarden (or Bitwarden)

### Do not reuse the data directory

wardend and vaultwarden both use `db.sqlite3` and `rsa_key.pem` in their data directory, but the
files are not compatible. Pointing wardend at a vaultwarden data directory stops with:

```text
wardend: migration 0001_init: SQL logic error: table users already exists (1)
```

The message does not mention vaultwarden. It means the database already holds tables of another
program. Give wardend a new, empty directory. The failed start is not harmless to the old database: wardend
creates its own bookkeeping table (`schema_migrations`) in it and sets the file to WAL journal
mode before the error appears. Never point it at the live vaultwarden directory; if you want to
try it anyway, use a copy.

### The steps

1. Start wardend next to the old server (another port or host, an empty data directory) as in
   [quick-start.md](quick-start.md), with `WARDEND_SIGNUPS_ALLOWED=true` for now.
2. Every user registers on wardend. The e-mail address can be the same; the master password can
   be the same too, but it does not have to be. Keys are created again for the new account.
3. Every user exports their vault from the old server: web vault, **Tools**, **Export vault**,
   format **.json**, or **.json (Encrypted)** with the option **Password protected**. Do not
   choose the **Account restricted** encrypted export: it can only be imported into the same
   account on the same server. (Menu names follow the official web vault and can change.)
4. Every user imports that file into their wardend account: **Tools**, **Import data**, format
   **Bitwarden (json)** (or the encrypted variant), file. With the command line client:
   `bw import bitwardenjson export.json` (not run here: the command line client needs an `https` server address).
5. Delete the plain exports securely. An unencrypted export is the whole vault in clear text.
6. Organizations: an owner exports the organization vault (the organization's own **Export
   vault** page), creates the organization on wardend, and imports the file into it. Members are
   invited again and have to accept the invitation themselves, by mail or with the link the
   inviter hands over ([configuration.md](configuration.md#smtp)). Collections and their items
   come with the organization export; members, groups and their access to collections do not.
7. When everyone has checked their vault, point `WARDEND_DOMAIN` and the proxy at wardend, turn
   `WARDEND_SIGNUPS_ALLOWED` off, and keep the old server's data for a while.

An import is all or nothing: one invalid item rejects the whole file and the answer lists the
problems. One request carries at most 50,000 items and 10,000 folders, and the body at most
`WARDEND_MAX_IMPORT_BODY` (64 MiB by default). Behind nginx, mind `client_max_body_size`
([reverse-proxy.md](reverse-proxy.md)).

### What is carried over and what is lost

What an export contains is decided by the client and the old server, not by wardend. The official
documentation of the export (<https://bitwarden.com/help/export-your-data/>) says, at the time of
writing: a vault export contains logins and notes; cards, identities and passkeys only in `.json`
exports; **trash items and Sends are in no export**; individual exports do not include shared
organization data; attachments only in the **.zip (with attachments)** export of an individual
vault. Whether your client version can import that zip with its attachments was not tried; if it
cannot, download the attachments from the old server and attach them again by hand.

Plan with this table:

| What | Carried over | Note |
| --- | --- | --- |
| Logins, notes, cards, identities | Yes | Cards and identities only from a `.json` export. |
| Folders, favorites, custom fields | Normally yes | Check a few items; this depends on the export format. |
| Passkeys | Only in a `.json` export | Verify that they still work on the website. |
| Attachments | Not in plain exports | See above. |
| Sends | No | Recreate them. |
| Trash | No | Restore what you want to keep before you export. |
| Password history | Not listed by the export documentation | Do not rely on it. |
| Organizations, collections' contents | Through the organization export | Members, groups, roles and policies are not exported: recreate them. |
| Two-step login setup, emergency access, devices, API keys | No | Set up again; every device logs in again. |
| Master password, KDF settings | No | New account, new keys. |

Behaviour that differs between wardend and vaultwarden and users will notice is listed in
[differences.md](differences.md); the variables of vaultwarden's SSO have a mapping in
[configuration.md](configuration.md#mapping-from-vaultwarden). Not implemented: MySQL and MariaDB,
Key Connector, trusted-device encryption, SCIM, per-organization SSO, a second instance
([README](../README.md#features)).

## From SQLite to PostgreSQL

wardend refuses to start on an empty PostgreSQL database while the data directory still holds a
`db.sqlite3` with accounts. The message:

```text
WARDEND_DATABASE_URL selects PostgreSQL, which has no accounts, but db.sqlite3 in the data directory has N: wardend does not move data between databases, and would start as an empty vault. Unset WARDEND_DATABASE_URL to keep using SQLite, or set WARDEND_DATABASE_IGNORE_SQLITE=true to start with the empty PostgreSQL database
```

The two options it names: unsetting `WARDEND_DATABASE_URL` goes back to SQLite and keeps
everything. `WARDEND_DATABASE_IGNORE_SQLITE=true` starts a new, empty vault on PostgreSQL and
leaves the SQLite file unused where it is. Neither copies data. To change over without losing
anything, use the route above, with the old install as the source:

1. Back up ([backup.md](backup.md)).
2. Create the empty PostgreSQL database ([configuration.md](configuration.md#database)).
3. Start a second wardend with `WARDEND_DATABASE_URL` and a new, empty `WARDEND_DATA_DIR` on
   another port. (A new data directory is what avoids the refusal; the old directory is left alone.)
4. Every user registers on it, exports from the old instance and imports into the new one, as in
   the steps above; carried over and lost are the same as in that table.
5. Switch the proxy to the new instance. Clients keep the server address but must log in again:
   the new instance has its own signing key and no devices.
6. Keep the old data directory, and the old instance stopped, until you are sure. Going back means
   pointing the proxy at it again; changes made on the new instance in the meantime are not in it.

The old attachments and Send files are not moved either; they come over only as far as the
exports carry them.

## Downgrading and rollback

Neither database can be moved back by the server. Rolling back means starting the old instance
from its own backup. See [upgrading.md](upgrading.md) for versions of wardend itself.
