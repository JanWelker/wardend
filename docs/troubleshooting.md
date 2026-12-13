# Troubleshooting

The first errors an operator meets, with the text the program prints. Startup errors are printed
on standard error as `wardend: <reason>` and the process exits with status 1; look at
`docker logs wardend` or `kubectl logs`. Every message below was produced with the binary of
release 0.1.0 unless noted. Settings are described in [configuration.md](configuration.md).

## The server does not start

| Message | Cause | Fix |
| --- | --- | --- |
| `invalid configuration: WARDEND_DOMAIN: required (public base URL, e.g. https://vault.example.com)` | `WARDEND_DOMAIN` is not set. | Set it to the URL clients type, `https://...`. |
| `invalid configuration: WARDEND_DOMAIN: http is only allowed for localhost; use https` | `http` with a public name. | Use `https` behind a proxy ([reverse-proxy.md](reverse-proxy.md)); `http` is for `localhost`, `*.localhost` and loopback addresses. |
| `invalid configuration: WARDEND_ADMIN_TOKEN: must be an Argon2id PHC string ($argon2id$v=19$...); plain-text tokens are refused` | The admin token is the password itself. | Put the output of `wardend hash` there. In a compose file or env file `$` must be escaped, or use `WARDEND_ADMIN_TOKEN_FILE`. |
| `usage: echo '<admin password, 12+ chars>' \| wardend hash` (exit status 2) | `wardend hash` reads one word. A password with a space, or shorter than 12 characters, is refused with this text only. | Use a password of 12 or more characters without spaces. |
| `invalid configuration: WARDEND_SIGNUPS_ALLOWED: invalid boolean "yes"` | A boolean must be `true`, `false`, `1` or `0`. | Fix the value. The same shape appears for other variables with the variable's name in front. |
| `invalid configuration: WARDEND_ADMIN_TOKEN: set either WARDEND_ADMIN_TOKEN or WARDEND_ADMIN_TOKEN_FILE, not both` | Both forms of a secret are set. | Keep one. |
| `invalid configuration: WARDEND_SSO_ENABLED requires WARDEND_SSO_AUTHORITY, WARDEND_SSO_CLIENT_ID and WARDEND_SSO_CLIENT_SECRET` | SSO switched on without its settings. | Set all three, see [configuration.md](configuration.md#single-sign-on-openid-connect). |
| `invalid configuration: WARDEND_TRUSTED_PROXIES: 0.0.0.0/0 is too broad (trust specific proxy networks only)` | The trusted range is wider than `/8`. | List the proxy's address or network. |
| `invalid configuration: WARDEND_DATABASE_URL: MySQL and MariaDB are not supported; use PostgreSQL, or unset it for SQLite` | A `mysql://` URL. | Use PostgreSQL 15 or newer, or SQLite. |
| `listen tcp 127.0.0.1:8080: bind: address already in use` | Another process uses the port. The log line `"msg":"listening"` appears just before this error; it does not mean the server is up. | Change `WARDEND_LISTEN_ADDR` or stop the other process. |
| `create data dir: mkdir /data: permission denied` | The data directory is not writable by the server user. The image runs as user 65532 (`wardend`). | For a bind mount: `chown 65532:65532` the directory. A new Docker named volume takes the owner from the image's `/data`. |
| `/data/rsa_key.pem has mode 660; it must not be accessible by group or others, and the server cannot change it (...): make the file owned by the user the server runs as (uid 65532) ...` (the same for `code.key`; newer than 0.1.1) | A key file is readable by group or others and the server may not change its mode: it belongs to another user, or the volume is read-only. A key file of the server's own user is set to `0600` at start instead, with the log warning `key file was readable by group or others; its mode is now 0600`. | Give the file to the server's user (`chown 65532:65532`) on a writable volume, or `chmod 600` it from outside the container. The image has no shell; in Kubernetes use an init container or `kubectl debug` with a shell image. |
| `/data/rsa_key.pem has mode 644 and is a symbolic link; ...` (newer than 0.1.1) | The key file is a link to a file readable by group or others. The server does not change the mode of a file elsewhere. | `chmod 600` the target, or put the file itself in the data directory. |
| `migration 0001_init: SQL logic error: table users already exists (1)` | The database file belongs to another program, most likely vaultwarden's `db.sqlite3`. | Use a new, empty data directory: [migrating.md](migrating.md). Do not retry on the old file; the failed start already added a table to it. |
| `WARDEND_DATABASE_URL selects PostgreSQL, which has no accounts, but db.sqlite3 in the data directory has N: wardend does not move data between databases ...` | An existing SQLite install was switched to an empty PostgreSQL database. | [migrating.md](migrating.md#from-sqlite-to-postgresql). Do not set `WARDEND_DATABASE_IGNORE_SQLITE` unless you want an empty vault. |

## The server runs but something is wrong

| Symptom | Cause | Fix |
| --- | --- | --- |
| `/` answers `404 Not Found`; the log has `web vault directory not usable, serving the API only` | A plain binary has no web vault, or `WARDEND_WEB_VAULT_DIR` is wrong. The container image has one. | Point `WARDEND_WEB_VAULT_DIR` at a web vault directory ([quick-start.md](quick-start.md)), or use the image. |
| Log warning `client IP header from an untrusted proxy address ignored; all clients behind it share one address for rate limits and logs ...` | The proxy's address is not in `WARDEND_TRUSTED_PROXIES`. All clients share one rate limit. | Add the address named in `"peer"` ([reverse-proxy.md](reverse-proxy.md#docker-networks)). |
| Login fails with `invalid_client_version` and the message `Please update your app to continue using this server` | The account uses the newer version 2 account cryptography and the client is older than 2026.10.1 (desktop: 2026.10.2), or sends no version. | Update the client. See Compatibility in the [README](../README.md#compatibility). |
| Registration answers `Registration not allowed or user already exists` | Open registration is off by default, or the address is taken. | Set `WARDEND_SIGNUPS_ALLOWED=true` for the first accounts, then remove it again; or use an invitation. |
| The command line client says `Insecure URL not allowed. All URLs must use HTTPS.` | It refuses `http` addresses, `localhost` included. | Put TLS in front ([reverse-proxy.md](reverse-proxy.md)). |
| Uploading an attachment or importing fails with 413 in the web vault | The proxy's body limit is smaller than the file. | Raise it ([reverse-proxy.md](reverse-proxy.md)). The server's own limits are `WARDEND_MAX_ATTACHMENT_SIZE`, `WARDEND_MAX_SEND_FILE_SIZE`, `WARDEND_MAX_IMPORT_BODY`. |
| A change on one device shows on others only after a manual sync | The WebSocket does not reach the server. | The proxy must upgrade `/notifications/hub` and pass `Origin` ([reverse-proxy.md](reverse-proxy.md)). |
| No admin panel (`/admin` answers 404) | No admin token is set. | Set `WARDEND_ADMIN_TOKEN` or `WARDEND_ADMIN_TOKEN_FILE` ([README](../README.md#admin-token)). |
| Invitations, verification or e-mail codes never arrive | SMTP is not configured (both `WARDEND_SMTP_HOST` and `WARDEND_SMTP_FROM` are needed), or the relay refuses. | See [configuration.md](configuration.md#smtp). Without mail, the admin panel hands out invitation links. The admin panel can send a test mail. |
| Every user is signed out after a restart; the log has `new key in the data directory: every user was signed out` | `rsa_key.pem` or `code.key` is not the one the database recorded: the files were deleted, the data directory is not persistent, or it was restored from another backup than the database. A new key ends every session on purpose ([security-model.md](security-model.md#if-someone-reads-the-data-directory-or-a-backup)). | If you did not mean to replace the keys, keep the data directory on persistent storage and restore it together with the database. Users log in again. |
| A setting has no effect, and the server started | The variable name is misspelled. The server starts anyway; from 0.1.1 on it logs the warning `WARDEND_ variable has no effect: misspelled, or its feature is not configured` with the name in `var`. 0.1.0 does not check names. | Read the start-up log, and compare the name with [configuration.md](configuration.md). |
| The container is `unhealthy` | `wardend healthcheck` could not get `200` from `/alive` on `WARDEND_LISTEN_ADDR` (prints `healthcheck: ...` with the reason). | Run `docker exec wardend /wardend healthcheck`, and read the log. |

If your problem is not here, run with `WARDEND_LOG_LEVEL=debug` for a short time only: it logs real
request paths ([configuration.md](configuration.md#core)). Report bugs in the GitHub issues and
vulnerabilities as described in [SECURITY.md](../SECURITY.md).
