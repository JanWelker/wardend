# What the server can and cannot protect

This page is for someone deciding whether to trust wardend with a password vault. It says what
the server stores, what it never sees, what an attacker gains in each kind of compromise, what you
have to protect yourself, and what is not covered. To report a vulnerability, see
[SECURITY.md](../SECURITY.md).

## Status

wardend has had **no independent security review**. 0.1.0 is its first release. The only reviews
so far were automated ones, whose findings were fixed; no human has audited the code. An
independent human review is tracked in
[issue #7](https://github.com/JanWelker/wardend/issues/7). Known gaps and things not yet
validated live (for example single sign-on, which was tried with the official command line client
against a fake provider only, not against a real provider or the graphical clients) are in issues
[#30](https://github.com/JanWelker/wardend/issues/30),
[#31](https://github.com/JanWelker/wardend/issues/31) and
[#93](https://github.com/JanWelker/wardend/issues/93). Everything below describes what the code
does and what it is designed to do, not something that has been proven.

## The design in one paragraph

wardend follows the Bitwarden design. The clients derive keys from your master password and
encrypt everything before it leaves the device. The server stores the encrypted data and a
hash it can check at login. It never receives the master password or the key that decrypts
your vault. The strength of this rests on your master password and the key-derivation settings
(KDF), and on the clients, which do all the cryptography. wardend does not add or change client
cryptography.

## What the server stores

| Data | Stored as |
| --- | --- |
| Vault items: name, notes, URLs, usernames, passwords, custom fields, card and identity data, password history | Encrypted by the client. The server checks the form of every encrypted value when it is written, and reads and stores it without being able to decrypt it. |
| Attachments, file Sends, Send contents | Encrypted by the client; files are stored below the data directory. |
| The vault key | Wrapped (encrypted) with a key derived from the master password, with the public and wrapped private keys of the account. |
| Master password | Not stored. The client sends a hash derived from it; the server hashes that again with PBKDF2 (a per-user salt, `WARDEND_PASSWORD_ITERATIONS`, default 600000) and stores only the result. |
| Login sessions: refresh tokens, e-mail and verification codes, personal API keys, the 2FA recovery code | Only hashes (SHA-256 for long random tokens, a keyed HMAC for short codes). |
| E-mail address, display name, **master password hint**, KDF settings, avatar colour | In clear text. |
| **Authenticator (TOTP) secrets** and per-user Duo keys | In clear text in the database: the server must read them to check a code. |
| Items' structure: type, creation and change times, which folder and collection an item is in, favorites, deleted state, size of attachments | In clear text. |
| Organizations: the name, members and their roles, groups, which collection a member can reach | In clear text. Only the names of collections are encrypted by the clients; organization and group names are not. |
| Devices: name, type, push token, time of last use | In clear text. |
| Organization audit events (when enabled, default `true`; kept 365 days by default) | With the client IP address. |
| Identity provider tokens, when SSO is used | Encrypted with a key derived from `code.key`; ID tokens are not stored. |

The database file is not encrypted at rest by wardend, and neither are the key files. Use disk or
volume encryption if you need that.

Logs: at `info` and above the log names routes, not paths, query strings, bodies, tokens, e-mail
addresses, Send ids or icon domains. `debug` logs real paths; do not leave it on
([configuration.md](configuration.md#core)).

## What the server never sees

- The master password, and the keys derived from it.
- The decrypted vault key, the decrypted private keys, or the content of any item, attachment or
  Send, unless a client sends it in the clear (see the next sections).
- The contents of a client export file.

## If someone reads the database (not the data directory)

Copy of `db.sqlite3` or the PostgreSQL database, with no key files:

- They see the metadata of the table above for everyone: who has an account, what the e-mail
  addresses are, how large the vaults are, who shares with whom, the organizations' names, hints
  and TOTP secrets.
- They get the wrapped vault key of each user and the KDF settings. That is everything needed to
  guess a master password offline. With a strong master password and a high KDF cost this is
  slow; with a weak one it is not. The server cannot make that stronger; it can only refuse new
  KDF settings below a floor (`WARDEND_CLIENT_KDF_ITERATIONS`, 600000 by default).
- They cannot read the items without the master password, and cannot log in with the stored hash.
- The keys that sign access tokens (`rsa_key.pem`) and protect short codes (`code.key`) are
  deliberately outside the database. A database copy alone does not let them forge access
  tokens or reverse stored code hashes.
- With **write** access to the database, treat it like a compromised server (see below): the
  session data lives in it. This is reasoning from the schema, not something that was tried.

## If someone reads the data directory or a backup

With SQLite the data directory holds the database next to `rsa_key.pem` and `code.key`, and a
backup holds all of them. With PostgreSQL the same follows from a copy of the data directory
together with one of the database. Besides everything in the previous section, whoever has the
key and the database can, for as long as that key is in use, create access tokens and mailed
links (account deletion links included) for every account, and with them open sessions that do
not depend on the key. The vault stays encrypted: without a master password the items cannot be
read.

What to do:

1. Stop the server, delete `rsa_key.pem` and `code.key`, and start it. It creates new keys, sees
   that they differ from the ones the database recorded, and signs every user out in one
   transaction: a new security stamp for everyone, and every refresh token, login-with-device
   request (pending or approved) and remembered two-step login device revoked. The log has one
   warning, `new key in the data directory: every user was signed out`. Everything signed with
   the old key stops working too: access tokens, invitation, verification and account deletion
   links, download links and the admin session. Pending mailed codes stop working, and SSO users
   log in again through the provider. If the process stops before that transaction, the next
   start finishes it. The admin panel's **Sign out all users** (Users page) does the same to the
   sessions without new keys; it is not enough after a key leak, because the old key could
   still sign new tokens.
2. Tell your users to log in again. Users without two-step login, and anyone with a weak master
   password, should change their master password and turn on two-step login. Authenticator
   secrets are stored in clear text in the database, so everyone who uses an authenticator app
   should set it up again.
3. Find out how the copy was made, and treat every backup that holds the old keys as the copy
   itself: once the keys are replaced it can no longer sign tokens, but it still holds the
   database.

What it does not undo:

- The copy. Whoever has it keeps the encrypted vaults and can go on guessing master passwords
  offline (previous section); a correct guess for the old password decrypts the copy as it was,
  whatever the user changes afterwards. A new master password stops such a guess from being
  usable to log in.
- What was done with forged access before the keys were replaced: changed or deleted items,
  deleted accounts, and anything else those accounts could change without the master password.
  Check the vaults and the organization event logs, and restore from a backup taken before the
  leak if needed.
- Emergency access recoveries in progress go back a step because the stamps changed; the
  grantee starts again.

## If someone controls the server

This covers a compromised host, a malicious operator, and a hostile hosting provider. For a
self-hosted password manager that is the main limit of what the server can protect, and it is
inherent to the Bitwarden design, not specific to wardend. A server in control of an attacker can:

- **Serve changed web vault code.** The web vault is delivered by the server. Changed JavaScript
  can read the master password when you type it. The browser extension, the desktop and the mobile
  apps do not get their code from the server, but they trust the server's answers.
- **Collect the login hash** of every login, and try master passwords against it and the wrapped
  keys offline (see above). It also chooses the KDF parameters it sends to a client at login,
  which can make guessing cheaper unless the client refuses them; which client versions refuse was
  not checked for this page.
- **Withhold, delete or roll back data**, and show different users different states. To my
  knowledge the protocol gives a client no way to prove that it has the latest state.
- **Change the metadata** (which folder an item is in, who shares what, who is an owner) and
  **send keys of its own choosing** (for example into an organization's key exchange).
- **Observe patterns:** when you log in, from where, how much data you hold, which items you open
  if the client fetches them one by one, and, if the server's icon service is used, which website
  domains your vault contains (clients request icons by domain).

Research on exactly this threat studied Bitwarden, among other password managers, against a fully
malicious server. According to the coverage of it, the server could in several ways go beyond what
"zero knowledge" suggests, for example by substituting keys and by forcing old encryption formats,
and some of these steps need no more than a login or a sync. Bitwarden reported fixing most of the
findings and calling some of them design decisions. See the February 2026 study from ETH Zurich,
[IACR ePrint 2026/058](https://eprint.iacr.org/2026/058), and Bitwarden's response,
"Security through transparency: ETH Zurich audits Bitwarden cryptography" on bitwarden.com. The
summary here is taken from news coverage of the paper, not from the paper itself; read the paper
before relying on this paragraph. The fixes belong in the clients, and wardend does not
change them.

What this means in practice: wardend protects your vault from someone who only gets the database
or the backup, as far as your master password and KDF settings hold. It does not protect it from
whoever controls the running server or the machine it runs on. Host it on a machine you control
and keep that machine's access small.

## What you must protect

| Asset | Why | If it leaks |
| --- | --- | --- |
| The data directory, especially `rsa_key.pem` and `code.key` | They sign sessions and protect codes and provider tokens. Anyone who can read `rsa_key.pem` can create access tokens for every account. | Replace the keys, which signs everyone out, and find out how they leaked: [next section](#if-someone-reads-the-data-directory-or-a-backup). |
| Backups | A backup contains the database and the keys. | Same as the data directory: [next section](#if-someone-reads-the-data-directory-or-a-backup). Encrypt backups. |
| The admin token | The admin panel at `/admin` can list users, invite, disable, delete users and organizations, end all sessions of a user or of every user, remove a user's two-step login and unlink their SSO identity. It cannot read vault items, and it cannot change settings. Only the Argon2id hash is configured, and a plain-text token is refused. | An attacker can lock people out or strip second factors. Rate limited, but choose a long password. |
| The PostgreSQL credentials (`WARDEND_DATABASE_URL`) | Read access: see above. Write access: see above. | Change the database password and read the sections above for what a reader or writer of the database gains. TLS to the database verifies the server certificate by default. |
| The SSO provider and its client secret | The provider decides who can log in as whom: whoever controls it, or an account at it that is linked to a wardend user, can open that user's session. The vault stays encrypted with the master password, which the provider never sees. | Sessions for linked users; not vault contents. |
| The reverse proxy and the TLS certificate | The proxy sees all traffic in clear text, including login hashes and tokens, and can serve changed web vault code. | As a compromised server. |
| SMTP credentials and the e-mail accounts of users | E-mail is used for invitations, verification and e-mail codes. | Takeover of flows that rely on a mailed link or code. |
| The host and the container runtime | Whoever controls them controls the server. | See above. |

## What other parties learn

- **Bitwarden's push relay**, if you enable mobile push: device push tokens, user ids and event
  metadata, not vault data ([configuration.md](configuration.md#mobile-push-relay)).
- **The websites in your vault**, with the default icon service (`WARDEND_ICON_SERVICE=internal`,
  set `none` to turn it off): the server fetches the icon from the site of every domain in a vault
  item, and again when the cached copy expires. The site sees the server's IP address and the time
  of the fetch, so it can learn that someone on this server has an item for it.
- **Icon services**, if you redirect clients to one (`WARDEND_ICON_REDIRECT_URL`): the domains of
  your items, from each client.
- **Have I Been Pwned**, if you set an API key for the breach report: the server calls it for
  the clients and sends the e-mail address or user name being checked, together with the key.
- Mail goes through your SMTP server in the clear form it is sent.

## Guessing master passwords online

Master password checks before login (the password grant, the two-step recovery form and the
e-mail code request) are limited twice. In-memory token buckets per IP, per (address, IP) and per
address come first; they are cheap, but start empty after a restart and are per instance. Behind
them every check is counted in the database per login address: `WARDEND_LOGIN_LOCKOUT_THRESHOLD`
(default 5) failures in a row start a waiting window that doubles per further window up to
`WARDEND_LOGIN_LOCKOUT_MAX` (default 1m to 1h). With the defaults, an address gets at most 35
guesses before the windows reach an hour, and 5 an hour after that, from however many IP
addresses the guesses come ([configuration.md](configuration.md#security-limits-and-proxies)).

- **The correct password is refused during a window**, with the same 429 and `Retry-After` as a
  wrong one. Otherwise the answer would tell a guesser that the guess was right, and the window
  would not slow guessing down at all.
- **Devices that logged in before keep working.** A request from a device that has completed a
  login for the account before is counted on its own row, with the same limits, and the address's
  window does not apply to it. An outsider who knows only the address cannot name such a device
  (device identifiers are random and only the account's clients know them), so they can keep the
  address in windows but not the owner's existing devices. Someone who holds a device identifier
  of the account gets that device's budget, not an unlimited one; wrong passwords from a known
  device open a window for that device only. A removed device loses this.
- **Nobody can lock an account for good.** There is no permanent lock. During an address window a
  new device cannot log in with the password, even the right one. The owner can wait for the
  window to end, log in on a device that has logged in before, use a passkey, or use login with
  device from a logged-in device. Sessions that exist keep working (refresh tokens are not
  counted). The owner is mailed when the first window since the last correct password starts,
  for the address or for one of their devices. A correct password on a known device resets that
  device's count only, so an outsider's count on the address is not reset by the owner's logins. This is a deliberate trade-off
  against NIST SP 800-63B-4 section 3.2.2, which asks for at most 100 consecutive failures
  before the authenticator is disabled: wardend never disables the password, but the waiting
  windows hold a guesser to a few attempts an hour long before 100.
- **Addresses without an account look the same.** The count is keyed by a keyed hash (with
  `code.key`) of the normalised address, not by account, so an unknown address is counted,
  refused, answered and timed like a known one; the dummy password hashing for unknown addresses
  stays. Only the owner of a real account gets the mail, sent so that the request takes the same
  time either way.
- **Two-step login has its own lockout.** A correct password ends the password count; wrong
  second factors after it count only towards `WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD`.

## Out of scope

- The official clients and the bundled web vault: report to Bitwarden and to
  [bw_web_builds](https://github.com/dani-garcia/bw_web_builds). The image ships a pinned build of
  the web vault; wardend does not build it from source.
- Weak master passwords, phishing, malware on the devices of users.
- Denial of service by someone with enough bandwidth. There are rate limits and size limits
  ([configuration.md](configuration.md)), but no promise.
- More than one server instance (rate limits and WebSocket state live in memory; the persistent
  login throttle and the two-step login lockout are in the database and shared).
- Deployments without TLS in front, or with a deliberately weakened configuration.

## Hardening that is built in

Unknown or unsafe settings stop the server from starting; the container runs as a non-root user
on a read-only root filesystem (when you start it that way); the code checks, and has tests for,
object access per user; secrets are compared in constant time; the admin panel is off unless configured and has no
JavaScript. These reduce what a bug can do. They do not make the code audited. The list of
deliberate deviations from the upstream servers is in [differences.md](differences.md).
