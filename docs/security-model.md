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
| Authenticator (TOTP) secrets and per-user Duo keys | Encrypted with a key derived from `code.key` (AES-256-GCM, bound to the user and the method): the server must read them to check a code, so they are encrypted rather than hashed. Rows from before encryption are encrypted at the first start of a version that has it. |
| Items' structure: type, creation and change times, which folder and collection an item is in, favorites, deleted state, size of attachments | In clear text. |
| Organizations: the name, members and their roles, groups, which collection a member can reach | In clear text. Only the names of collections are encrypted by the clients; organization and group names are not. |
| Devices: name, type, push token, time of last use | In clear text. |
| Organization audit events (when enabled, default `true`; kept 365 days by default) | With the client IP address. |
| Identity provider tokens, when SSO is used | Encrypted with a key derived from `code.key`; ID tokens are not stored. |

The database file is not encrypted at rest by wardend, and neither are the key files. Use disk or
volume encryption if you need that.

Logs: at `info` and above the log names routes, not paths, query strings, bodies, tokens, e-mail
addresses, Send ids or icon domains. `debug` logs real paths; do not leave it on
([configuration.md](configuration.md#core)). What the login and security lines hold, and how to
tie one to an account, is in [The security log](#the-security-log).

## What the server never sees

- The master password, and the keys derived from it.
- The decrypted vault key, the decrypted private keys, or the content of any item, attachment or
  Send, unless a client sends it in the clear (see the next sections).
- The contents of a client export file.

## If someone reads the database (not the data directory)

Copy of `db.sqlite3` or the PostgreSQL database, with no key files:

- They see the metadata of the table above for everyone: who has an account, what the e-mail
  addresses are, how large the vaults are, who shares with whom, the organizations' names and
  hints. Authenticator secrets and per-user Duo keys are encrypted with `code.key` and cannot be
  read without it.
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
backup holds all of them. With the keys in a secret (`WARDEND_RSA_KEY_FILE`,
`WARDEND_CODE_KEY_FILE`, the chart's `serverKeys`) the data directory holds no key: a copy of
it, a volume snapshot or a file backup is then as good as a copy of the database (previous
section), and whoever reads the secret (or its backup) together with the database is in the
position described here. Keys moved out of an older installation are still in the backups made
before the move. With PostgreSQL the same follows from a copy of the data directory
together with one of the database. Besides everything in the previous section, whoever has the
key and the database can, for as long as that key is in use, create access tokens and mailed
links (account deletion links included) for every account, and with them open sessions that do
not depend on the key. The vault stays encrypted: without a master password the items cannot be
read.

What to do:

1. Stop the server, delete `rsa_key.pem` and `code.key`, and start it (with the keys in a
   secret: put a new pair into the secret, made as
   [configuration.md](configuration.md#signing-and-code-keys) shows, and restart; the server
   never makes keys for a secret). It creates new keys, sees
   that they differ from the ones the database recorded, and signs every user out in one
   transaction: a new security stamp for everyone, and every refresh token, login-with-device
   request (pending or approved) and remembered two-step login device revoked. The log has one
   warning, `new server key: every user was signed out`. Everything signed with
   the old key stops working too: access tokens, invitation, verification and account deletion
   links, download links and the admin session. Pending mailed codes stop working, and SSO users
   log in again through the provider. If the process stops before that transaction, the next
   start finishes it. The admin panel's **Sign out all users** (Users page) does the same to the
   sessions without new keys; it is not enough after a key leak, because the old key could
   still sign new tokens.
2. Tell your users to log in again. Users without two-step login, and anyone with a weak master
   password, should change their master password and turn on two-step login. Authenticator
   secrets and per-user Duo keys were encrypted with the old `code.key`, so whoever had the key
   and the database could read them, and the new key cannot: see
   [the next section](#when-codekey-is-replaced). Everyone who uses an authenticator app or their
   own Duo keys sets them up again.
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

### When `code.key` is replaced

Authenticator secrets and per-user Duo keys are encrypted with `code.key`; a new key cannot
decrypt them. Such a method is never treated as turned off, which would silently remove the
second factor:

- It stays enrolled, and the password alone still does not log in. A login with it is refused
  with a message that tells the user to use the recovery code or another two-step login method.
  These refusals do not count towards the two-step login lockout. Every start logs a warning with
  the number of such methods.
- The recovery code, e-mail codes, security keys (WebAuthn) and YubiKeys do not depend on
  `code.key`'s encrypted secrets and keep working. The recovery code logs in even when no other
  method is usable, and removes every method as always.
- In the web vault's two-step login settings the authenticator shows as on, with a new key to set
  up again or a button to turn it off; Duo shows empty fields to enter the keys again or turn it
  off. Duo keys that do not decrypt also do not offer Duo at login.
- An administrator can remove a user's two-step login in the admin panel as before.

A user who has neither a recovery code nor another method needs the administrator. Keep
`code.key` in the backup ([backup.md](backup.md)) so a restore does not get here.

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
| The data directory, especially `rsa_key.pem` and `code.key`, or the secret that holds them (`WARDEND_RSA_KEY_FILE`, `WARDEND_CODE_KEY_FILE`) | They sign sessions and protect codes, provider tokens and two-step login secrets. Anyone who can read `rsa_key.pem` can create access tokens for every account. Keeping them in a secret limits who can read them to who can read the secret, instead of everyone with access to the volume, its snapshots and file backups. | Replace the keys, which signs everyone out, and find out how they leaked: [next section](#if-someone-reads-the-data-directory-or-a-backup). |
| Backups | A backup contains the database and the keys. | Same as the data directory: [next section](#if-someone-reads-the-data-directory-or-a-backup). Encrypt backups. |
| The admin token | The admin panel at `/admin` can list users, invite, disable, delete users and organizations, end all sessions of a user or of every user, remove a user's two-step login and link or unlink their SSO identity. It cannot read vault items, and it cannot change settings. Only the Argon2id hash is configured, and a plain-text token is refused. | An attacker can lock people out or strip second factors, or link an account to an identity they hold at the provider (a session, not the vault contents: those still need the master password). Rate limited, but choose a long password. |
| The PostgreSQL credentials (`WARDEND_DATABASE_URL`) | Read access: see above. Write access: see above. | Change the database password and read the sections above for what a reader or writer of the database gains. TLS to the database verifies the server certificate by default. |
| The SSO provider and its client secret | The provider decides who can log in as whom: whoever controls it, or an account at it that is linked to a wardend user, can open that user's session. The vault stays encrypted with the master password, which the provider never sees. | Sessions for linked users; not vault contents. |
| The reverse proxy and the TLS certificate | The proxy sees all traffic in clear text, including login hashes and tokens, and can serve changed web vault code. | As a compromised server. |
| SMTP credentials and the e-mail accounts of users | E-mail is used for invitations, verification, e-mail codes and notices of changed security settings. | Takeover of flows that rely on a mailed link or code. |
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

## Login paths and sessions

This section says how a person can log in, which paths ask for two-step login, how long a session
lasts and what ends it. Two-step login is optional for each account. No setting makes it
mandatory for every account; an organization's two-step login policy requires it of that
organization's members.

### Which login paths ask for two-step login

All logins go to `POST /identity/connect/token`; the grant type tells the paths apart.

| Path | Grant | Two-step login | Notes |
| --- | --- | --- | --- |
| Master password | `password` | Asked, when the account has it. | Wrong second factors are counted and lock two-step login for a while ([configuration.md](configuration.md#two-factor-authentication)). |
| Login with device | `password` with an `auth_request` | Asked, when the account has it. | The approval from a device that is already logged in replaces the master password only. The request is used up after the second factor passed. It must be used within 5 minutes of its creation, from the same address and by the device that asked. |
| Single sign-on | `authorization_code` | Asked after the provider's login, when the account has it. | The provider decides who the user is; wardend's own two-step login comes on top. |
| Passkey login | `webauthn` | **Not asked.** | The passkey is the whole login: the server requires user verification (PIN or biometrics on the authenticator) and checks it on every assertion. An organization's two-step login policy is still enforced for a user who has no two-step login set up. |
| Personal API key | `client_credentials`, scope `api` | **Not asked.** | The key is a second secret by itself (30 random characters, about 178 bits). It gets an access token and no refresh token: the client logs in with the key again. The key is deleted when the master password changes, on "Deauthorize sessions" and on key rotation, and viewing it in a client creates a new one. |
| Organization API key | `client_credentials`, scope `api.organization` | Not applicable. | It identifies an organization, not a person. The access token lasts 1 hour and is not renewed. |
| Refresh token | `refresh_token` | Not asked again. | It continues a session whose login already passed ([Sessions](#sessions-and-token-lifetimes)). |
| "Remember this device" | the remember token, sent as the second factor | Replaces the second factor on that device. | Valid for `WARDEND_2FA_REMEMBER_LIFETIME` (30 days by default), only on the device it was issued to, and ended by every security stamp change, by removing the device and by using the recovery code. `WARDEND_DISABLE_2FA_REMEMBER=true` turns it off. |
| Recovery code | sent as the second factor | Is the second factor. | Using it removes every second factor of the account and the remembered devices, and mails the owner. |

With `WARDEND_SSO_ONLY=true` the password grant (which carries login with device), passkey login and
the personal API key are refused.

None of these paths record in the access token how the user logged in or whether a second factor
was used: the token's `amr` claim is `Application` for all of them, and the server does not restrict
routes by login path. A session opened with a personal API key can do what any other session can,
except that actions that ask for the master password (changing two-step login, creating a passkey,
rotating the personal API key, deleting the account) still ask for it.

### Sessions and token lifetimes

| What | Form | Lifetime | Setting |
| --- | --- | --- | --- |
| Access token | RS256 JWT | 2 hours | `WARDEND_ACCESS_TOKEN_LIFETIME` (5m1s to 24h) |
| Refresh token | 48 random bytes, stored as a SHA-256 hash, one per device | 30 days, 90 days on mobile devices, counted from the last refresh | `WARDEND_REFRESH_TOKEN_LIFETIME`, `WARDEND_MOBILE_REFRESH_TOKEN_LIFETIME` |
| Refresh chain | all refresh tokens that follow one login | 90 days from the login, however often the device refreshes | `WARDEND_REFRESH_CHAIN_LIFETIME` |
| Remember-device token | RS256 JWT, its hash stored on the device | 30 days | `WARDEND_2FA_REMEMBER_LIFETIME` |
| Login-with-device request | row in the database | 15 minutes to answer, 5 minutes to log in with an approval | fixed |
| Organization API key access token | RS256 JWT | 1 hour | fixed |
| Admin panel session | RS256 JWT cookie, session kept in memory | 20 minutes, 12 hours at most | `WARDEND_ADMIN_SESSION_LIFETIME` |

The lifetimes of mailed links and one-time codes are in the [inventory](#cryptographic-inventory)
and in [configuration.md](configuration.md#accounts-and-signups).

Why these values:

- The access token, refresh token and mobile refresh token defaults are the ones vaultwarden uses,
  so the official clients behave as they do against it.
- An access token is not trusted for its whole lifetime. Every request loads the user and the device
  and compares the token's security stamp with the account's, so a disabled account, a removed
  device or a changed stamp stops the token at once. The lifetime only bounds a token that nothing
  has revoked.
- Each refresh issues a new refresh token and moves its expiry forward. The absolute chain limit is
  wardend's addition: without it a device that refreshes in time would never log in again.
- The previous refresh token is accepted for 60 seconds after a refresh, so two processes of one
  client that refresh at the same moment end up with the same new token. A refresh token from an
  older generation ends the device's session: a copy of the token is in other hands, and the server
  cannot tell which holder is the owner.
- Each refresh checks again that the user is enabled, that the security stamp is the one the chain
  started under and, for single sign-on, that the provider session is alive (unless
  `WARDEND_SSO_AUTH_ONLY_NOT_SESSION=true`).

**What "log out" ends.** The server has no logout request. Logging out in a client discards the
tokens on that device and the server is not told; mobile apps only ask it to forget the device's
push token. The refresh token, and a copy of it, keeps working until it expires or something below
ends it. To end a session on the server:

| Action | Ends |
| --- | --- |
| Remove a device (`DELETE /api/devices/{id}`) | That device: its access tokens, refresh token and remember token stop at once, and its pending login-with-device requests are deleted. |
| Deauthorize sessions (`POST /api/accounts/security-stamp`; asks for the master password again) | Every session of the account: new security stamp, refresh tokens and remember tokens revoked, login-with-device requests deleted, every device removed, the personal API key deleted. |
| Change of master password, KDF settings or e-mail address, or key rotation | Every session through the new security stamp and revoked refresh tokens (the device rows stay, and the remember tokens are cleared). A password change and a key rotation also delete the personal API key. |
| Admin panel: Deauthorize, Disable, Unlink SSO; **Sign out all users** | The user's sessions, or everyone's. |
| A new `rsa_key.pem` or `code.key` | Every session of every user ([below](#if-someone-reads-the-data-directory-or-a-backup)). |
| Reuse of an older refresh token | The session of that device. |

An access token that was already issued stops working at its next use after any of these, because
of the stamp, device and enabled checks, not at the end of its 2 hours.

**Concurrent sessions are not limited.** An account can be logged in on any number of devices at
once; a new login does not end the others, and the server sets no cap on devices or sessions per
account. A session belongs to a device identifier, which the client chooses: a second login with the
same identifier replaces that device's refresh token, while access tokens it already holds keep
working until they expire or are revoked. A login from a device identifier the account does not
know yet mails the owner (when SMTP is configured; `WARDEND_REQUIRE_DEVICE_EMAIL` makes the mail
a condition). Failed logins are limited per address and per account, not the number of sessions.

### Assurance levels (NIST SP 800-63B)

This is the maintainer's own reading of the authenticator assurance levels (AAL) of NIST SP 800-63B-4
against what the code does. It is a self-assessment, not a certification, nobody outside the
project has checked it, and wardend is one part of a login: the official clients do the work on
the user's side, and the master password's length and content can only be checked there, because
the server receives a hash. The claims below are the highest level each path can reasonably
make under the settings given; they are not something wardend enforces or reports.

| Login | Highest level | What it depends on |
| --- | --- | --- |
| Master password only | AAL1 | Single factor. |
| Master password and an authenticator app (TOTP) | AAL2 | Remember-device off (below). The code is single-use: a time step is accepted once. |
| Master password and a YubiKey OTP | AAL2 | Remember-device off. The OTP is checked by Yubico's validation service. |
| Master password and a WebAuthn security key | AAL2 | Remember-device off. The server asks for user presence, not user verification, for this second factor. It does not check attestation or whether the key can be exported, so AAL3 is not claimed. |
| Master password and Duo | No claim | Not assessed: the level depends on how the Duo application is set up. |
| Master password and an e-mail code | AAL1 | SP 800-63B-4 does not allow e-mail as an out-of-band authenticator. Do not count an account that has only e-mail codes. |
| Master password and a remember-device token | AAL1 | A "remember this device" token stands in for the second factor ([above](#which-login-paths-ask-for-two-step-login)). |
| Recovery code | No claim | It is an account recovery step, and the session that follows has no second factor. |
| Login with device | AAL1 at most | The approval of another session is not an authenticator type of the standard. A second factor, when the account has one, is still asked. |
| Passkey login | AAL2 | The server requires user verification and user presence, and the passkey is bound to the server's domain. It is not AAL3: attestation and the backup flags are not checked, so the server cannot tell a device-bound key from a synced one. |
| Personal API key | AAL1 | A random secret, single factor, can be replayed. |
| Single sign-on | The provider's level | wardend sends no `acr_values` or `max_age` and checks no `acr`, `amr` or `auth_time` of the ID token, so it cannot know or enforce the provider's level. Its own two-step login comes on top when the account has it. |

AAL2 also needs the reauthentication limits of the standard (an overall time limit of 24 hours
and an inactivity limit of 1 hour, both recommendations). With the default lifetimes the overall
limit is 90 days and the inactivity limit 30 days. The settings that come closest, all in
[configuration.md](configuration.md#accounts-and-signups):

| Setting | Value for AAL2 |
| --- | --- |
| `WARDEND_REFRESH_CHAIN_LIFETIME` | `24h`: the user logs in again, with both factors, every 24 hours. |
| `WARDEND_REFRESH_TOKEN_LIFETIME`, `WARDEND_MOBILE_REFRESH_TOKEN_LIFETIME` | `1h`, the lowest value, which is also the most `WARDEND_ACCESS_TOKEN_LIFETIME` can then be. A device that stops refreshing loses its session 1 hour after its last refresh. |
| `WARDEND_ACCESS_TOKEN_LIFETIME` | `1h` or less. |
| `WARDEND_DISABLE_2FA_REMEMBER` | `true`. |
| `WARDEND_EMAIL_2FA_ENABLED` | `false`, so that e-mail codes are not offered. An account whose only second factor is an e-mail code cannot log in afterwards until its second factor is removed in the admin panel and set up again. |

Beyond the settings:

- Every account must have a second factor of an accepted type. There is no server-wide
  requirement; users turn it on themselves, or an organization's policy requires it of its members.
- The personal API key signs in without a second factor. It is not turned off by any setting except
  `WARDEND_SSO_ONLY`; accounts that must stay at AAL2 must not use one.
- A client's vault timeout (locking the vault) happens in the client. The server never sees it and
  it does not count as reauthentication.
- Guesses against the master password are limited by in-memory rate limits first and then by a
  stored count per login address ([Guessing master passwords online](#guessing-master-passwords-online)),
  which a restart does not clear. Guesses against a second factor have a stored lockout
  ([configuration.md](configuration.md#two-factor-authentication)).
- AAL3 is not claimed for any path.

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

## Cryptographic inventory

Every key, algorithm and lifetime the server uses, so that a reviewer does not have to read the
code. The vault's own encryption (AES-256 and the key derivation of the master key) belongs to the
clients and is not listed; the server only checks the form of what it stores. All random values come
from `crypto/rand`. All secret comparisons are constant time.

Keys of the server, both in the data directory with mode `0600` or in files outside it (`WARDEND_RSA_KEY_FILE`, `WARDEND_CODE_KEY_FILE`; the server then only reads them), both outside the database:

| Key | Use | Algorithm and size | Lifecycle |
| --- | --- | --- | --- |
| `rsa_key.pem` | Signs every token of the table below | RSA 2048 bits, RS256 (RSASSA-PKCS1-v1_5 with SHA-256); a smaller key is refused at start. | Created at the first start (not for a file named by `WARDEND_RSA_KEY_FILE`: it must exist). No scheduled rotation: replaced by deleting the file or pointing the setting at another one, which ends every session ([above](#if-someone-reads-the-data-directory-or-a-backup)). |
| a key derived from `rsa_key.pem` | Picks which KDF settings the server answers for an unknown e-mail address, so that the answer does not tell whether an account exists | HMAC-SHA256 with the private exponent as the key, one fixed label | Changes with the key. |
| `code.key` | Everything below that is keyed with it | 32 random bytes, hex in the file. One key per purpose is derived with HKDF-SHA256. | Created at the first start (not for a file named by `WARDEND_CODE_KEY_FILE`: it must exist). No scheduled rotation: replacing it ends every session, voids pending codes and makes sealed provider tokens unreadable (users log in through the provider again). |

Values keyed with `code.key`:

| Value | Algorithm | Notes |
| --- | --- | --- |
| E-mailed and typed codes: e-mail two-step codes, protected-action codes, Send e-mail codes, e-mail change codes, the access code of a login-with-device request | HMAC-SHA256, the stored value is the hex of the result | Digits from the random generator: 6 by default, 6 to 20 for e-mail two-step codes. E-mail two-step codes last 10 minutes by default and Send codes 5 minutes. A code is void after a few wrong guesses. |
| Login throttle row key: the normalised login address, or an account and device | HMAC-SHA256 | The database holds this hash, never the address ([Guessing master passwords online](#guessing-master-passwords-online)). |
| Next refresh token | HMAC-SHA256 of the previous token | Makes concurrent refreshes with one token give one successor. |
| Identity provider tokens (access and refresh token of the provider) | AES-256-GCM, random 96-bit nonce, bound to its database row | Stored only for single sign-on. ID tokens are not stored. |
| The pending single sign-on login in the browser cookie | AES-256-GCM | Valid for 10 minutes. |
| Check value of the key file | HMAC-SHA256 | Lets the server notice a replaced key. |

Tokens signed with `rsa_key.pem` (RS256). The kind is part of the issuer and audience, so a token
of one kind is refused for any other:

| Token | Lifetime |
| --- | --- |
| API access token | 2 hours (`WARDEND_ACCESS_TOKEN_LIFETIME`) |
| Organization API key access token | 1 hour |
| Remember-device token | 30 days (`WARDEND_2FA_REMEMBER_LIFETIME`) |
| Organization, admin and emergency access invitation link | 120 hours (`WARDEND_INVITATION_LIFETIME`) |
| E-mail verification, account deletion and e-mail change link | 24 hours (`WARDEND_EMAIL_TOKEN_LIFETIME`) |
| Registration verification | 30 minutes |
| Two-step login setup verification | 10 minutes |
| Passkey and WebAuthn ceremony state | 17 minutes, 7 minutes for registering a passkey |
| Send access token, Send file download link | 5 minutes each |
| Attachment download link | 1 minute |
| Single sign-on e-mail code session | 5 minutes |
| Admin panel session cookie | 20 minutes, 12 hours at most (`WARDEND_ADMIN_SESSION_LIFETIME`) |

Secrets that the server stores as hashes or in clear:

| Secret | Generated as | Stored as |
| --- | --- | --- |
| Master password hash from the client | Client, the output of its KDF | PBKDF2-HMAC-SHA256 with a 64-byte salt per user and a 32-byte result; 600000 iterations by default, stored per user and raised at the next login when the setting is raised ([configuration.md](configuration.md#key-derivation-and-password-hashing-minimums)). |
| Refresh token | 48 random bytes, base64url | SHA-256 |
| Personal and organization API key | 30 random letters and digits (about 178 bits) | SHA-256 |
| Two-step login recovery code | 20 random bytes, base32 (160 bits) | SHA-256 |
| Remember-device token | the RS256 token above | SHA-256, one per device |
| Authenticator (TOTP) secret | 20 random bytes, base32 | **In clear**: the server needs it to check a code. HMAC-SHA1, 6 digits, 30-second steps, one step before and after accepted (`WARDEND_AUTHENTICATOR_DISABLE_TIME_DRIFT` allows only the current step), every step accepted once. |
| Admin token | Operator, with `wardend hash` | Argon2id PHC string in the configuration ([configuration.md](configuration.md#key-derivation-and-password-hashing-minimums)). |
| Send password | Client | PBKDF2-HMAC-SHA256 with 100000 iterations (fixed). |
| WebAuthn credentials | Authenticator | The public key and counter, as the library stores them. |

Other points:

- The server speaks plain HTTP: TLS is the reverse proxy's job. The connection to PostgreSQL
  verifies the server certificate by default, and SMTP and outbound calls use Go's TLS defaults.
- Identity provider ID tokens are accepted with an asymmetric algorithm (RS, PS, ES or EdDSA; RSA keys
  of 2048 bits or more) and the provider's published keys, and with HMAC only when
  `WARDEND_SSO_ID_TOKEN_HMAC` is set. Both the request to the provider and the one-time code wardend hands the client are bound to a PKCE challenge (S256).
- Public keys of accounts and organizations must be RSA keys of 2048 to 8192 bits.
- The algorithms are fixed in the code, with no version tag on sealed values. wardend has no
  scheduled key rotation and no migration plan for post-quantum algorithms: RSA signatures and
  the clients' own cryptography are not post-quantum safe.

## The security log

Logs are JSON, one object per line, on stderr (`WARDEND_LOG_LEVEL`, [configuration.md](configuration.md#core)).
Every line has `time`, `level` and `msg`. Lines about an account carry `user`, the account's
**id** (a UUID), never the e-mail address, name or any token. `ip` is the client address as the
server sees it (see `WARDEND_TRUSTED_PROXIES`).

| `msg` | Level | Fields | When |
| --- | --- | --- | --- |
| `user logged in` | info | `user`, `method`, `ip` | A login finished. `method` is `password` (also login with device), `webauthn` (passkey), `userapikey` or `sso`. Organization API key logins are not logged apart from the request line. |
| `login failed` | info | `reason`, `ip`, `user` | A password or login-with-device login failed. `reason` is `password`, `auth request` or `unknown user`. `user` is the id of the account the address belongs to and is left out when there is none, so the line for an unknown address has no `user` (the answer to the client is the same either way). |
| `password logins paused after repeated failures` | warn | `until`, `window`, `known_device`, `ip` | A waiting window of the password throttle started. It has no `user`: the address is not logged. |
| `2fa login failed` | info | `user`, `provider`, `ip` | A wrong second factor. `provider` is the number of the type (0 authenticator, 1 e-mail, 2 Duo, 3 YubiKey, 7 WebAuthn, 8 recovery code). |
| `two-step login locked after repeated failures` | warn | `user`, `until`, `ip` | The lockout started; the owner gets a mail. |
| `api key login failed` | info | `user`, `ip` | A wrong personal API key for a known account. |
| `passkey login failed` | info | `ip` | An invalid passkey assertion. |
| `token check failed` | info | `route`, `ip`, `reason`, `user` | A request carried a bearer token the server refused. `user` is present when the token was a valid one for an account. At most ten lines a minute; the next line after a flood has `suppressed`, the number left out. The `request` line of each is always written. |
| `rate limit refused a request` | warn | `route`, `ip`, `req_id`, `user` | A request was answered 429 by a rate limit. `user` is present when the account is known. Throttled like `token check failed`. |
| `refresh token reuse detected, device session ended` | warn | `user`, `device`, `reason`, `ip` | An older refresh token was presented and the device's session ended. |
| `sso refresh refused, session ended` | info | `user`, `device`, `err` | The provider ended the session. |
| `sso: account created`, `sso: identity linked to an existing account` | info | `user`, `ip` | First login with single sign-on. |
| `user registered`, `user deleted` | info | `user`, `ip` for registration | Account created or removed. |
| `admin login`, `admin login failed` | info, warn | `ip` | Admin panel login. |
| `admin action` | info | `action`, `target`, `ip` | A change in the admin panel. `target` is the id of the user or organization it applied to. |
| `new server key: every user was signed out ...` | warn | `keys`, `users`, `signing_key`, `code_key` | A signing or code key was replaced at start, whether it lives in the data directory or in a file named by `WARDEND_RSA_KEY_FILE` / `WARDEND_CODE_KEY_FILE`. `signing_key` and `code_key` say where each came from. |
| `request` | info | `method`, `route`, `status`, `bytes`, `duration_ms`, `ip`, `req_id` | One line per request. `route` is the pattern, not the path. |
| `request error` | info to error | `status`, `method`, `route`, `msg`, `req_id`, `ip`, `err` | An error answer. The client sees `req_id` in the `X-Request-Id` header, so a user can quote it. |

To tie a line to an account, take its `user` value and look it up in the database
(`SELECT email FROM users WHERE uuid = '...'`, or the PostgreSQL equivalent). The admin panel does
not print ids. A logged-in user's own id is the `id` of `GET /api/accounts/profile`. Lines without a
`user` (`login failed` for an unknown address, `passkey login failed`) can be tied to a login attempt only by `ip` and
time, and to the `request` line of the same `req_id`.

Organization audit events are not in the log: they are stored in the database, with the client
address, and shown to organization admins ([above](#what-the-server-stores)).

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

Invalid or unsafe settings stop the server from starting (a setting name the server does not
read only gets a warning, see [configuration.md](configuration.md)); the container runs as a non-root user
on a read-only root filesystem (when you start it that way); the code checks, and has tests for,
object access per user; secrets are compared in constant time; the admin panel is off unless configured and has no
JavaScript. These reduce what a bug can do. They do not make the code audited. The list of
deliberate deviations from the upstream servers is in [differences.md](differences.md).

## Cookies and response headers

Vault clients authenticate with bearer tokens, not cookies. The server sets three cookies, all
`HttpOnly`: the admin panel session and the admin login cookie (`SameSite=Strict`, path
`/admin`) and the cookie of a pending SSO login (`SameSite=Lax`, path `/identity/connect/`).

- **Prefix.** Over an `https://` `WARDEND_DOMAIN` they are `Secure` and carry the `__Secure-`
  prefix, so a browser refuses to accept them from an insecure connection. `__Host-` would be
  stronger (no `Domain`, so a sibling subdomain cannot set them), but it requires `Path=/`, and
  the path scope is worth keeping: the admin cookies are then not sent with every request to the
  web vault and the API on the same origin, and the SSO cookie only travels on the two SSO
  routes. Over an `http://` URL (local development, tests) a prefixed cookie without `Secure`
  would be rejected by browsers, so the plain names are used there. Upgrading changes the names:
  see [upgrading.md](upgrading.md).
- **Admin panel and fetch metadata.** The panel shares its origin with the web vault. Besides the
  `Strict` cookie, the Origin check and the CSRF token, it refuses requests whose `Sec-Fetch-*`
  headers show it embedded or fetched by script, and state-changing requests from another site.
  A cross-site top-level GET navigation is allowed: those pages change nothing, and the session
  cookie is not sent on it, so the visitor sees the login page. Requests without the headers
  (old browsers, `curl`) are not affected by this check, only by the others.
- **Opener policy.** HTML responses send `Cross-Origin-Opener-Policy: same-origin`. The web
  vault, the SSO redirect and the Duo and WebAuthn connector pages do not use `window.opener`
  across origins (they report back by redirect, `BroadcastChannel` or the browser extension's
  content script), and pages framed by a client are not top-level documents.
- **CSP.** `base-uri 'none'`: the shipped web vault has no `<base>` element. `object-src` still
  allows `'self'` and `blob:` (PDF preview of attachments opens a blob document); it can be
  closed once that is checked in a browser.
- **HSTS** is sent with `max-age=31536000` and without `includeSubDomains` or `preload`: the
  server cannot know whether sibling subdomains of the host serve HTTPS, and pinning them would
  lock out services it does not run. A reverse proxy or the operator that knows may add the
  directive (and preload) for the whole domain.
- **No CSP report endpoint.** It would be an unauthenticated write endpoint, to be rate-limited
  and stored, for little value on a self-hosted server whose policy is fixed and tested; browsers
  show violations in their own console.
