---
name: security-review-wardend
description: Review a wardend change or the whole tree for security flaws using the failure classes this codebase has actually had. Use when the user says "security review", "review this for security", "is this safe to merge", before a release, and for any pull request that touches authentication, tokens, rate limits, object access in vault/orgs/sends/emergency, outbound HTTP, mail, file storage, the admin panel or the workflows. Complements the generic /security-review with the project's own checklist.
---

# security-review-wardend

This server stores people's encrypted vaults. The checklist below is not generic advice:
every item is a class of bug that was found in this repository by review, with a
reproducing test, after the code already passed its own tests. Read `CLAUDE.md` first;
its Rules section states the invariants.

## How to review

1. Scope by surface, one pass each, and do not mix them: **authentication and sessions**
   (`auth`, `crypto`, `httpx`, `identity`, `accounts`, `twofactor`, `notify`),
   **object authorization** (`vault`, `orgs`, `sends`, `emergency`, their store files),
   **edge** (`admin`, `icons`, `web`, `mail`, `storage`, `cmd`), **pipelines**
   (`.github/workflows`, `scripts/upstream`, `.upstream`). For a whole-tree review run
   them as separate read-only reviewers; a reviewer handed all four finds less.
2. Build the route table for the scope (`routes_test.go` enumerates every route) and trace
   each handler to its SQL. Pattern-matching finds little here; request sequences do.
3. Confirm every finding with a test through `internal/testutil` (two users, two
   organizations, parallel requests) before reporting it. The test becomes the regression
   test of the fix. Report file:line, the request sequence, what the attacker gains, and
   a specific fix. No style findings, nothing without a concrete path.
4. Reviewers do not edit. Fixes are a separate step, one commit per finding.

## Failure classes seen here

- **Stale write.** A row is loaded, something slow happens (mail, another request), and the
  whole row is written back. Seen: the emergency-access job approved a takeover the grantor
  had just rejected. Look for any `Save*`/`Update*` that writes columns the decision did not
  depend on. Fix: one narrow guarded `UPDATE`.
- **Check, then charge.** `Blocked()` is read, the expensive check runs, and the limiter is
  charged only on failure, so N parallel guesses all pass. Seen: Send passwords, OTP
  attempts. Fix: charge before checking, refund on success.
- **Announced size trusted.** Quota checked against the size the client announces, not the
  bytes stored. Seen: Sends and attachments, also as a race between parallel uploads.
- **Lockout as a weapon.** A per-account limiter that also rejects the owner. Seen: 30
  failed logins a minute locked the victim out. Limits that reject must be keyed so an
  attacker only blocks themselves.
- **Fast hash on a short code.** `crypto.HashToken` (SHA-256) on a 6-digit code. Short or
  client-chosen secrets use `crypto.HashCode` (keyed, key outside the database).
- **A weaker credential accepted in place of a stronger one.** Seen: a mailed OTP accepted
  instead of the master password; a stolen access token turned into a refresh token through
  a self-approved login-with-device request. For every path into `identity.CompleteLogin`
  ask what the caller proved.
- **Credentials that outlive revocation.** API keys, passkeys, remember tokens and refresh
  chains after password change or "deauthorize sessions"; refresh reuse without detection.
- **Enumeration by timing or shape.** One branch sleeps and mails, the other returns at
  once. Unauthenticated mail goes through `d.MailUniformly`.
- **Unauthenticated cost.** A body buffered before any limiter, an Argon2 or PBKDF2 hash per
  anonymous request, a cache or queue an anonymous caller can fill (icon cache on the data
  volume, mail queue starving 2FA codes, websocket slots).
- **Leftover grants.** Membership removed by raw SQL while collection or group assignments
  stay and come back when the user is re-added. Delete through the one code path.
- **Role and tenant edges in orgs.** Org id in the path versus the object's real org; bulk
  endpoints that validate only some ids; Custom members granting what they do not hold;
  last owner; revoked or unconfirmed members; groups honoured while the feature is off.
- **Hidden passwords leaking sideways.** A hide-passwords collection must stay hidden in
  sync, details, export, events and emergency view, and through moving the cipher.
- **SSRF.** Outbound HTTP to a host a user influences goes through the icons client; check
  at dial time, every redirect hop, no proxy from the environment, size cap after
  decompression. Operator-configured hosts are validated at startup instead.
- **Validation on the happy path only.** Encrypted values, email addresses or key blobs checked
  on some routes and not on the sibling that stores the same field (attachments, import,
  rotation, send edits). Look at every writer of a column, not the one handler.
- **Rotation and write racing.** A key rotation compared against a listing read before its
  transaction, while another session still writes items under the old key. Writes of personal
  vault data check the security stamp in their own transaction (`Store.RequireStamp`).
- **Cooling-off missing on token-only routes.** Official clients send no master password on
  invite, confirm or approve routes, so a stolen access token alone can arm a takeover.
  Delay it, notify the owner, and let a stamp rotation cancel it.
- **Policy edges.** A role exemption that also skips other organizations' policies; a
  bulk or directory path that skips the join checks the interactive path runs; a policy that
  can be switched off while another depends on it.
- **Mail failure that leaves state.** A device or token stored before the mail that must
  announce it; a refused login whose retry then looks like a known device.
- **Relays and reflected bytes.** Anything cached and served from a remote body (icons) must
  be re-encoded by the server; a deny list applies to every host the client contacts, not
  only the first.
- **Client-supplied times and ids in audit data.** Event dates come from the server clock.
- **Silent downgrade of protection on edit.** An update body from an older client that names
  no protection (Send password, hidden fields, access flags) must keep the stored value.
- **Test-only switches reachable in production.** Hooks that relax a check must be settable
  from Go test code only, never from config or environment.

## Pipelines

`upstream-sync.yml` feeds third-party commit text to an AI agent. Assume the text is
hostile. Ask for each step: what can code the agent wrote execute, with which secrets and
which network, and what later step or job trusts a file it left behind (`.git/config`
filters, binaries in `$RUNNER_TEMP`, `$GITHUB_ENV`, caches the release restores). The
privileged job must only handle data it re-derives from a clean checkout. A network-only
sandbox was escaped here through a git filter; see `docs/upstream-sync.md` for the current
model and its stated limits. For the other workflows: no `pull_request_target`, actions
pinned by SHA, release builds use no shared cache, and the digest that is signed is the
digest that was scanned.
