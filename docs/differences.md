# Differences from upstream

wardend ports [bitwarden/server](https://github.com/bitwarden/server) and uses
[vaultwarden](https://github.com/dani-garcia/vaultwarden) as the reference for client
behaviour. Where it deliberately differs, or where a change is visible to operators and
users, it is listed here. Code comments at the place of the check say the same.

"Upstream" means bitwarden/server unless vaultwarden is named.

## Stricter than upstream

| What | How it differs | Why |
| --- | --- | --- |
| Email addresses | The whole address must be ASCII. An internationalised domain is entered in punycode (`xn--...`). Upstream accepts Unicode letters in the domain. Stored addresses are not re-checked. | Look-alike accounts next to a real address, and different salts from different lowercasing. |
| Encrypted strings | The type header must be decimal digits (upstream also accepts enum names, whitespace and sign forms). The cipher `key` and the legacy private key are checked too, which upstream does not annotate. Checked on write only. | Wrapped key material must not be malformed or MAC-less. |
| Confirming a member | The role hierarchy applies: Owners confirm everyone, Admins everyone but Owners, Custom members with "manage users" only Users and Custom members. Upstream lets anyone who may manage users confirm any role. | Same rule as every other member action. |
| Account recovery | Needs the Single organization policy (as upstream) and is also refused for a member of several organizations, although that policy exempts Owners and Admins. | Recovery must not reach into other organizations. |
| Emergency access | A cooling-off (`WARDEND_EMERGENCY_ACCESS_MIN_DELAY`, 24h) applies after a contact is confirmed or gains access, and the grantor is mailed at every step toward access. Changing the master password or deauthorizing sessions cancels pending recoveries. Neither exists upstream. | Official clients send no master password on these routes, so a stolen access token could otherwise set up a takeover in seconds. |
| Registering through an emergency invite | With mail enabled and signups closed, an invited address registers only through the invite link or the mailed verification flow. | Proof of the address. |
| Email change | Starting an email change answers the same for registered and free addresses, takes at least one second, and mails the owner of a registered address a notice. vaultwarden answers 400 for a registered address. | No account enumeration. |
| Hide passwords | A member with "edit, except passwords" cannot change the password, TOTP, passkeys, hidden fields or password history of an item (edits to them are ignored), and cannot change the cipher key or the item type. vaultwarden has no such guard; upstream guards fewer fields. Reading is not redacted: as upstream, the server sends the full item with `viewPassword=false` and the clients hide it. | A member who may not see a credential must not replace it. |
| Directory import | New members that violate a join policy (Single organization of another organization, two-step login of this one) are created as Invited, not Accepted. Only on instances without mail. | The same checks as an interactive invite. |
| Member list and group details | The member list needs Manage users (Owner, Admin, Custom with the permission); Manage account recovery gets only recovery-enrolled members; group details need Manage users or Manage groups. Access to all collections (a legacy Manager) grants none of these. Reduced "mini-details" stay for roles that share collections, run reports or recover accounts; unlike upstream a plain member gets 403 there. | Access to collections is not a member directory (2FA state, recovery enrolment, group and collection assignments). |
| Connector pages | Each `*connector.html` page of the web vault gets its own CSP (scripts only from the page's own origin plus a hash for any inline script in the served file, no frames, forms, objects or base URI, `connect-src 'self'`). Only `webauthn-connector.html` may be framed (web vault, browser extensions, desktop app, `WARDEND_ALLOWED_IFRAME_ANCESTORS`); the others send `frame-ancestors 'none'` and `X-Frame-Options: DENY`. | Upstream (nginx) and vaultwarden serve them with no CSP and no framing header. A page name this build does not know gets the framing policy of the WebAuthn page and may frame Duo, but never third-party scripts. |
| Icons | Only a decoded and re-encoded image is cached and served (animated GIFs become their first frame, JPEG is re-encoded at quality 90, SVG is refused). `WARDEND_ICON_DENY_REGEX` applies to every host contacted. | The icon endpoint must not relay attacker-chosen bytes. |

## Operator-visible behaviour

| What | How it behaves | Why |
| --- | --- | --- |
| `/events/collect` | The client date is ignored; events carry the server receipt time. Events uploaded late by an offline client show the upload time. | The audit trail cannot be back-dated. |
| Collection access | "Manage" cannot be combined with "read only" or "hide passwords" (400, as upstream). Stored rows are untouched. | The combination grants more than it looks like. |
| Policy dependencies | Account recovery, Session timeout, Default URI match detection, Vault banner and Activate fill assist need Single organization. Single organization cannot be turned off while one of them is on (400). Existing inconsistent organizations are not repaired. | As upstream. |
| Single organization | The policy of other organizations is evaluated when a member is invited, accepted, confirmed or restored as Admin or Owner. Admins and Owners of those other organizations are exempt. | As upstream. |
| My Items | An item cannot be put into another member's My Items collection, whatever the role. | Planted items would look like the member's own. |
| Key rotation | A rotation that races with a change from another session of the account answers 409 and is retried after a sync. Writes of personal items from a session whose security stamp changed meanwhile answer 401. | No item stays under the old key. |
| Member changes | Concurrent changes to one membership answer 409 ("reload and try again") instead of overwriting each other. | Revocation and demotion cannot be undone by the target. |
| Security stamp rotation | Login-with-device approvals and 2FA "remember this device" tokens end whenever the stamp rotates (password, KDF, email or key change, deauthorize). Only the newest pending request of a device can be approved. | A password change must end other sessions. |
| Email login code | Bound to the device that asked for it; `send-email-login` needs a `deviceIdentifier`. | A code mailed for one login cannot finish another. |
| New-device mail | With `WARDEND_REQUIRE_DEVICE_EMAIL`, a device whose notice mail could not be sent is not stored; the login is refused and a retry is a new device again. | The setting must not be bypassed by a mail failure. |
| Second-factor guesses | Counted before they are compared, so parallel requests cannot exceed the lockout threshold. | See `WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD`. |
| Send e-mail code | A code is void after 3 wrong guesses (counted before the compare); a new code has to be requested. The per-client and per-Send rate budgets stay. | The other mailed codes work the same way. |
| Sends | An edit that names no auth type and carries no password or emails keeps the stored protection. A reachable protected Send names its protection type, as upstream; every unreachable Send answers like an unknown id. | Older clients never hold the secret. |
| Attachments | Adding an attachment from an out-of-date copy of the item is refused (400), like item updates. File names and keys must be encrypted strings. | No undecryptable attachments. |
| Public keys | The account public key (registration, `POST /api/accounts/keys`, key rotation) and the organization public key (create, `POST /api/organizations/{id}/keys`) must be base64 of an RSA SubjectPublicKeyInfo of 2048 to 8192 bits, at most 2048 characters. Upstream stores any string. Keys stored before the check are served as they are, and a rotation that resends the stored key is accepted. | A private key or a blob in the field is never served to other users, and members never encrypt to something that is not a key. |
| Typed members of items | Dates (passkey creation date, password revision date, history dates), booleans (autofill on page load, HTTP authentication), enums (URI match 0-5, custom field type 0-3, secure note type 0) and the linked id of a custom field must have their type, as upstream binds them (400 otherwise); numeric strings are accepted for enums. A row stored before this renders a wrong value as null in sync (an unparseable history date as the epoch). vaultwarden stores and serves them as sent. | One collection editor must not be able to break the clients of every member of a collection. |
| Notification context id | A websocket frame or push message carries the acting device identifier (`ContextId`, `identifier`) only to the user who owns that device; other recipients of an organization change get null. | The identifier is a capability (clear-token, login with device); clients use it only to skip their own change. |
| Enabling the two-step login or single organization policy | The policy is saved first; non-compliant members are revoked and mailed afterwards. Upstream revokes before it saves. | A save that fails must not leave members revoked and told so for a policy that is not on. |
