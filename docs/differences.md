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
| Icons | Only a decoded and re-encoded image is cached and served (animated GIFs become their first frame, JPEG is re-encoded at quality 90, SVG is refused). `WARDEND_ICON_DENY_REGEX` applies to every host contacted. | The icon endpoint must not relay attacker-chosen bytes. |
| SSO: linking by email | `WARDEND_SSO_SIGNUPS_MATCH_EMAIL` is off by default (vaultwarden: on). A first SSO login whose email belongs to an existing account is refused; with matching on, the provider must say `email_verified: true` (or `WARDEND_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION`). | Whoever controls an identity at the provider with someone's address must not get their account. |
| SSO: new accounts | A first SSO login creates an account only when the provider says the email is verified (unless unknown verification is allowed); the address counts as verified only when the provider said so. vaultwarden marks every SSO account verified. | The address is the account's identity for invitations and mail. |
| SSO-only and registration | With `WARDEND_SSO_ONLY`, registration and the registration mail are refused; accounts come from the provider. Passkeys cannot be created; password and passkey sessions end at their next refresh. | No way around the provider. |
| SSO: ID tokens | Signed with an asymmetric algorithm the provider announces, key from its JWKS; HMAC only with `WARDEND_SSO_ID_TOKEN_HMAC`. `iss`, `aud`, `azp`, `exp`, `iat` (at most 10 minutes old, 1 minute skew), `nonce` and the RFC 9207 `iss` callback parameter are checked; the discovery `issuer` must equal `WARDEND_SSO_AUTHORITY` exactly. `WARDEND_SSO_AUDIENCE_TRUSTED` must match a whole audience (vaultwarden: anywhere). | Token substitution and issuer mix-up. |
| SSO: provider code | wardend redeems the provider's code in the callback and hands the client a one-time code of its own, bound to the client id, redirect URI and the client's PKCE challenge, valid 10 minutes. The callback must come from the browser that started the login (a cookie). vaultwarden passes a wrapped provider code to the client. | Code injection and login CSRF; the provider code never reaches the client. |
| SSO: redirect URIs | Only the official clients' redirect URIs (web and browser extension: `<domain>/sso-connector.html`; desktop: `bitwarden://sso-callback` or `http://localhost:8065`-`8070`; mobile: `bitwarden://sso-callback`; CLI: `http://localhost:8065`-`8070`). | No open redirect. |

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
| Sends | An edit that names no auth type and carries no password or emails keeps the stored protection. A reachable protected Send names its protection type, as upstream; every unreachable Send answers like an unknown id. | Older clients never hold the secret. |
| Attachments | Adding an attachment from an out-of-date copy of the item is refused (400), like item updates. File names and keys must be encrypted strings. | No undecryptable attachments. |
| SSO: one provider | The organization identifier the clients ask for is ignored; `POST /api/organizations/domain/sso/verified` answers without authentication (as upstream) with a fixed identifier for every email while SSO is on. | One provider per instance, as vaultwarden. |
| SSO: provider session | With `WARDEND_SSO_AUTH_ONLY_NOT_SESSION=false` the provider session is checked at each refresh of the wardend login, so a logout at the provider takes effect within `WARDEND_ACCESS_TOKEN_LIFETIME`. A provider that is down answers 503 and keeps the session. Unlinking an identity in the admin panel ends its sessions at their next refresh. | As vaultwarden. |
| SSO: email at the provider | A changed email at the provider does not change the account's email (logged). | As vaultwarden; the email is the salt of the master key. |
| SSO: organization invitations | Setting the first master password of an SSO account does not accept the address's pending organization invitations (vaultwarden accepts them); they stay Invited until the user accepts them. An invitation still lets the address sign up when SSO signups are closed. | Joining an organization needs the user's consent, not only a login at the provider. |
| SSO: flow pages | `/identity/connect/authorize` and `/identity/connect/oidc-signin` answer with `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store` and `default-src 'none'`. ID tokens with an `at_hash` must match the access token. | The redirects carry state and codes in their URLs. |
| Notification context id | A websocket frame or push message carries the acting device identifier (`ContextId`, `identifier`) only to the user who owns that device; other recipients of an organization change get null. | The identifier is a capability (clear-token, login with device); clients use it only to skip their own change. |
