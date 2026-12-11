-- OpenID Connect single sign-on (internal/api/sso, internal/store/sso.go).

-- An SSO identity (issuer, subject) bound to exactly one user, and a user to
-- at most one identity. Removed with the user.
CREATE TABLE sso_users (
    user_uuid  TEXT NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    issuer     TEXT NOT NULL,
    subject    TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (issuer, subject)
);

-- The identity a user was linked to before an admin unlink. An account
-- without keys otherwise looks like an invited placeholder, which any
-- verified identity with its address may link; once it had an identity,
-- only that identity may (or match by email, as for a real account).
CREATE TABLE sso_former_users (
    user_uuid   TEXT NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    issuer      TEXT NOT NULL,
    subject     TEXT NOT NULL,
    unlinked_at TEXT NOT NULL
);

-- Logins the provider has completed, from wardend's callback to the token
-- grant. Nothing is stored at /identity/connect/authorize (the pending
-- login travels sealed in a browser cookie), so a row exists only after a
-- real login at the provider. The row also makes the provider state single
-- use. Secrets are hashed (state, wardend's one-time code) or sealed
-- (provider tokens). Rows older than ten minutes are dead and purged.
CREATE TABLE sso_auth (
    state_hash                 TEXT    NOT NULL PRIMARY KEY, -- SHA-256 of the state sent to the provider
    code_hash                  TEXT    NOT NULL UNIQUE,      -- SHA-256 of wardend's one-time code
    client_id                  TEXT    NOT NULL,             -- Bitwarden client: web, browser, desktop, mobile, cli
    redirect_uri               TEXT    NOT NULL,
    client_state               TEXT    NOT NULL,             -- the client's state, handed back unchanged
    client_challenge           TEXT    NOT NULL,             -- the client's PKCE S256 challenge
    issuer                     TEXT    NOT NULL,
    subject                    TEXT    NOT NULL,
    email                      TEXT    NOT NULL,
    email_verified             INTEGER,                      -- NULL: the provider did not say
    name                       TEXT    NOT NULL,
    provider_refresh_sealed    TEXT,
    provider_access_sealed     TEXT,
    provider_access_expires_at TEXT,
    created_at                 TEXT    NOT NULL,
    redeemed_at                TEXT                          -- set when the code was exchanged for tokens
);
CREATE INDEX idx_sso_auth_created ON sso_auth (created_at);

-- The provider session behind a device's SSO refresh token chain
-- (WARDEND_SSO_AUTH_ONLY_NOT_SESSION=false). Removed with the device.
CREATE TABLE sso_sessions (
    device_uuid                TEXT NOT NULL,
    user_uuid                  TEXT NOT NULL,
    provider_refresh_sealed    TEXT,
    provider_access_sealed     TEXT,
    provider_access_expires_at TEXT,
    updated_at                 TEXT NOT NULL,
    PRIMARY KEY (device_uuid, user_uuid),
    FOREIGN KEY (device_uuid, user_uuid) REFERENCES devices (uuid, user_uuid) ON DELETE CASCADE
);
