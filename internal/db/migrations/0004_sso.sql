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

-- Logins in flight, from /identity/connect/authorize to the token grant.
-- Secrets are hashed (state, browser binding, nonce, wardend's one-time
-- code) or sealed (the PKCE verifier and provider tokens, which wardend
-- has to send back). Rows older than ten minutes are dead and purged.
CREATE TABLE sso_auth (
    state_hash                 TEXT    NOT NULL PRIMARY KEY, -- SHA-256 of the state sent to the provider
    binding_hash               TEXT    NOT NULL,             -- SHA-256 of the browser binding cookie
    nonce_hash                 TEXT    NOT NULL,             -- SHA-256 of the ID token nonce
    verifier_sealed            TEXT    NOT NULL,             -- PKCE verifier towards the provider
    client_id                  TEXT    NOT NULL,             -- Bitwarden client: web, browser, desktop, mobile, cli
    redirect_uri               TEXT    NOT NULL,
    client_state               TEXT    NOT NULL,             -- the client's state, handed back unchanged
    client_challenge           TEXT    NOT NULL,             -- the client's PKCE S256 challenge
    code_hash                  TEXT,                         -- SHA-256 of wardend's one-time code, set at the callback
    failed                     INTEGER NOT NULL DEFAULT 0,   -- the provider refused or its answer failed validation
    issuer                     TEXT,
    subject                    TEXT,
    email                      TEXT,
    email_verified             INTEGER,                      -- NULL: the provider did not say
    name                       TEXT,
    provider_refresh_sealed    TEXT,
    provider_access_sealed     TEXT,
    provider_access_expires_at TEXT,
    created_at                 TEXT    NOT NULL,
    callback_at                TEXT
);
CREATE UNIQUE INDEX idx_sso_auth_code ON sso_auth (code_hash);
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
