-- PostgreSQL twin of migrations/0004_sso.sql (OpenID Connect single sign-on,
-- internal/api/sso, internal/store/sso.go). Text columns compare bytewise
-- (COLLATE "C"), as TEXT does in SQLite; email_verified keeps 0/1/NULL in an
-- INTEGER like every other boolean.

-- An SSO identity (issuer, subject) bound to exactly one user, and a user to
-- at most one identity. Removed with the user.
CREATE TABLE sso_users (
    user_uuid  TEXT COLLATE "C" NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    issuer     TEXT COLLATE "C" NOT NULL,
    subject    TEXT COLLATE "C" NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL,
    UNIQUE (issuer, subject)
);

-- The identity a user was linked to before an admin unlink (see the SQLite
-- migration for why).
CREATE TABLE sso_former_users (
    user_uuid   TEXT COLLATE "C" NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    issuer      TEXT COLLATE "C" NOT NULL,
    subject     TEXT COLLATE "C" NOT NULL,
    unlinked_at TEXT COLLATE "C" NOT NULL
);

-- Logins the provider has completed, from wardend's callback to the token
-- grant. Secrets are hashed or sealed; rows older than ten minutes are purged.
CREATE TABLE sso_auth (
    state_hash                 TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    code_hash                  TEXT COLLATE "C" NOT NULL UNIQUE,
    client_id                  TEXT COLLATE "C" NOT NULL,
    redirect_uri               TEXT COLLATE "C" NOT NULL,
    client_state               TEXT COLLATE "C" NOT NULL,
    client_challenge           TEXT COLLATE "C" NOT NULL,
    issuer                     TEXT COLLATE "C" NOT NULL,
    subject                    TEXT COLLATE "C" NOT NULL,
    email                      TEXT COLLATE "C" NOT NULL,
    email_verified             INTEGER,
    name                       TEXT COLLATE "C" NOT NULL,
    provider_refresh_sealed    TEXT COLLATE "C",
    provider_access_sealed     TEXT COLLATE "C",
    provider_access_expires_at TEXT COLLATE "C",
    created_at                 TEXT COLLATE "C" NOT NULL,
    redeemed_at                TEXT COLLATE "C"
);
CREATE INDEX idx_sso_auth_created ON sso_auth (created_at);

-- The provider session behind a device's SSO refresh token chain. Removed
-- with the device.
CREATE TABLE sso_sessions (
    device_uuid                TEXT COLLATE "C" NOT NULL,
    user_uuid                  TEXT COLLATE "C" NOT NULL,
    provider_refresh_sealed    TEXT COLLATE "C",
    provider_access_sealed     TEXT COLLATE "C",
    provider_access_expires_at TEXT COLLATE "C",
    updated_at                 TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (device_uuid, user_uuid),
    FOREIGN KEY (device_uuid, user_uuid) REFERENCES devices (uuid, user_uuid) ON DELETE CASCADE
);
