-- Complete initial schema, modelled on vaultwarden's final SQLite schema.
--
-- Conventions:
--   * ids are UUIDv4 TEXT; timestamps are UTC RFC 3339 TEXT; booleans are INTEGER 0/1.
--   * Secrets that are compared, never shown again (refresh tokens, API keys,
--     2FA remember tokens, emailed codes, auth request access codes) are
--     stored as hex SHA-256 (crypto.HashToken), never in clear.
--   * Foreign keys cascade where the child has no meaning without the parent,
--     so deleting a user or an organization cannot leave orphans. Upstream
--     deletes children by hand; here the database enforces it.
--   * Columns differing from upstream are marked "wardend:".

CREATE TABLE users (
    uuid                   TEXT    NOT NULL PRIMARY KEY,
    enabled                INTEGER NOT NULL DEFAULT 1,
    created_at             TEXT    NOT NULL,
    updated_at             TEXT    NOT NULL, -- doubles as the account revision date
    verified_at            TEXT,
    last_verifying_at      TEXT,
    login_verify_count     INTEGER NOT NULL DEFAULT 0,
    email                  TEXT    NOT NULL COLLATE NOCASE UNIQUE, -- stored lowercase
    email_new              TEXT,
    email_new_token        TEXT,    -- wardend: SHA-256 of the emailed code
    email_new_token_expires_at TEXT, -- wardend: codes expire
    name                   TEXT    NOT NULL,
    password_hash          BLOB    NOT NULL, -- PBKDF2-SHA256 of the client hash; empty for invited users
    salt                   BLOB    NOT NULL,
    password_iterations    INTEGER NOT NULL,
    password_hint          TEXT,
    akey                   TEXT    NOT NULL DEFAULT '', -- user key wrapped with the master key
    private_key            TEXT,
    public_key             TEXT,
    totp_recover           TEXT,    -- wardend: SHA-256 of the 2FA recovery code
    security_stamp         TEXT    NOT NULL,
    stamp_exception        TEXT,
    equivalent_domains     TEXT    NOT NULL DEFAULT '[]',
    excluded_globals       TEXT    NOT NULL DEFAULT '[]',
    client_kdf_type        INTEGER NOT NULL DEFAULT 0,
    client_kdf_iter        INTEGER NOT NULL,
    client_kdf_memory      INTEGER,
    client_kdf_parallelism INTEGER,
    api_key                TEXT,    -- wardend: SHA-256 of the personal API key
    avatar_color           TEXT,
    external_id            TEXT,
    key_id                 TEXT,
    signed_public_key      TEXT,
    security_state         TEXT,
    security_version       INTEGER,
    v2_upgrade_token       TEXT,
    -- Incremented by every full-row update (store.UpdateUser), which only
    -- writes when the version is still the one it read. Prevents a slow
    -- request from writing back a stale stamp/password after a change.
    row_version            INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE user_signature_key_pairs (
    uuid                TEXT    NOT NULL PRIMARY KEY,
    user_uuid           TEXT    NOT NULL UNIQUE REFERENCES users (uuid) ON DELETE CASCADE,
    signature_algorithm INTEGER NOT NULL, -- 0 = ed25519, 1 = mldsa44
    signing_key         TEXT    NOT NULL,
    verifying_key       TEXT    NOT NULL,
    created_at          TEXT    NOT NULL,
    updated_at          TEXT    NOT NULL
);

-- Admin or org invitations of an email without an account yet.
CREATE TABLE invitations (
    email TEXT NOT NULL PRIMARY KEY COLLATE NOCASE
);

CREATE TABLE devices (
    uuid                  TEXT    NOT NULL, -- client-chosen device identifier
    user_uuid             TEXT    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    created_at            TEXT    NOT NULL,
    updated_at            TEXT    NOT NULL,
    name                  TEXT    NOT NULL,
    atype                 INTEGER NOT NULL,
    push_uuid             TEXT,
    push_token            TEXT,
    refresh_token         TEXT    NOT NULL DEFAULT '', -- wardend: SHA-256 of the refresh token, '' = none
    refresh_token_prev    TEXT    NOT NULL DEFAULT '', -- wardend: previous generation, see store.RotateRefreshToken
    refresh_expires_at    TEXT,                        -- wardend
    refresh_scope         TEXT,                        -- wardend: auth method the refresh token was issued for
    refresh_stamp         TEXT    NOT NULL DEFAULT '', -- wardend: user security stamp the chain was issued under
    twofactor_remember    TEXT,                        -- wardend: SHA-256 of the remember token
    encrypted_private_key TEXT,
    encrypted_public_key  TEXT,
    encrypted_user_key    TEXT,
    PRIMARY KEY (uuid, user_uuid)
);
CREATE INDEX idx_devices_user ON devices (user_uuid);
CREATE INDEX idx_devices_refresh ON devices (refresh_token) WHERE refresh_token <> '';
CREATE INDEX idx_devices_refresh_prev ON devices (refresh_token_prev) WHERE refresh_token_prev <> '';

CREATE TABLE twofactor (
    uuid      TEXT    NOT NULL PRIMARY KEY,
    user_uuid TEXT    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    atype     INTEGER NOT NULL,
    enabled   INTEGER NOT NULL,
    data      TEXT    NOT NULL,
    last_used INTEGER NOT NULL DEFAULT 0,
    UNIQUE (user_uuid, atype)
);

CREATE TABLE twofactor_incomplete (
    user_uuid   TEXT    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    device_uuid TEXT    NOT NULL,
    device_name TEXT    NOT NULL,
    device_type INTEGER NOT NULL,
    login_time  TEXT    NOT NULL,
    ip_address  TEXT    NOT NULL,
    PRIMARY KEY (user_uuid, device_uuid)
);

CREATE TABLE twofactor_duo_ctx (
    state      TEXT    NOT NULL PRIMARY KEY,
    user_email TEXT    NOT NULL,
    nonce      TEXT    NOT NULL,
    exp        INTEGER NOT NULL
);

-- Passkeys used for login (not 2FA WebAuthn, which lives in twofactor.data).
CREATE TABLE webauthn_credentials (
    uuid                     TEXT    NOT NULL PRIMARY KEY,
    user_uuid                TEXT    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    name                     TEXT    NOT NULL,
    credential_id            TEXT    NOT NULL,
    credential               TEXT    NOT NULL,
    supports_prf             INTEGER NOT NULL,
    encrypted_user_key       TEXT,
    encrypted_public_key     TEXT,
    encrypted_private_key    TEXT,
    last_challenge_issued_at INTEGER,
    created_at               TEXT    NOT NULL,
    updated_at               TEXT    NOT NULL,
    UNIQUE (user_uuid, credential_id)
);

CREATE TABLE organizations (
    uuid          TEXT NOT NULL PRIMARY KEY,
    name          TEXT NOT NULL,
    billing_email TEXT NOT NULL,
    private_key   TEXT,
    public_key    TEXT,
    key_id        TEXT
);

CREATE TABLE organization_api_key (
    uuid          TEXT    NOT NULL,
    org_uuid      TEXT    NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    atype         INTEGER NOT NULL,
    api_key       TEXT    NOT NULL, -- wardend: SHA-256 of the key
    revision_date TEXT    NOT NULL,
    PRIMARY KEY (uuid, org_uuid)
);

-- Memberships ("users_organizations" upstream).
CREATE TABLE users_organizations (
    uuid                   TEXT    NOT NULL PRIMARY KEY,
    user_uuid              TEXT    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    org_uuid               TEXT    NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    invited_by_email       TEXT,
    access_all             INTEGER NOT NULL DEFAULT 0,
    akey                   TEXT    NOT NULL DEFAULT '',
    status                 INTEGER NOT NULL, -- -1 revoked, 0 invited, 1 accepted, 2 confirmed
    atype                  INTEGER NOT NULL, -- 0 owner, 1 admin, 2 user, 3 manager, 4 custom
    reset_password_key     TEXT,
    external_id            TEXT,
    manage_users           INTEGER NOT NULL DEFAULT 0,
    manage_groups          INTEGER NOT NULL DEFAULT 0,
    manage_policies        INTEGER NOT NULL DEFAULT 0,
    create_new_collections INTEGER NOT NULL DEFAULT 0,
    edit_any_collection    INTEGER NOT NULL DEFAULT 0,
    delete_any_collection  INTEGER NOT NULL DEFAULT 0,
    access_event_logs      INTEGER NOT NULL DEFAULT 0,
    access_import_export   INTEGER NOT NULL DEFAULT 0,
    access_reports         INTEGER NOT NULL DEFAULT 0,
    manage_reset_password  INTEGER NOT NULL DEFAULT 0,
    v2_upgrade_token       TEXT,
    UNIQUE (user_uuid, org_uuid)
);
CREATE INDEX idx_users_organizations_org ON users_organizations (org_uuid);

CREATE TABLE collections (
    uuid                          TEXT NOT NULL PRIMARY KEY,
    org_uuid                      TEXT NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    name                          TEXT NOT NULL,
    external_id                   TEXT,
    default_user_uuid             TEXT REFERENCES users (uuid) ON DELETE SET NULL,
    default_user_collection_email TEXT
);
CREATE INDEX idx_collections_org ON collections (org_uuid);

CREATE TABLE users_collections (
    user_uuid       TEXT    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    collection_uuid TEXT    NOT NULL REFERENCES collections (uuid) ON DELETE CASCADE,
    read_only       INTEGER NOT NULL DEFAULT 0,
    hide_passwords  INTEGER NOT NULL DEFAULT 0,
    manage          INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_uuid, collection_uuid)
);
CREATE INDEX idx_users_collections_collection ON users_collections (collection_uuid);

CREATE TABLE groups (
    uuid               TEXT    NOT NULL PRIMARY KEY,
    organizations_uuid TEXT    NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    name               TEXT    NOT NULL,
    access_all         INTEGER NOT NULL DEFAULT 0,
    external_id        TEXT,
    creation_date      TEXT    NOT NULL,
    revision_date      TEXT    NOT NULL
);
CREATE INDEX idx_groups_org ON groups (organizations_uuid);

CREATE TABLE groups_users (
    groups_uuid              TEXT NOT NULL REFERENCES groups (uuid) ON DELETE CASCADE,
    users_organizations_uuid TEXT NOT NULL REFERENCES users_organizations (uuid) ON DELETE CASCADE,
    PRIMARY KEY (groups_uuid, users_organizations_uuid)
);
CREATE INDEX idx_groups_users_member ON groups_users (users_organizations_uuid);

CREATE TABLE collections_groups (
    collections_uuid TEXT    NOT NULL REFERENCES collections (uuid) ON DELETE CASCADE,
    groups_uuid      TEXT    NOT NULL REFERENCES groups (uuid) ON DELETE CASCADE,
    read_only        INTEGER NOT NULL DEFAULT 0,
    hide_passwords   INTEGER NOT NULL DEFAULT 0,
    manage           INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (collections_uuid, groups_uuid)
);
CREATE INDEX idx_collections_groups_group ON collections_groups (groups_uuid);

CREATE TABLE org_policies (
    uuid          TEXT    NOT NULL PRIMARY KEY,
    org_uuid      TEXT    NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    atype         INTEGER NOT NULL,
    enabled       INTEGER NOT NULL,
    data          TEXT    NOT NULL,
    revision_date TEXT    NOT NULL,
    UNIQUE (org_uuid, atype)
);

CREATE TABLE folders (
    uuid       TEXT NOT NULL PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    user_uuid  TEXT NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    name       TEXT NOT NULL
);
CREATE INDEX idx_folders_user ON folders (user_uuid);

-- A cipher belongs to exactly one user or one organization.
CREATE TABLE ciphers (
    uuid              TEXT    NOT NULL PRIMARY KEY,
    created_at        TEXT    NOT NULL,
    updated_at        TEXT    NOT NULL,
    user_uuid         TEXT    REFERENCES users (uuid) ON DELETE CASCADE,
    organization_uuid TEXT    REFERENCES organizations (uuid) ON DELETE CASCADE,
    key               TEXT,
    atype             INTEGER NOT NULL,
    name              TEXT    NOT NULL,
    notes             TEXT,
    fields            TEXT,
    data              TEXT    NOT NULL,
    password_history  TEXT,
    deleted_at        TEXT,
    reprompt          INTEGER,
    CHECK ((user_uuid IS NULL) <> (organization_uuid IS NULL))
);
CREATE INDEX idx_ciphers_user ON ciphers (user_uuid);
CREATE INDEX idx_ciphers_org ON ciphers (organization_uuid);

CREATE TABLE folders_ciphers (
    cipher_uuid TEXT NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    folder_uuid TEXT NOT NULL REFERENCES folders (uuid) ON DELETE CASCADE,
    PRIMARY KEY (cipher_uuid, folder_uuid)
);
CREATE INDEX idx_folders_ciphers_folder ON folders_ciphers (folder_uuid);

CREATE TABLE ciphers_collections (
    cipher_uuid     TEXT NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    collection_uuid TEXT NOT NULL REFERENCES collections (uuid) ON DELETE CASCADE,
    PRIMARY KEY (cipher_uuid, collection_uuid)
);
CREATE INDEX idx_ciphers_collections_collection ON ciphers_collections (collection_uuid);

CREATE TABLE favorites (
    user_uuid   TEXT NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    cipher_uuid TEXT NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    PRIMARY KEY (user_uuid, cipher_uuid)
);
CREATE INDEX idx_favorites_cipher ON favorites (cipher_uuid);

CREATE TABLE archives (
    user_uuid   TEXT NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    cipher_uuid TEXT NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    archived_at TEXT NOT NULL,
    PRIMARY KEY (user_uuid, cipher_uuid)
);
CREATE INDEX idx_archives_cipher ON archives (cipher_uuid);

-- Files live in storage area "attachments" under <cipher_uuid>/<id>.
CREATE TABLE attachments (
    id          TEXT    NOT NULL PRIMARY KEY,
    cipher_uuid TEXT    NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    file_name   TEXT    NOT NULL,
    file_size   INTEGER NOT NULL,
    akey        TEXT
);
CREATE INDEX idx_attachments_cipher ON attachments (cipher_uuid);

CREATE TABLE sends (
    uuid             TEXT    NOT NULL PRIMARY KEY,
    user_uuid        TEXT    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    name             TEXT    NOT NULL,
    notes            TEXT,
    atype            INTEGER NOT NULL,
    auth_type        INTEGER NOT NULL DEFAULT 2, -- 0 email otp, 1 password, 2 none
    data             TEXT    NOT NULL,
    akey             TEXT    NOT NULL,
    password_hash    BLOB,
    password_salt    BLOB,
    password_iter    INTEGER,
    max_access_count INTEGER,
    access_count     INTEGER NOT NULL DEFAULT 0,
    emails           TEXT,
    creation_date    TEXT    NOT NULL,
    revision_date    TEXT    NOT NULL,
    expiration_date  TEXT,
    deletion_date    TEXT    NOT NULL,
    disabled         INTEGER NOT NULL DEFAULT 0,
    hide_email       INTEGER
);
CREATE INDEX idx_sends_user ON sends (user_uuid);
CREATE INDEX idx_sends_deletion ON sends (deletion_date);

CREATE TABLE sends_otp (
    send_uuid       TEXT NOT NULL REFERENCES sends (uuid) ON DELETE CASCADE,
    email           TEXT NOT NULL COLLATE NOCASE,
    code            TEXT NOT NULL, -- wardend: SHA-256 of the code
    creation_date   TEXT NOT NULL,
    revision_date   TEXT NOT NULL,
    expiration_date TEXT NOT NULL,
    PRIMARY KEY (send_uuid, email)
);

CREATE TABLE emergency_access (
    uuid                  TEXT    NOT NULL PRIMARY KEY,
    grantor_uuid          TEXT    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    grantee_uuid          TEXT    REFERENCES users (uuid) ON DELETE CASCADE,
    email                 TEXT    COLLATE NOCASE,
    key_encrypted         TEXT,
    atype                 INTEGER NOT NULL, -- 0 view, 1 takeover
    status                INTEGER NOT NULL,
    wait_time_days        INTEGER NOT NULL,
    recovery_initiated_at TEXT,
    last_notification_at  TEXT,
    updated_at            TEXT    NOT NULL,
    created_at            TEXT    NOT NULL
);
CREATE INDEX idx_emergency_access_grantor ON emergency_access (grantor_uuid);
CREATE INDEX idx_emergency_access_grantee ON emergency_access (grantee_uuid);
CREATE INDEX idx_emergency_access_email ON emergency_access (email);

-- Login with device ("passwordless") requests.
CREATE TABLE auth_requests (
    uuid                      TEXT    NOT NULL PRIMARY KEY,
    user_uuid                 TEXT    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    organization_uuid         TEXT    REFERENCES organizations (uuid) ON DELETE CASCADE,
    request_device_identifier TEXT    NOT NULL,
    device_type               INTEGER NOT NULL,
    request_ip                TEXT    NOT NULL,
    response_device_id        TEXT,
    access_code               TEXT    NOT NULL, -- wardend: SHA-256 of the access code
    public_key                TEXT    NOT NULL,
    enc_key                   TEXT,
    master_password_hash      TEXT,
    approved                  INTEGER,
    creation_date             TEXT    NOT NULL,
    response_date             TEXT,
    authentication_date       TEXT
);
CREATE INDEX idx_auth_requests_user ON auth_requests (user_uuid);

-- Event log. No foreign keys: events outlive the objects they describe and
-- are purged by retention only.
CREATE TABLE event (
    uuid               TEXT    NOT NULL PRIMARY KEY,
    event_type         INTEGER NOT NULL,
    user_uuid          TEXT,
    org_uuid           TEXT,
    cipher_uuid        TEXT,
    collection_uuid    TEXT,
    group_uuid         TEXT,
    org_user_uuid      TEXT,
    act_user_uuid      TEXT,
    device_type        INTEGER,
    ip_address         TEXT,
    event_date         TEXT    NOT NULL,
    policy_uuid        TEXT,
    provider_uuid      TEXT,
    provider_user_uuid TEXT,
    provider_org_uuid  TEXT,
    send_uuid          TEXT
);
CREATE INDEX idx_event_org_date ON event (org_uuid, event_date);
CREATE INDEX idx_event_user_date ON event (user_uuid, event_date);
CREATE INDEX idx_event_cipher_date ON event (cipher_uuid, event_date);
CREATE INDEX idx_event_date ON event (event_date);
