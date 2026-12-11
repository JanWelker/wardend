-- Complete initial schema, modelled on vaultwarden's final SQLite schema.
-- PostgreSQL twin of migrations/0001_init.sql: same tables, columns,
-- nullability, keys and cascades (TestSchemasEquivalent compares them).
--
-- Type mapping from the SQLite schema:
--   * TEXT is TEXT COLLATE "C": byte order, as SQLite's BINARY collation, so
--     ordering and range comparisons of the RFC 3339 timestamps and ids do not
--     depend on the database's locale.
--   * TEXT COLLATE NOCASE is TEXT COLLATE nocase, a case-insensitive ICU
--     collation (equality and UNIQUE ignore case, as in SQLite). Email
--     addresses are ASCII-only (accounts.ValidEmail), where both agree.
--   * INTEGER is BIGINT (booleans stay 0/1 integers: the driver wrapper sends
--     Go bools as 0/1), BLOB is BYTEA.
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

CREATE COLLATION nocase (provider = icu, locale = 'und-u-ks-level2', deterministic = false);

CREATE TABLE users (
    uuid                   TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    enabled                BIGINT NOT NULL DEFAULT 1,
    created_at             TEXT COLLATE "C"    NOT NULL,
    updated_at             TEXT COLLATE "C"    NOT NULL, -- doubles as the account revision date
    verified_at            TEXT COLLATE "C",
    last_verifying_at      TEXT COLLATE "C",
    login_verify_count     BIGINT NOT NULL DEFAULT 0,
    email                  TEXT COLLATE nocase NOT NULL UNIQUE, -- stored lowercase
    email_new              TEXT COLLATE "C",
    email_new_token        TEXT COLLATE "C",    -- wardend: SHA-256 of the emailed code
    email_new_token_expires_at TEXT COLLATE "C", -- wardend: codes expire
    name                   TEXT COLLATE "C"    NOT NULL,
    password_hash          BYTEA    NOT NULL, -- PBKDF2-SHA256 of the client hash; empty for invited users
    salt                   BYTEA    NOT NULL,
    password_iterations    BIGINT NOT NULL,
    password_hint          TEXT COLLATE "C",
    akey                   TEXT COLLATE "C"    NOT NULL DEFAULT '', -- user key wrapped with the master key
    private_key            TEXT COLLATE "C",
    public_key             TEXT COLLATE "C",
    totp_recover           TEXT COLLATE "C",    -- wardend: SHA-256 of the 2FA recovery code
    security_stamp         TEXT COLLATE "C"    NOT NULL,
    stamp_exception        TEXT COLLATE "C",
    equivalent_domains     TEXT COLLATE "C"    NOT NULL DEFAULT '[]',
    excluded_globals       TEXT COLLATE "C"    NOT NULL DEFAULT '[]',
    client_kdf_type        BIGINT NOT NULL DEFAULT 0,
    client_kdf_iter        BIGINT NOT NULL,
    client_kdf_memory      BIGINT,
    client_kdf_parallelism BIGINT,
    api_key                TEXT COLLATE "C",    -- wardend: SHA-256 of the personal API key
    avatar_color           TEXT COLLATE "C",
    external_id            TEXT COLLATE "C",
    key_id                 TEXT COLLATE "C",
    signed_public_key      TEXT COLLATE "C",
    security_state         TEXT COLLATE "C",
    security_version       BIGINT,
    v2_upgrade_token       TEXT COLLATE "C",
    -- Incremented by every full-row update (store.UpdateUser), which only
    -- writes when the version is still the one it read. Prevents a slow
    -- request from writing back a stale stamp/password after a change.
    row_version            BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE user_signature_key_pairs (
    uuid                TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    user_uuid           TEXT COLLATE "C"    NOT NULL UNIQUE REFERENCES users (uuid) ON DELETE CASCADE,
    signature_algorithm BIGINT NOT NULL, -- 0 = ed25519, 1 = mldsa44
    signing_key         TEXT COLLATE "C"    NOT NULL,
    verifying_key       TEXT COLLATE "C"    NOT NULL,
    created_at          TEXT COLLATE "C"    NOT NULL,
    updated_at          TEXT COLLATE "C"    NOT NULL
);

-- Admin or org invitations of an email without an account yet.
CREATE TABLE invitations (
    email TEXT COLLATE nocase NOT NULL PRIMARY KEY
);

CREATE TABLE devices (
    uuid                  TEXT COLLATE "C"    NOT NULL, -- client-chosen device identifier
    user_uuid             TEXT COLLATE "C"    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    created_at            TEXT COLLATE "C"    NOT NULL,
    updated_at            TEXT COLLATE "C"    NOT NULL,
    name                  TEXT COLLATE "C"    NOT NULL,
    atype                 BIGINT NOT NULL,
    push_uuid             TEXT COLLATE "C",
    push_token            TEXT COLLATE "C",
    refresh_token         TEXT COLLATE "C"    NOT NULL DEFAULT '', -- wardend: SHA-256 of the refresh token, '' = none
    refresh_token_prev    TEXT COLLATE "C"    NOT NULL DEFAULT '', -- wardend: previous generation, see store.RotateRefreshToken
    refresh_expires_at    TEXT COLLATE "C",                        -- wardend
    refresh_scope         TEXT COLLATE "C",                        -- wardend: auth method the refresh token was issued for
    refresh_stamp         TEXT COLLATE "C"    NOT NULL DEFAULT '', -- wardend: user security stamp the chain was issued under
    twofactor_remember    TEXT COLLATE "C",                        -- wardend: SHA-256 of the remember token
    encrypted_private_key TEXT COLLATE "C",
    encrypted_public_key  TEXT COLLATE "C",
    encrypted_user_key    TEXT COLLATE "C",
    PRIMARY KEY (uuid, user_uuid)
);
CREATE INDEX idx_devices_user ON devices (user_uuid);
CREATE INDEX idx_devices_refresh ON devices (refresh_token) WHERE refresh_token <> '';
CREATE INDEX idx_devices_refresh_prev ON devices (refresh_token_prev) WHERE refresh_token_prev <> '';

CREATE TABLE twofactor (
    uuid      TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    user_uuid TEXT COLLATE "C"    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    atype     BIGINT NOT NULL,
    enabled   BIGINT NOT NULL,
    data      TEXT COLLATE "C"    NOT NULL,
    last_used BIGINT NOT NULL DEFAULT 0,
    UNIQUE (user_uuid, atype)
);

CREATE TABLE twofactor_incomplete (
    user_uuid   TEXT COLLATE "C"    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    device_uuid TEXT COLLATE "C"    NOT NULL,
    device_name TEXT COLLATE "C"    NOT NULL,
    device_type BIGINT NOT NULL,
    login_time  TEXT COLLATE "C"    NOT NULL,
    ip_address  TEXT COLLATE "C"    NOT NULL,
    PRIMARY KEY (user_uuid, device_uuid)
);

CREATE TABLE twofactor_duo_ctx (
    state      TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    user_email TEXT COLLATE "C"    NOT NULL,
    nonce      TEXT COLLATE "C"    NOT NULL,
    exp        BIGINT NOT NULL
);

-- Passkeys used for login (not 2FA WebAuthn, which lives in twofactor.data).
CREATE TABLE webauthn_credentials (
    uuid                     TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    user_uuid                TEXT COLLATE "C"    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    name                     TEXT COLLATE "C"    NOT NULL,
    credential_id            TEXT COLLATE "C"    NOT NULL,
    credential               TEXT COLLATE "C"    NOT NULL,
    supports_prf             BIGINT NOT NULL,
    encrypted_user_key       TEXT COLLATE "C",
    encrypted_public_key     TEXT COLLATE "C",
    encrypted_private_key    TEXT COLLATE "C",
    last_challenge_issued_at BIGINT,
    created_at               TEXT COLLATE "C"    NOT NULL,
    updated_at               TEXT COLLATE "C"    NOT NULL,
    UNIQUE (user_uuid, credential_id)
);

CREATE TABLE organizations (
    uuid          TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    name          TEXT COLLATE "C" NOT NULL,
    billing_email TEXT COLLATE "C" NOT NULL,
    private_key   TEXT COLLATE "C",
    public_key    TEXT COLLATE "C",
    key_id        TEXT COLLATE "C"
);

CREATE TABLE organization_api_key (
    uuid          TEXT COLLATE "C"    NOT NULL,
    org_uuid      TEXT COLLATE "C"    NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    atype         BIGINT NOT NULL,
    api_key       TEXT COLLATE "C"    NOT NULL, -- wardend: SHA-256 of the key
    revision_date TEXT COLLATE "C"    NOT NULL,
    PRIMARY KEY (uuid, org_uuid)
);

-- Memberships ("users_organizations" upstream).
CREATE TABLE users_organizations (
    uuid                   TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    user_uuid              TEXT COLLATE "C"    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    org_uuid               TEXT COLLATE "C"    NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    invited_by_email       TEXT COLLATE "C",
    access_all             BIGINT NOT NULL DEFAULT 0,
    akey                   TEXT COLLATE "C"    NOT NULL DEFAULT '',
    status                 BIGINT NOT NULL, -- -1 revoked, 0 invited, 1 accepted, 2 confirmed
    atype                  BIGINT NOT NULL, -- 0 owner, 1 admin, 2 user, 3 manager, 4 custom
    reset_password_key     TEXT COLLATE "C",
    external_id            TEXT COLLATE "C",
    manage_users           BIGINT NOT NULL DEFAULT 0,
    manage_groups          BIGINT NOT NULL DEFAULT 0,
    manage_policies        BIGINT NOT NULL DEFAULT 0,
    create_new_collections BIGINT NOT NULL DEFAULT 0,
    edit_any_collection    BIGINT NOT NULL DEFAULT 0,
    delete_any_collection  BIGINT NOT NULL DEFAULT 0,
    access_event_logs      BIGINT NOT NULL DEFAULT 0,
    access_import_export   BIGINT NOT NULL DEFAULT 0,
    access_reports         BIGINT NOT NULL DEFAULT 0,
    manage_reset_password  BIGINT NOT NULL DEFAULT 0,
    v2_upgrade_token       TEXT COLLATE "C",
    UNIQUE (user_uuid, org_uuid)
);
CREATE INDEX idx_users_organizations_org ON users_organizations (org_uuid);

CREATE TABLE collections (
    uuid                          TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    org_uuid                      TEXT COLLATE "C" NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    name                          TEXT COLLATE "C" NOT NULL,
    external_id                   TEXT COLLATE "C",
    default_user_uuid             TEXT COLLATE "C" REFERENCES users (uuid) ON DELETE SET NULL,
    default_user_collection_email TEXT COLLATE "C"
);
CREATE INDEX idx_collections_org ON collections (org_uuid);

CREATE TABLE users_collections (
    user_uuid       TEXT COLLATE "C"    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    collection_uuid TEXT COLLATE "C"    NOT NULL REFERENCES collections (uuid) ON DELETE CASCADE,
    read_only       BIGINT NOT NULL DEFAULT 0,
    hide_passwords  BIGINT NOT NULL DEFAULT 0,
    manage          BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (user_uuid, collection_uuid)
);
CREATE INDEX idx_users_collections_collection ON users_collections (collection_uuid);

CREATE TABLE groups (
    uuid               TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    organizations_uuid TEXT COLLATE "C"    NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    name               TEXT COLLATE "C"    NOT NULL,
    access_all         BIGINT NOT NULL DEFAULT 0,
    external_id        TEXT COLLATE "C",
    creation_date      TEXT COLLATE "C"    NOT NULL,
    revision_date      TEXT COLLATE "C"    NOT NULL
);
CREATE INDEX idx_groups_org ON groups (organizations_uuid);

CREATE TABLE groups_users (
    groups_uuid              TEXT COLLATE "C" NOT NULL REFERENCES groups (uuid) ON DELETE CASCADE,
    users_organizations_uuid TEXT COLLATE "C" NOT NULL REFERENCES users_organizations (uuid) ON DELETE CASCADE,
    PRIMARY KEY (groups_uuid, users_organizations_uuid)
);
CREATE INDEX idx_groups_users_member ON groups_users (users_organizations_uuid);

CREATE TABLE collections_groups (
    collections_uuid TEXT COLLATE "C"    NOT NULL REFERENCES collections (uuid) ON DELETE CASCADE,
    groups_uuid      TEXT COLLATE "C"    NOT NULL REFERENCES groups (uuid) ON DELETE CASCADE,
    read_only        BIGINT NOT NULL DEFAULT 0,
    hide_passwords   BIGINT NOT NULL DEFAULT 0,
    manage           BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (collections_uuid, groups_uuid)
);
CREATE INDEX idx_collections_groups_group ON collections_groups (groups_uuid);

CREATE TABLE org_policies (
    uuid          TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    org_uuid      TEXT COLLATE "C"    NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    atype         BIGINT NOT NULL,
    enabled       BIGINT NOT NULL,
    data          TEXT COLLATE "C"    NOT NULL,
    revision_date TEXT COLLATE "C"    NOT NULL,
    UNIQUE (org_uuid, atype)
);

CREATE TABLE folders (
    uuid       TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    created_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL,
    user_uuid  TEXT COLLATE "C" NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    name       TEXT COLLATE "C" NOT NULL
);
CREATE INDEX idx_folders_user ON folders (user_uuid);

-- A cipher belongs to exactly one user or one organization.
CREATE TABLE ciphers (
    uuid              TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    created_at        TEXT COLLATE "C"    NOT NULL,
    updated_at        TEXT COLLATE "C"    NOT NULL,
    user_uuid         TEXT COLLATE "C"    REFERENCES users (uuid) ON DELETE CASCADE,
    organization_uuid TEXT COLLATE "C"    REFERENCES organizations (uuid) ON DELETE CASCADE,
    key               TEXT COLLATE "C",
    atype             BIGINT NOT NULL,
    name              TEXT COLLATE "C"    NOT NULL,
    notes             TEXT COLLATE "C",
    fields            TEXT COLLATE "C",
    data              TEXT COLLATE "C"    NOT NULL,
    password_history  TEXT COLLATE "C",
    deleted_at        TEXT COLLATE "C",
    reprompt          BIGINT,
    CHECK ((user_uuid IS NULL) <> (organization_uuid IS NULL))
);
CREATE INDEX idx_ciphers_user ON ciphers (user_uuid);
CREATE INDEX idx_ciphers_org ON ciphers (organization_uuid);

CREATE TABLE folders_ciphers (
    cipher_uuid TEXT COLLATE "C" NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    folder_uuid TEXT COLLATE "C" NOT NULL REFERENCES folders (uuid) ON DELETE CASCADE,
    PRIMARY KEY (cipher_uuid, folder_uuid)
);
CREATE INDEX idx_folders_ciphers_folder ON folders_ciphers (folder_uuid);

CREATE TABLE ciphers_collections (
    cipher_uuid     TEXT COLLATE "C" NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    collection_uuid TEXT COLLATE "C" NOT NULL REFERENCES collections (uuid) ON DELETE CASCADE,
    PRIMARY KEY (cipher_uuid, collection_uuid)
);
CREATE INDEX idx_ciphers_collections_collection ON ciphers_collections (collection_uuid);

CREATE TABLE favorites (
    user_uuid   TEXT COLLATE "C" NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    cipher_uuid TEXT COLLATE "C" NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    PRIMARY KEY (user_uuid, cipher_uuid)
);
CREATE INDEX idx_favorites_cipher ON favorites (cipher_uuid);

CREATE TABLE archives (
    user_uuid   TEXT COLLATE "C" NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    cipher_uuid TEXT COLLATE "C" NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    archived_at TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (user_uuid, cipher_uuid)
);
CREATE INDEX idx_archives_cipher ON archives (cipher_uuid);

-- Files live in storage area "attachments" under <cipher_uuid>/<id>.
CREATE TABLE attachments (
    id          TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    cipher_uuid TEXT COLLATE "C"    NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    file_name   TEXT COLLATE "C"    NOT NULL,
    file_size   BIGINT NOT NULL,
    akey        TEXT COLLATE "C"
);
CREATE INDEX idx_attachments_cipher ON attachments (cipher_uuid);

CREATE TABLE sends (
    uuid             TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    user_uuid        TEXT COLLATE "C"    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    name             TEXT COLLATE "C"    NOT NULL,
    notes            TEXT COLLATE "C",
    atype            BIGINT NOT NULL,
    auth_type        BIGINT NOT NULL DEFAULT 2, -- 0 email otp, 1 password, 2 none
    data             TEXT COLLATE "C"    NOT NULL,
    akey             TEXT COLLATE "C"    NOT NULL,
    password_hash    BYTEA,
    password_salt    BYTEA,
    password_iter    BIGINT,
    max_access_count BIGINT,
    access_count     BIGINT NOT NULL DEFAULT 0,
    emails           TEXT COLLATE "C",
    creation_date    TEXT COLLATE "C"    NOT NULL,
    revision_date    TEXT COLLATE "C"    NOT NULL,
    expiration_date  TEXT COLLATE "C",
    deletion_date    TEXT COLLATE "C"    NOT NULL,
    disabled         BIGINT NOT NULL DEFAULT 0,
    hide_email       BIGINT
);
CREATE INDEX idx_sends_user ON sends (user_uuid);

CREATE INDEX idx_sends_deletion ON sends (deletion_date);

-- SQLite reads fields of a Send's data with json_valid/json_extract. These
-- functions give store.SendFileBytes and store.ListSendsToPurge the same
-- answers; data that is not valid JSON is skipped, as json_valid skips it.

-- send_data_field is field key of data, NULL when data is not valid JSON.
CREATE FUNCTION send_data_field(data text, key text) RETURNS jsonb
LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    RETURN data::jsonb -> key;
EXCEPTION WHEN others THEN
    RETURN NULL;
END
$$;

-- send_file_size is CAST(json_extract(data,'$.size') AS INTEGER).
CREATE FUNCTION send_file_size(data text) RETURNS bigint
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
    v jsonb := send_data_field(data, 'size');
BEGIN
    CASE jsonb_typeof(v)
        WHEN 'number' THEN RETURN trunc(v::numeric)::bigint;
        WHEN 'string' THEN RETURN COALESCE(substring(v #>> '{}' from '^\s*([+-]?[0-9]+)')::bigint, 0);
        WHEN 'boolean' THEN RETURN CASE WHEN v::boolean THEN 1 ELSE 0 END;
        ELSE RETURN NULL;
    END CASE;
END
$$;

-- send_upload_pending is json_valid(data) AND json_extract(data,'$.validated')=0.
CREATE FUNCTION send_upload_pending(data text) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE
    v jsonb := send_data_field(data, 'validated');
BEGIN
    RETURN v = 'false'::jsonb OR (jsonb_typeof(v) = 'number' AND v::numeric = 0);
END
$$;

CREATE TABLE sends_otp (
    send_uuid       TEXT COLLATE "C" NOT NULL REFERENCES sends (uuid) ON DELETE CASCADE,
    email           TEXT COLLATE nocase NOT NULL,
    code            TEXT COLLATE "C" NOT NULL, -- wardend: SHA-256 of the code
    creation_date   TEXT COLLATE "C" NOT NULL,
    revision_date   TEXT COLLATE "C" NOT NULL,
    expiration_date TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (send_uuid, email)
);

CREATE TABLE emergency_access (
    uuid                  TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    grantor_uuid          TEXT COLLATE "C"    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    grantee_uuid          TEXT COLLATE "C"    REFERENCES users (uuid) ON DELETE CASCADE,
    email                 TEXT COLLATE nocase,
    key_encrypted         TEXT COLLATE "C",
    atype                 BIGINT NOT NULL, -- 0 view, 1 takeover
    status                BIGINT NOT NULL,
    wait_time_days        BIGINT NOT NULL,
    recovery_initiated_at TEXT COLLATE "C",
    last_notification_at  TEXT COLLATE "C",
    updated_at            TEXT COLLATE "C"    NOT NULL,
    created_at            TEXT COLLATE "C"    NOT NULL
);
CREATE INDEX idx_emergency_access_grantor ON emergency_access (grantor_uuid);
CREATE INDEX idx_emergency_access_grantee ON emergency_access (grantee_uuid);
CREATE INDEX idx_emergency_access_email ON emergency_access (email);

-- Login with device ("passwordless") requests.
CREATE TABLE auth_requests (
    uuid                      TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    user_uuid                 TEXT COLLATE "C"    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    organization_uuid         TEXT COLLATE "C"    REFERENCES organizations (uuid) ON DELETE CASCADE,
    request_device_identifier TEXT COLLATE "C"    NOT NULL,
    device_type               BIGINT NOT NULL,
    request_ip                TEXT COLLATE "C"    NOT NULL,
    response_device_id        TEXT COLLATE "C",
    access_code               TEXT COLLATE "C"    NOT NULL, -- wardend: SHA-256 of the access code
    public_key                TEXT COLLATE "C"    NOT NULL,
    enc_key                   TEXT COLLATE "C",
    master_password_hash      TEXT COLLATE "C",
    approved                  BIGINT,
    creation_date             TEXT COLLATE "C"    NOT NULL,
    response_date             TEXT COLLATE "C",
    authentication_date       TEXT COLLATE "C",
    -- Insertion order. SQLite has it as the implicit rowid, which
    -- store.ApproveAuthRequest uses to break ties between requests created
    -- in the same microsecond; the name keeps that query the same text.
    rowid                     BIGINT GENERATED ALWAYS AS IDENTITY
);
CREATE INDEX idx_auth_requests_user ON auth_requests (user_uuid);

-- Event log. No foreign keys: events outlive the objects they describe and
-- are purged by retention only.
CREATE TABLE event (
    uuid               TEXT COLLATE "C"    NOT NULL PRIMARY KEY,
    event_type         BIGINT NOT NULL,
    user_uuid          TEXT COLLATE "C",
    org_uuid           TEXT COLLATE "C",
    cipher_uuid        TEXT COLLATE "C",
    collection_uuid    TEXT COLLATE "C",
    group_uuid         TEXT COLLATE "C",
    org_user_uuid      TEXT COLLATE "C",
    act_user_uuid      TEXT COLLATE "C",
    device_type        BIGINT,
    ip_address         TEXT COLLATE "C",
    event_date         TEXT COLLATE "C"    NOT NULL,
    policy_uuid        TEXT COLLATE "C",
    provider_uuid      TEXT COLLATE "C",
    provider_user_uuid TEXT COLLATE "C",
    provider_org_uuid  TEXT COLLATE "C",
    send_uuid          TEXT COLLATE "C"
);
CREATE INDEX idx_event_org_date ON event (org_uuid, event_date);
CREATE INDEX idx_event_user_date ON event (user_uuid, event_date);
CREATE INDEX idx_event_cipher_date ON event (cipher_uuid, event_date);
CREATE INDEX idx_event_date ON event (event_date);
