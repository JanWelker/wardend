-- Refresh token reuse detection (store.RotateRefreshToken).
-- refresh_rotated_at: when the current generation replaced the previous
-- one; the previous one is accepted only shortly after that.
-- refresh_chain_started_at: login time of the chain, for its absolute
-- lifetime (WARDEND_REFRESH_CHAIN_LIFETIME).
ALTER TABLE devices ADD COLUMN refresh_rotated_at TEXT;
ALTER TABLE devices ADD COLUMN refresh_chain_started_at TEXT;

-- Hashes of superseded refresh tokens. Presenting one means a copy of the
-- chain is in someone else's hands: the device's chain is revoked.
CREATE TABLE refresh_tokens_retired (
    hash        TEXT NOT NULL PRIMARY KEY,
    device_uuid TEXT NOT NULL,
    user_uuid   TEXT NOT NULL,
    retired_at  TEXT NOT NULL,
    FOREIGN KEY (device_uuid, user_uuid) REFERENCES devices (uuid, user_uuid) ON DELETE CASCADE
);
CREATE INDEX idx_refresh_retired_device ON refresh_tokens_retired (device_uuid, user_uuid);
