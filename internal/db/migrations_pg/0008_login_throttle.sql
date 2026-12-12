-- Persistent count of failed master password checks per login address, with
-- escalating waiting windows; see store.BeginLoginAttempt. Keyed by a keyed
-- hash of the normalised address rather than by user, so addresses without an
-- account are throttled the same way and the table holds no address in clear.
-- A row with a device belongs to a device that completed a login before: its
-- attempts are counted apart from the address (identity.PasswordThrottle), and
-- the row goes with the device.
CREATE TABLE login_throttle (
    address_hash TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    failures     BIGINT NOT NULL DEFAULT 0, -- failed checks since the last window or success
    lockouts     BIGINT NOT NULL DEFAULT 0, -- windows since the last success (doubles the length)
    locked_until TEXT COLLATE "C",
    updated_at   TEXT COLLATE "C" NOT NULL,
    device_uuid  TEXT COLLATE "C",
    user_uuid    TEXT COLLATE "C",
    FOREIGN KEY (device_uuid, user_uuid) REFERENCES devices (uuid, user_uuid) ON DELETE CASCADE
);
CREATE INDEX login_throttle_updated_at ON login_throttle (updated_at);
CREATE INDEX login_throttle_device ON login_throttle (device_uuid, user_uuid);
