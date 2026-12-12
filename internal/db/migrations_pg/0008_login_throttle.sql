-- Persistent count of failed master password checks per login address, with
-- escalating waiting windows; see store.BeginLoginAttempt. Keyed by a keyed
-- hash of the normalised address rather than by user, so addresses without an
-- account are throttled the same way and the table holds no address in clear.
CREATE TABLE login_throttle (
    address_hash TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    failures     BIGINT NOT NULL DEFAULT 0, -- failed checks since the last window or success
    lockouts     BIGINT NOT NULL DEFAULT 0, -- windows since the last success (doubles the length)
    locked_until TEXT COLLATE "C",
    updated_at   TEXT COLLATE "C" NOT NULL
);
CREATE INDEX login_throttle_updated_at ON login_throttle (updated_at);
