-- Persistent count of wrong second factors per user (after a correct master
-- password) with exponential lockout; see store.RecordTwoFactorFailure.
-- Kept out of the users row so stale UpdateUser writes cannot reset it.
CREATE TABLE twofactor_lockout (
    user_uuid    TEXT    NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    failures     INTEGER NOT NULL DEFAULT 0, -- wrong codes since the last lockout or success
    lockouts     INTEGER NOT NULL DEFAULT 0, -- lockouts since the last success (doubles the duration)
    locked_until TEXT
);
