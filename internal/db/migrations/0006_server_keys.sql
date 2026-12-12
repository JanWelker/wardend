-- The keys in the data directory that the sessions in this database belong
-- to (server.New): 'signing' (rsa_key.pem) and 'code' (code.key), each by an
-- identifier that reveals nothing about the key (auth.SigningKeyID,
-- auth.CodeKeyID). A start with a different key, or with key_id '' (a new
-- key was about to be created when the row was written), ends every session
-- in the same transaction that records the new identifier, so a crash can
-- never leave a new key in use with the old sessions still valid. No row:
-- the database is older than this table, and the keys found are adopted.
CREATE TABLE server_keys (
    name       TEXT NOT NULL PRIMARY KEY,
    key_id     TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
