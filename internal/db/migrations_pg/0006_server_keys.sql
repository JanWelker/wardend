-- PostgreSQL twin of migrations/0006_server_keys.sql: the identifiers of the
-- keys in the data directory the sessions in this database belong to.
CREATE TABLE server_keys (
    name       TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    key_id     TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL
);
