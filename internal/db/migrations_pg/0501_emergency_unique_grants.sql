-- PostgreSQL twin of migrations/0501_emergency_unique_grants.sql. The SQL is
-- the same: emergency_access.email and users.email use the case-insensitive
-- nocase collation here, as COLLATE NOCASE there.
--
-- One emergency access grant per grantor and grantee. The invite handler used
-- to check for an existing grant and insert afterwards without a lock, so
-- parallel invites could create several grants for the same pair.
--
-- Existing databases may already hold such duplicates. They are removed here,
-- deterministically, before the indexes are created (a CREATE UNIQUE INDEX on
-- duplicate rows would fail the migration and keep the server from starting):
-- the most advanced grant of a pair is kept (highest status, so a confirmed
-- grant with its key wins over a pending invite), then the oldest (earliest
-- created_at), then the smallest uuid. The rest are redundant copies of the
-- same relationship and are deleted.

-- A pending invite by e-mail is superseded by a grant already linked to the
-- account with that e-mail.
DELETE FROM emergency_access
WHERE email IS NOT NULL
  AND EXISTS (SELECT 1 FROM emergency_access o
              JOIN users u ON u.uuid = o.grantee_uuid
              WHERE o.grantor_uuid = emergency_access.grantor_uuid
                AND u.email = emergency_access.email);

DELETE FROM emergency_access
WHERE email IS NOT NULL
  AND EXISTS (SELECT 1 FROM emergency_access o
              WHERE o.grantor_uuid = emergency_access.grantor_uuid
                AND o.email = emergency_access.email
                AND o.uuid <> emergency_access.uuid
                AND (o.status > emergency_access.status
                     OR (o.status = emergency_access.status
                         AND (o.created_at < emergency_access.created_at
                              OR (o.created_at = emergency_access.created_at
                                  AND o.uuid < emergency_access.uuid)))));

DELETE FROM emergency_access
WHERE grantee_uuid IS NOT NULL
  AND EXISTS (SELECT 1 FROM emergency_access o
              WHERE o.grantor_uuid = emergency_access.grantor_uuid
                AND o.grantee_uuid = emergency_access.grantee_uuid
                AND o.uuid <> emergency_access.uuid
                AND (o.status > emergency_access.status
                     OR (o.status = emergency_access.status
                         AND (o.created_at < emergency_access.created_at
                              OR (o.created_at = emergency_access.created_at
                                  AND o.uuid < emergency_access.uuid)))));

-- Partial indexes exist in SQLite and PostgreSQL alike. email is NOCASE.
CREATE UNIQUE INDEX uq_emergency_access_grantor_email
    ON emergency_access (grantor_uuid, email) WHERE email IS NOT NULL;
CREATE UNIQUE INDEX uq_emergency_access_grantor_grantee
    ON emergency_access (grantor_uuid, grantee_uuid) WHERE grantee_uuid IS NOT NULL;
