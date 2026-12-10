-- The status a membership had before it was revoked (status -1), so that
-- restoring it returns the member to exactly that state. Upstream encodes it
-- in the status itself (status - 128); here status stays -1 for revoked as
-- clients expect and the prior status lives in its own column. NULL for
-- memberships that are not revoked.
ALTER TABLE users_organizations ADD COLUMN status_before_revoke INTEGER;
