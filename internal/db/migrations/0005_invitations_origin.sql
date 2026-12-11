-- Where an invitation row came from. 'invite': an admin or organization
-- invitation; 'emergency': an emergency-access invitation without mail.
-- Registration counts every row as before; a first SSO login counts only
-- 'invite' rows, so any user cannot open closed SSO signups for an address
-- by inviting it as an emergency contact. Rows from before this migration
-- have no origin and do not count for SSO (SSO was not released before).
ALTER TABLE invitations ADD COLUMN origin TEXT;
