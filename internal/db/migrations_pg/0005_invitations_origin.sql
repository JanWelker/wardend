-- PostgreSQL twin of migrations/0005_invitations_origin.sql: where an
-- invitation row came from ('invite' or 'emergency'); a first SSO login
-- counts only 'invite' rows. Rows from before have no origin.
ALTER TABLE invitations ADD COLUMN origin TEXT COLLATE "C";
