-- Emergency access hardening against a stolen access token (see
-- internal/api/emergency/emergency.go, "Cooling-off").
--
-- armed_at: when the grant last became able to lead to access: set when the
-- grantor confirms it and whenever it gains power (View becomes Takeover, or
-- a shorter wait time). No approval, manual or automatic, and no view or
-- takeover happens before armed_at plus WARDEND_EMERGENCY_ACCESS_MIN_DELAY.
-- Grants that exist already count as armed when they were created, so the
-- upgrade delays nothing that was set up before.
--
-- grantor_stamp: the grantor's security stamp at the last step that moved the
-- grant forward (confirm, gaining power, initiate, approve). When the grantor
-- rotates the stamp (password change, "deauthorize sessions", ...), pending
-- recoveries are cancelled and fresh confirmations undone. NULL: not checked.
ALTER TABLE emergency_access ADD COLUMN armed_at TEXT COLLATE "C";
ALTER TABLE emergency_access ADD COLUMN grantor_stamp TEXT COLLATE "C";
UPDATE emergency_access SET armed_at = created_at WHERE status >= 2;
