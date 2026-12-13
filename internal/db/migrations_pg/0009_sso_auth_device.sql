-- The device and user that an SSO login's one-time code was redeemed for.
-- A code presented again after its redemption ends that device's session
-- (RFC 6749 section 4.1.2). NULL: not redeemed, or redeemed without tokens.
ALTER TABLE sso_auth ADD COLUMN device_uuid TEXT COLLATE "C";
ALTER TABLE sso_auth ADD COLUMN user_uuid TEXT COLLATE "C";
