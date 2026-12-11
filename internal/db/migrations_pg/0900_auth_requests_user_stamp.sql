-- The user's security stamp at the moment a login-with-device request was
-- approved. A password, KDF, email or key change rotates the stamp, which ends
-- the approval: VerifyLogin and the response poll compare it with the current
-- stamp. NULL (requests approved before this column existed) never matches.
ALTER TABLE auth_requests ADD COLUMN user_stamp TEXT COLLATE "C";
