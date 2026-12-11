-- Guesses used against the emailed code of a Send; the code is void after a
-- small number of them (see store.ChargeSendOTPAttempt). A new code resets it.
ALTER TABLE sends_otp ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
