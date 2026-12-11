-- An attachment row is created when an upload is announced (v2) and its file
-- arrives later. uploaded_at marks the attachment whose file was received and
-- validated; the UPDATE ... WHERE uploaded_at IS NULL that sets it decides
-- which of several concurrent uploads wins, in this process or in another
-- instance sharing the database. created_at lets a job remove announced
-- attachments whose file never came.
ALTER TABLE attachments ADD COLUMN created_at TEXT COLLATE "C";
ALTER TABLE attachments ADD COLUMN uploaded_at TEXT COLLATE "C";

-- Every existing row has its file (legacy uploads create the row with the
-- file, v2 rows without a file were never distinguishable): all uploaded.
UPDATE attachments SET created_at = to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
                       uploaded_at = to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"');

CREATE INDEX idx_attachments_pending ON attachments (created_at) WHERE uploaded_at IS NULL;
