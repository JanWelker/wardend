-- An attachment row is created when an upload is announced (v2) and its file
-- arrives later. uploaded_at marks the attachment whose file was received and
-- validated; the UPDATE ... WHERE uploaded_at IS NULL that sets it decides
-- which of several concurrent uploads wins, in this process or in another
-- instance sharing the database. created_at lets a job remove announced
-- attachments whose file never came.
ALTER TABLE attachments ADD COLUMN created_at TEXT;
ALTER TABLE attachments ADD COLUMN uploaded_at TEXT;

-- Every existing row has its file (legacy uploads create the row with the
-- file, v2 rows without a file were never distinguishable): all uploaded.
UPDATE attachments SET created_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                       uploaded_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now');

CREATE INDEX idx_attachments_pending ON attachments (created_at) WHERE uploaded_at IS NULL;
