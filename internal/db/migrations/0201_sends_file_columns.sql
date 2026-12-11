-- The size of a file Send and whether its upload is still pending, in
-- columns only the server writes. The Send quota (store.SendFileBytes) and
-- the job that removes unfinished uploads (store.ListSendsToPurge) read
-- these, instead of parsing the data column, which also holds fields the
-- client chose: a parse that fails must never make a Send stop counting.
ALTER TABLE sends ADD COLUMN file_size INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sends ADD COLUMN file_pending INTEGER NOT NULL DEFAULT 0;

-- Existing file Sends: the server wrote size and validated into data
-- (sends.fileData), so they parse. A row whose size does not is counted at
-- 1 TiB, over any quota, rather than at nothing. pending keeps the old test
-- (validated is false).
UPDATE sends SET
    file_size = CASE
        WHEN json_valid(data) AND json_type(data, '$.size') IN ('integer', 'real')
            THEN MAX(CAST(json_extract(data, '$.size') AS INTEGER), 0)
        WHEN json_valid(data) AND json_type(data, '$.size') = 'text'
            AND json_extract(data, '$.size') <> '' AND json_extract(data, '$.size') NOT GLOB '*[^0-9]*'
            THEN CAST(json_extract(data, '$.size') AS INTEGER)
        ELSE 1099511627776 END,
    file_pending = CASE WHEN json_valid(data) AND json_extract(data, '$.validated') = 0 THEN 1 ELSE 0 END
WHERE atype = 1;
