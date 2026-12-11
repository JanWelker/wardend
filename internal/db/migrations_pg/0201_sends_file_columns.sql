-- PostgreSQL twin of migrations/0201_sends_file_columns.sql: server-written
-- size and pending flag of a file Send, read by the quota and the purge job
-- instead of parsing the client-influenced data column.
ALTER TABLE sends ADD COLUMN file_size BIGINT NOT NULL DEFAULT 0;
ALTER TABLE sends ADD COLUMN file_pending BIGINT NOT NULL DEFAULT 0;

-- PostgreSQL support arrived with 0001, so this normally updates nothing.
-- json (not jsonb) keeps any text the client sent; data that is not JSON at
-- all stops the migration (and the start) instead of counting as zero.
UPDATE sends SET
    file_size = CASE
        WHEN json_typeof(data::json -> 'size') = 'number'
            THEN GREATEST(trunc((data::json ->> 'size')::numeric)::bigint, 0)
        WHEN json_typeof(data::json -> 'size') = 'string' AND (data::json ->> 'size') ~ '^[0-9]+$'
            THEN (data::json ->> 'size')::bigint
        ELSE 1099511627776 END,
    file_pending = CASE WHEN json_typeof(data::json -> 'validated') = 'boolean'
            AND NOT (data::json ->> 'validated')::boolean THEN 1 ELSE 0 END
WHERE atype = 1;
