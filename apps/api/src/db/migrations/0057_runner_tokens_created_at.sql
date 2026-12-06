-- Hybrid runner poll inserts created_at; align runner_tokens for fresh and upgraded DBs.

ALTER TABLE spectra.runner_tokens ADD COLUMN IF NOT EXISTS created_at text;

UPDATE spectra.runner_tokens
   SET created_at = COALESCE(
     created_at,
     to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
   )
 WHERE created_at IS NULL;
