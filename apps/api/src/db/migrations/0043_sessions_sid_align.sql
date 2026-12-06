-- Phase 7: align legacy sessions table with 0035 (sid + lookup_active_session).
-- Some DBs created sessions without sid (timeout columns from a later draft only).

ALTER TABLE spectra.sessions ADD COLUMN IF NOT EXISTS sid text;
ALTER TABLE spectra.sessions ADD COLUMN IF NOT EXISTS reauth_at text;
ALTER TABLE spectra.sessions ADD COLUMN IF NOT EXISTS idle_timeout_seconds integer;
ALTER TABLE spectra.sessions ADD COLUMN IF NOT EXISTS absolute_timeout_seconds integer;

UPDATE spectra.sessions
   SET sid = replace(id, '-', '') || substr(md5(random()::text), 1, 16)
 WHERE sid IS NULL OR sid = '';

ALTER TABLE spectra.sessions ALTER COLUMN sid SET NOT NULL;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'spectra.sessions'::regclass
       AND contype = 'u'
       AND pg_get_constraintdef(oid) ILIKE '%sid%'
  ) AND NOT EXISTS (
    SELECT 1 FROM pg_indexes
     WHERE schemaname = 'spectra' AND tablename = 'sessions' AND indexdef ILIKE '%UNIQUE%sid%'
  ) THEN
    ALTER TABLE spectra.sessions ADD CONSTRAINT sessions_sid_key UNIQUE (sid);
  END IF;
END $$;

CREATE OR REPLACE FUNCTION spectra.lookup_active_session(p_sid text)
RETURNS TABLE (id text, tenant_id text, user_id text, expires_at text)
LANGUAGE sql SECURITY DEFINER SET search_path = spectra, pg_temp AS $$
  SELECT s.id, s.tenant_id, s.user_id, s.expires_at
    FROM spectra.sessions s
   WHERE s.sid = p_sid AND s.revoked_at IS NULL AND s.expires_at > to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
   LIMIT 1;
$$;
REVOKE ALL ON FUNCTION spectra.lookup_active_session(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_active_session(text) TO aise_app;
