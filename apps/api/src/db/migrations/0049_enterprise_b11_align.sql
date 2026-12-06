-- Phase 7 B11: align runners + custom_roles on DBs that predated 0036/0037 columns.

ALTER TABLE spectra.runners ADD COLUMN IF NOT EXISTS public_key text;
ALTER TABLE spectra.runners ADD COLUMN IF NOT EXISTS last_seen_at text;
ALTER TABLE spectra.runners ADD COLUMN IF NOT EXISTS created_at text;

UPDATE spectra.runners
   SET public_key = COALESCE(public_key, ''),
       created_at = COALESCE(created_at, to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
 WHERE public_key IS NULL OR created_at IS NULL;

ALTER TABLE spectra.custom_roles ADD COLUMN IF NOT EXISTS capabilities jsonb;
UPDATE spectra.custom_roles SET capabilities = COALESCE(capabilities, '[]'::jsonb) WHERE capabilities IS NULL;
ALTER TABLE spectra.custom_roles ALTER COLUMN capabilities SET DEFAULT '[]'::jsonb;

CREATE OR REPLACE FUNCTION spectra.lookup_active_session(p_sid text)
RETURNS TABLE (id text, tenant_id text, user_id text, expires_at text)
LANGUAGE sql SECURITY DEFINER SET search_path = spectra, pg_temp AS $$
  SELECT s.id, s.tenant_id, s.user_id, s.expires_at
    FROM spectra.sessions s
   WHERE s.sid = p_sid
     AND s.revoked_at IS NULL
     AND s.expires_at > to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
     AND s.created_at::timestamptz + (COALESCE(s.absolute_timeout_seconds, 86400) * interval '1 second')
         > now() AT TIME ZONE 'UTC'
     AND COALESCE(s.last_activity_at, s.created_at)::timestamptz
         + (COALESCE(s.idle_timeout_seconds, 43200) * interval '1 second')
         > now() AT TIME ZONE 'UTC'
   LIMIT 1;
$$;
REVOKE ALL ON FUNCTION spectra.lookup_active_session(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_active_session(text) TO aise_app;