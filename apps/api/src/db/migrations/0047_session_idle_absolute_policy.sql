-- Phase 7 B11: enforce idle + absolute session timeouts on lookup_active_session.

ALTER TABLE spectra.sessions
  ADD COLUMN IF NOT EXISTS last_activity_at text;

UPDATE spectra.sessions
   SET last_activity_at = COALESCE(last_activity_at, created_at, expires_at)
 WHERE last_activity_at IS NULL;

ALTER TABLE spectra.sessions
  ALTER COLUMN last_activity_at SET DEFAULT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"');

UPDATE spectra.sessions
   SET idle_timeout_seconds = COALESCE(idle_timeout_seconds, 43200),
       absolute_timeout_seconds = COALESCE(absolute_timeout_seconds, 86400)
 WHERE idle_timeout_seconds IS NULL OR absolute_timeout_seconds IS NULL;

ALTER TABLE spectra.sessions
  ALTER COLUMN idle_timeout_seconds SET DEFAULT 43200;

ALTER TABLE spectra.sessions
  ALTER COLUMN absolute_timeout_seconds SET DEFAULT 86400;

CREATE OR REPLACE FUNCTION spectra.touch_active_session(p_sid text)
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = spectra, pg_temp AS $$
  UPDATE spectra.sessions
     SET last_activity_at = to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
   WHERE sid = p_sid AND revoked_at IS NULL;
$$;
REVOKE ALL ON FUNCTION spectra.touch_active_session(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.touch_active_session(text) TO aise_app;

CREATE OR REPLACE FUNCTION spectra.lookup_active_session(p_sid text)
RETURNS TABLE (id text, tenant_id text, user_id text, expires_at text)
LANGUAGE sql SECURITY DEFINER SET search_path = spectra, pg_temp AS $$
  SELECT s.id, s.tenant_id, s.user_id, s.expires_at
    FROM spectra.sessions s
   WHERE s.sid = p_sid
     AND s.revoked_at IS NULL
     AND s.expires_at > to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
     AND COALESCE(s.absolute_timeout_seconds, 86400) IS NOT NULL
     AND s.created_at::timestamptz + (COALESCE(s.absolute_timeout_seconds, 86400) * interval '1 second')
         > now() AT TIME ZONE 'UTC'
     AND COALESCE(s.last_activity_at, s.created_at)::timestamptz
         + (COALESCE(s.idle_timeout_seconds, 43200) * interval '1 second')
         > now() AT TIME ZONE 'UTC'
   LIMIT 1;
$$;
REVOKE ALL ON FUNCTION spectra.lookup_active_session(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_active_session(text) TO aise_app;

-- Runner token lookup only when 0037 shape is present (avoid hard-fail on legacy DBs).
DO $runner$
BEGIN
  IF EXISTS (
    SELECT 1
      FROM information_schema.columns
     WHERE table_schema = 'spectra'
       AND table_name = 'runner_tokens'
       AND column_name = 'token_hash'
  ) AND EXISTS (
    SELECT 1
      FROM information_schema.columns
     WHERE table_schema = 'spectra'
       AND table_name = 'runner_tokens'
       AND column_name = 'expires_at'
  ) THEN
    EXECUTE $fn$
      CREATE OR REPLACE FUNCTION spectra.lookup_runner_token(p_hash text)
        RETURNS TABLE (id text, tenant_id text, runner_id text)
        LANGUAGE sql STABLE SECURITY DEFINER
        SET search_path = spectra, pg_temp
        AS $body$
        SELECT t.id, t.tenant_id, t.runner_id
          FROM spectra.runner_tokens t
         WHERE t.token_hash = p_hash
           AND t.revoked_at IS NULL
           AND t.expires_at > to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
         LIMIT 1
        $body$;
    $fn$;
    REVOKE ALL ON FUNCTION spectra.lookup_runner_token(text) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION spectra.lookup_runner_token(text) TO aise_app;
  END IF;
END
$runner$;
