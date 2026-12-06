-- Re-apply idle/absolute enforcement with timestamptz-safe compares.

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
     AND s.expires_at::timestamptz > now()
     AND COALESCE(s.created_at, s.expires_at)::timestamptz
         + (COALESCE(s.absolute_timeout_seconds, 86400) * interval '1 second')
         > now()
     AND COALESCE(s.last_activity_at, s.created_at)::timestamptz
         + (COALESCE(s.idle_timeout_seconds, 43200) * interval '1 second')
         > now()
   LIMIT 1;
$$;
REVOKE ALL ON FUNCTION spectra.lookup_active_session(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_active_session(text) TO aise_app;
