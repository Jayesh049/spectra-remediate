-- Final idle/absolute compare fix (0050_session_lookup may have been applied with AT TIME ZONE bug).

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
