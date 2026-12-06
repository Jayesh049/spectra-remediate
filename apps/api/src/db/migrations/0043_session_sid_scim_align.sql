-- Phase 7 kill-path: ensure sessions.sid + lookup_active_session, finish scim_tokens align.

ALTER TABLE spectra.sessions ADD COLUMN IF NOT EXISTS sid text;

DO $$
BEGIN
  -- Legacy draft sessions had no sid; mint unique placeholders for any existing rows.
  UPDATE spectra.sessions
     SET sid = encode(gen_random_bytes(24), 'hex')
   WHERE sid IS NULL OR sid = '';
EXCEPTION
  WHEN undefined_function THEN
    UPDATE spectra.sessions
       SET sid = md5(id || random()::text || clock_timestamp()::text)
     WHERE sid IS NULL OR sid = '';
END $$;

ALTER TABLE spectra.sessions ALTER COLUMN sid SET NOT NULL;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'spectra.sessions'::regclass
       AND contype = 'u'
       AND pg_get_constraintdef(oid) ILIKE '%(sid)%'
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

-- Finish scim_tokens: drop legacy token_hmac once token_hash is populated.
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'spectra' AND table_name = 'scim_tokens' AND column_name = 'token_hmac'
  ) THEN
    UPDATE spectra.scim_tokens
       SET token_hash = COALESCE(token_hash, token_hmac)
     WHERE token_hash IS NULL;
    ALTER TABLE spectra.scim_tokens DROP COLUMN token_hmac;
  END IF;
END $$;

UPDATE spectra.scim_tokens SET token_hash = id WHERE token_hash IS NULL;
ALTER TABLE spectra.scim_tokens ALTER COLUMN token_hash SET NOT NULL;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'spectra.scim_tokens'::regclass
       AND contype = 'u'
       AND pg_get_constraintdef(oid) ILIKE '%token_hash%'
  ) AND NOT EXISTS (
    SELECT 1 FROM pg_indexes
     WHERE schemaname = 'spectra'
       AND tablename = 'scim_tokens'
       AND indexdef ILIKE '%UNIQUE%token_hash%'
  ) THEN
    ALTER TABLE spectra.scim_tokens ADD CONSTRAINT scim_tokens_token_hash_key UNIQUE (token_hash);
  END IF;
END $$;

CREATE OR REPLACE FUNCTION spectra.lookup_scim_token(p_hash text)
  RETURNS TABLE (id text, tenant_id text, label text)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = spectra, pg_temp
  AS $$
  SELECT t.id, t.tenant_id, COALESCE(t.label, '')
    FROM spectra.scim_tokens t
   WHERE t.token_hash = p_hash
     AND t.revoked_at IS NULL
   LIMIT 1
  $$;
REVOKE ALL ON FUNCTION spectra.lookup_scim_token(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_scim_token(text) TO aise_app;
