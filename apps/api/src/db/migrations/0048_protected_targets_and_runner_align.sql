-- Align protected_targets + runner_tokens with dual shapes seen in the wild.

ALTER TABLE spectra.protected_targets ADD COLUMN IF NOT EXISTS kind text;
ALTER TABLE spectra.protected_targets ADD COLUMN IF NOT EXISTS value text;
ALTER TABLE spectra.protected_targets ADD COLUMN IF NOT EXISTS reason text;
ALTER TABLE spectra.protected_targets ADD COLUMN IF NOT EXISTS cidr text;
ALTER TABLE spectra.protected_targets ADD COLUMN IF NOT EXISTS note text;
ALTER TABLE spectra.protected_targets ADD COLUMN IF NOT EXISTS created_at text;

UPDATE spectra.protected_targets
   SET value = COALESCE(value, cidr),
       kind = COALESCE(kind, 'cidr'),
       reason = COALESCE(reason, note, 'protected')
 WHERE value IS NULL OR kind IS NULL OR reason IS NULL;

UPDATE spectra.protected_targets
   SET cidr = COALESCE(cidr, value)
 WHERE cidr IS NULL AND value IS NOT NULL;

ALTER TABLE spectra.runner_tokens ADD COLUMN IF NOT EXISTS token_hash text;
ALTER TABLE spectra.runner_tokens ADD COLUMN IF NOT EXISTS token_hmac text;
ALTER TABLE spectra.runner_tokens ADD COLUMN IF NOT EXISTS expires_at text;
ALTER TABLE spectra.runner_tokens ADD COLUMN IF NOT EXISTS revoked_at text;

UPDATE spectra.runner_tokens
   SET expires_at = COALESCE(expires_at, to_char((now() AT TIME ZONE 'UTC') + interval '24 hours', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
 WHERE expires_at IS NULL;
ALTER TABLE spectra.runner_tokens ADD COLUMN IF NOT EXISTS expires_at text;

UPDATE spectra.runner_tokens
   SET token_hash = COALESCE(token_hash, token_hmac)
 WHERE token_hash IS NULL AND token_hmac IS NOT NULL;

UPDATE spectra.runner_tokens
   SET token_hmac = COALESCE(token_hmac, token_hash)
 WHERE token_hmac IS NULL AND token_hash IS NOT NULL;

UPDATE spectra.runner_tokens
   SET expires_at = COALESCE(
     expires_at,
     to_char((now() AT TIME ZONE 'UTC') + interval '30 days', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
   )
 WHERE expires_at IS NULL;

DO $runner$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'spectra' AND table_name = 'runner_tokens' AND column_name = 'expires_at'
  ) THEN
    EXECUTE $fn$
      CREATE OR REPLACE FUNCTION spectra.lookup_runner_token(p_hash text)
        RETURNS TABLE (id text, tenant_id text, runner_id text)
        LANGUAGE sql STABLE SECURITY DEFINER
        SET search_path = spectra, pg_temp
        AS $body$
        SELECT t.id, t.tenant_id, t.runner_id
          FROM spectra.runner_tokens t
         WHERE (t.token_hash = p_hash OR t.token_hmac = p_hash)
           AND t.revoked_at IS NULL
           AND COALESCE(t.expires_at, '9999-12-31T00:00:00Z')
               > to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
         LIMIT 1
        $body$;
    $fn$;
    REVOKE ALL ON FUNCTION spectra.lookup_runner_token(text) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION spectra.lookup_runner_token(text) TO aise_app;
  END IF;
END
$runner$;
