-- Align pre-tenant ingest key lookup with product code (lookup_ingest_key).
-- Live DBs may use legacy columns (key_hash / label / environment) from early ingest_keys.

ALTER TABLE spectra.ingest_keys
  ADD COLUMN IF NOT EXISTS name text NOT NULL DEFAULT '';
ALTER TABLE spectra.ingest_keys
  ADD COLUMN IF NOT EXISTS token_hmac text;
ALTER TABLE spectra.ingest_keys
  ADD COLUMN IF NOT EXISTS project_id text;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'spectra' AND table_name = 'ingest_keys' AND column_name = 'label'
  ) THEN
    EXECUTE $u$UPDATE spectra.ingest_keys
                 SET name = COALESCE(NULLIF(name, ''), label, '')
               WHERE COALESCE(name, '') = ''$u$;
  END IF;
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'spectra' AND table_name = 'ingest_keys' AND column_name = 'key_hash'
  ) THEN
    EXECUTE $u$UPDATE spectra.ingest_keys
                 SET token_hmac = COALESCE(token_hmac, key_hash)
               WHERE token_hmac IS NULL$u$;
  END IF;
END $$;

DROP FUNCTION IF EXISTS spectra.lookup_ingest_key(text);
DROP FUNCTION IF EXISTS spectra.ingest_key_lookup(text);

CREATE FUNCTION spectra.lookup_ingest_key(p_hash text)
RETURNS TABLE (id text, tenant_id text, name text)
LANGUAGE sql SECURITY DEFINER SET search_path = spectra, pg_temp AS $$
  SELECT k.id,
         k.tenant_id,
         COALESCE(NULLIF(k.name, ''), '') AS name
    FROM spectra.ingest_keys k
   WHERE COALESCE(k.token_hmac, '') = p_hash
     AND k.revoked_at IS NULL
   LIMIT 1;
$$;
REVOKE ALL ON FUNCTION spectra.lookup_ingest_key(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_ingest_key(text) TO aise_app;

CREATE FUNCTION spectra.ingest_key_lookup(p_hash text)
RETURNS TABLE (id text, tenant_id text, name text)
LANGUAGE sql SECURITY DEFINER SET search_path = spectra, pg_temp AS $$
  SELECT * FROM spectra.lookup_ingest_key(p_hash);
$$;
REVOKE ALL ON FUNCTION spectra.ingest_key_lookup(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.ingest_key_lookup(text) TO aise_app;
