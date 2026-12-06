-- Phase 7: align legacy scim_tokens drafts with 0036, then pre-tenant bearer lookup.
-- Some DBs have token_hmac (edgemap-style); product code and 0036 use token_hash + label.

ALTER TABLE spectra.scim_tokens ADD COLUMN IF NOT EXISTS label text NOT NULL DEFAULT '';
ALTER TABLE spectra.scim_tokens ADD COLUMN IF NOT EXISTS token_hash text;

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
