-- Phase 0, WP-0.6: roles and API tokens.
-- A read-only role joins the three the product already had, and machines get their own credential
-- so a script never signs in as a person. A token belongs to a tenant; nothing in a request body
-- can change which tenant it is.

ALTER TABLE spectra.users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE spectra.users ADD CONSTRAINT users_role_check
  CHECK (role IN ('owner','admin','security_analyst','developer','viewer'));

CREATE TABLE IF NOT EXISTS spectra.api_tokens (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  name         text NOT NULL,
  token_hash   text NOT NULL UNIQUE,
  prefix       text NOT NULL,
  role         text NOT NULL CHECK (role IN ('owner','admin','security_analyst','developer','viewer')),
  created_by   text NOT NULL,
  created_at   text NOT NULL,
  expires_at   text,
  last_used_at text,
  revoked_at   text
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_tenant ON spectra.api_tokens (tenant_id);

CALL spectra.enable_tenant_rls('api_tokens');

-- A token is presented before any tenant is known, exactly like an email at sign-in. One row at a
-- time, by the hash of the presented secret, and only for a token that is live.
CREATE OR REPLACE FUNCTION spectra.lookup_api_token(p_hash text)
  RETURNS TABLE (id text, tenant_id text, name text, role text, expires_at text)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = spectra, public
  AS $$
  SELECT t.id, t.tenant_id, t.name, t.role, t.expires_at
    FROM spectra.api_tokens t
   WHERE t.token_hash = p_hash
     AND t.revoked_at IS NULL
   LIMIT 1
  $$;
REVOKE ALL ON FUNCTION spectra.lookup_api_token(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_api_token(text) TO aise_app;
