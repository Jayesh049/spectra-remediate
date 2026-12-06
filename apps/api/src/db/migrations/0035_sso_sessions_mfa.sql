-- Phase 7 (WP-7.1): revocable sessions, MFA, verified domains, IdP config.

CREATE TABLE IF NOT EXISTS spectra.sessions (
  id            text PRIMARY KEY,
  tenant_id     text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  user_id       text NOT NULL,
  sid           text NOT NULL,
  expires_at    text NOT NULL,
  revoked_at    text,
  created_at    text NOT NULL,
  UNIQUE (sid)
);
CALL spectra.enable_tenant_rls('sessions');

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

CREATE TABLE IF NOT EXISTS spectra.user_mfa (
  user_id      text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  method       text NOT NULL CHECK (method IN ('totp','webauthn')),
  secret_enc   text,
  created_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('user_mfa');

CREATE TABLE IF NOT EXISTS spectra.verified_domains (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  domain       text NOT NULL,
  txt_token    text NOT NULL DEFAULT '',
  verified_at  text,
  enforce_sso  boolean NOT NULL DEFAULT false,
  created_at   text,
  UNIQUE (tenant_id, domain)
);
CALL spectra.enable_tenant_rls('verified_domains');

CREATE TABLE IF NOT EXISTS spectra.identity_providers (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  kind         text NOT NULL CHECK (kind IN ('oidc','saml')),
  config_enc   text NOT NULL,
  created_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('identity_providers');

-- Pre-tenant assertion replay cache (T-P0-TEN-09): no tenant_id column, no RLS.
CREATE TABLE IF NOT EXISTS spectra.sso_replay_cache (
  nonce_hash       text PRIMARY KEY,
  resolved_tenant  text,
  seen_at          text NOT NULL,
  expires_at       text NOT NULL
);
GRANT SELECT, INSERT, UPDATE, DELETE ON spectra.sso_replay_cache TO aise_app;
