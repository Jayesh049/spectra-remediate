-- Phase 3 (WP-3.1–3.10): EDGEMAP / OpenAPI drift / ingest keys / runtime alerts / ROUTE-PULSE baselines.
-- High-volume HTTP events live in ClickHouse (or chdb in tests); Postgres holds control-plane state.

CREATE TABLE IF NOT EXISTS spectra.openapi_specs (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id   text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  source       text NOT NULL,
  version      text,
  document     jsonb NOT NULL,
  content_sha  text NOT NULL,
  source_path  text,
  spec_version text,
  sha256       text,
  created_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('openapi_specs');

CREATE TABLE IF NOT EXISTS spectra.edgemap_verdicts (
  id            text PRIMARY KEY,
  tenant_id     text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id    text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  endpoint_id   text,
  finding_id    text,
  exposure_kind text NOT NULL,
  verdict       text NOT NULL,
  confidence    double precision NOT NULL DEFAULT 0,
  evidence      jsonb NOT NULL DEFAULT '{}'::jsonb,
  computed_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('edgemap_verdicts');

CREATE TABLE IF NOT EXISTS spectra.edgemap_drift_events (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id   text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  kind         text NOT NULL CHECK (kind IN ('undocumented','stale','auth_mismatch','method_mismatch')),
  detail       jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('edgemap_drift_events');

CREATE TABLE IF NOT EXISTS spectra.ingest_keys (
  id            text PRIMARY KEY,
  tenant_id     text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id    text,
  name          text NOT NULL DEFAULT '',
  token_hmac    text NOT NULL,
  revoked_at    text,
  created_at    text NOT NULL,
  UNIQUE (token_hmac)
);
CALL spectra.enable_tenant_rls('ingest_keys');

-- Pre-tenant lookup by HMAC (OTLP ingest has no session yet).
CREATE OR REPLACE FUNCTION spectra.lookup_ingest_key(p_hash text)
RETURNS TABLE (id text, tenant_id text, name text)
LANGUAGE sql SECURITY DEFINER SET search_path = spectra, pg_temp AS $$
  SELECT k.id, k.tenant_id, k.name
    FROM spectra.ingest_keys k
   WHERE k.token_hmac = p_hash AND k.revoked_at IS NULL
   LIMIT 1;
$$;
REVOKE ALL ON FUNCTION spectra.lookup_ingest_key(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_ingest_key(text) TO aise_app;

CREATE TABLE IF NOT EXISTS spectra.runtime_alerts (
  id            text PRIMARY KEY,
  tenant_id     text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id    text REFERENCES spectra.projects(id) ON DELETE SET NULL,
  endpoint_id   text,
  rule_id       text NOT NULL,
  severity      text NOT NULL,
  title         text NOT NULL,
  detail        jsonb NOT NULL DEFAULT '{}'::jsonb,
  suppressed    boolean NOT NULL DEFAULT false,
  created_at    text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runtime_alerts_tenant_time ON spectra.runtime_alerts (tenant_id, created_at DESC);
CALL spectra.enable_tenant_rls('runtime_alerts');

CREATE TABLE IF NOT EXISTS spectra.alert_entities (
  id         text PRIMARY KEY,
  tenant_id  text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  alert_id   text NOT NULL REFERENCES spectra.runtime_alerts(id) ON DELETE CASCADE,
  kind       text NOT NULL,
  value      text NOT NULL
);
CALL spectra.enable_tenant_rls('alert_entities');

CREATE TABLE IF NOT EXISTS spectra.alert_suppressions (
  id         text PRIMARY KEY,
  tenant_id  text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  rule_id    text NOT NULL,
  reason     text NOT NULL,
  until_at   text,
  created_at text NOT NULL
);
CALL spectra.enable_tenant_rls('alert_suppressions');

CREATE TABLE IF NOT EXISTS spectra.route_pulse_baselines (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id   text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  route_key    text NOT NULL,
  baseline     jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at   text NOT NULL,
  UNIQUE (tenant_id, project_id, route_key)
);
CALL spectra.enable_tenant_rls('route_pulse_baselines');
