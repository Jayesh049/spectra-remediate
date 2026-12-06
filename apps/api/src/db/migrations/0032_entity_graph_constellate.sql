-- Phase 4 (WP-4.1–4.9): CONSTELLATE entity graph and incidents.

CREATE TABLE IF NOT EXISTS spectra.entities (
  id         text PRIMARY KEY,
  tenant_id  text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  kind       text NOT NULL,
  key        text NOT NULL,
  label      text,
  meta       jsonb NOT NULL DEFAULT '{}'::jsonb,
  first_ts   text NOT NULL,
  last_ts    text NOT NULL,
  UNIQUE (tenant_id, kind, key)
);
CALL spectra.enable_tenant_rls('entities');

CREATE TABLE IF NOT EXISTS spectra.entity_edges (
  id         text PRIMARY KEY,
  tenant_id  text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  src        text NOT NULL,
  dst        text NOT NULL,
  weight     double precision NOT NULL DEFAULT 1,
  reason     text,
  ts         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_entity_edges_src_ts
  ON spectra.entity_edges (tenant_id, src, ts DESC) INCLUDE (dst, weight);
CALL spectra.enable_tenant_rls('entity_edges');

CREATE TABLE IF NOT EXISTS spectra.incidents (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  title        text NOT NULL,
  chain_score  double precision NOT NULL DEFAULT 0,
  status       text NOT NULL DEFAULT 'open'
    CHECK (status IN ('open','investigating','contained','closed')),
  narrative    text,
  summary      text,
  closed_at    text,
  created_at   text NOT NULL,
  updated_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('incidents');

CREATE TABLE IF NOT EXISTS spectra.incident_alerts (
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  incident_id  text NOT NULL REFERENCES spectra.incidents(id) ON DELETE CASCADE,
  alert_id     text NOT NULL REFERENCES spectra.runtime_alerts(id) ON DELETE CASCADE,
  PRIMARY KEY (tenant_id, incident_id, alert_id)
);
CALL spectra.enable_tenant_rls('incident_alerts');

CREATE TABLE IF NOT EXISTS spectra.incident_feedback (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  incident_id  text NOT NULL REFERENCES spectra.incidents(id) ON DELETE CASCADE,
  kind         text NOT NULL CHECK (kind IN ('merge','split','benign','confirmed','stop_entity')),
  payload      jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_by   text NOT NULL,
  created_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('incident_feedback');

CREATE TABLE IF NOT EXISTS spectra.entity_anti_edges (
  id         text PRIMARY KEY,
  tenant_id  text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  a          text NOT NULL,
  b          text NOT NULL,
  reason     text NOT NULL,
  created_at text NOT NULL
);
CALL spectra.enable_tenant_rls('entity_anti_edges');
