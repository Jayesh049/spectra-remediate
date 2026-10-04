-- Real-time engine, Phase 1: the finding lifecycle and the tables the traffic engine, the verifier
-- and the remediation engine write.
--
-- The existing `status` column and its CHECK stay exactly as they are: the Security page and the
-- Phase 1 tests read it, and the store keeps it in step with `lifecycle_state`. Everything new is
-- additive, with defaults, so a scan that predates this migration is unchanged.

ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS lifecycle_state    text NOT NULL DEFAULT 'analyzed';
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS origin             text NOT NULL DEFAULT 'CODE';
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS where_facts        jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS root_cause         jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS impact             jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS detection_sources  text[] NOT NULL DEFAULT '{}';
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS evidence           jsonb NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS confidence_detail  jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS verification       jsonb NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS remediation_class  text;
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS compat_risk        text;
-- `remediation` (text) already holds the rule's advice; the structured proposal gets its own column.
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS remediation_proposal jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE spectra.scan_findings ADD COLUMN IF NOT EXISTS endpoint_id        text;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'scan_findings_lifecycle_state_check') THEN
    ALTER TABLE spectra.scan_findings ADD CONSTRAINT scan_findings_lifecycle_state_check CHECK (lifecycle_state IN (
      'observed','potential','analyzed','evidence_collected','safely_confirmed','verified','risk_assessed',
      'remediation_generated','fixed','rechecked','resolved',
      'false_positive','accepted_risk','reopened','manual_verification_required'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'scan_findings_origin_check') THEN
    ALTER TABLE spectra.scan_findings ADD CONSTRAINT scan_findings_origin_check CHECK (origin IN (
      'CODE','CONFIGURATION','DEPENDENCY','RUNTIME','ARCHITECTURE','BUSINESS_LOGIC'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'scan_findings_remediation_class_check') THEN
    ALTER TABLE spectra.scan_findings ADD CONSTRAINT scan_findings_remediation_class_check CHECK (
      remediation_class IS NULL OR remediation_class IN ('SAFE_TO_AUTOFIX','REVIEW_BEFORE_FIX','MANUAL_REMEDIATION'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'scan_findings_compat_risk_check') THEN
    ALTER TABLE spectra.scan_findings ADD CONSTRAINT scan_findings_compat_risk_check CHECK (
      compat_risk IS NULL OR compat_risk IN ('LOW','MEDIUM','HIGH'));
  END IF;
END $$;

-- Rows that predate the lifecycle take the state their status implies.
UPDATE spectra.scan_findings
   SET lifecycle_state = CASE status
                           WHEN 'confirmed'      THEN 'verified'
                           WHEN 'false_positive' THEN 'false_positive'
                           WHEN 'accepted_risk'  THEN 'accepted_risk'
                           WHEN 'fixed'          THEN 'fixed'
                           ELSE 'analyzed'
                         END
 WHERE lifecycle_state = 'analyzed' AND status <> 'open';

UPDATE spectra.scan_findings SET origin = 'DEPENDENCY' WHERE kind = 'dependency' AND origin = 'CODE';

CREATE INDEX IF NOT EXISTS idx_scan_findings_lifecycle ON spectra.scan_findings (tenant_id, project_id, lifecycle_state);

-- What the traffic engine saw: one row per observed request, already normalised and redacted.
-- Bodies and credentials never reach this table; `request` and `response` hold the summaries only.
CREATE TABLE IF NOT EXISTS spectra.traffic_events (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id      text NOT NULL,
  application_id  text NOT NULL,
  observed_at     text NOT NULL,
  source          text NOT NULL CHECK (source IN ('proxy','observer','probe','import')),
  method          text NOT NULL,
  scheme          text NOT NULL,
  host            text NOT NULL,
  port            integer NOT NULL,
  path            text NOT NULL,
  route_template  text,
  status_code     integer,
  duration_ms     integer,
  endpoint_id     text,
  request         jsonb NOT NULL DEFAULT '{}'::jsonb,
  response        jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_traffic_events_project ON spectra.traffic_events (tenant_id, project_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_events_endpoint ON spectra.traffic_events (tenant_id, endpoint_id);

-- The exposure map: every route the application serves, from traffic and from source, merged.
CREATE TABLE IF NOT EXISTS spectra.endpoints (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id      text NOT NULL,
  application_id  text NOT NULL,
  host            text NOT NULL,
  method          text NOT NULL,
  route_template  text NOT NULL,
  discovered_by   text NOT NULL CHECK (discovered_by IN ('runtime','source','both')),
  handler         jsonb NOT NULL DEFAULT '{}'::jsonb,
  authentication  text NOT NULL DEFAULT 'unknown' CHECK (authentication IN ('required','anonymous','unknown')),
  authz           jsonb NOT NULL DEFAULT '{"required":"unknown","policies":[],"roles":[]}'::jsonb,
  hit_count       integer NOT NULL DEFAULT 0,
  status_codes    jsonb NOT NULL DEFAULT '{}'::jsonb,
  first_seen_at   text NOT NULL,
  last_seen_at    text NOT NULL,
  UNIQUE (tenant_id, project_id, host, method, route_template)
);
CREATE INDEX IF NOT EXISTS idx_endpoints_project ON spectra.endpoints (tenant_id, project_id, last_seen_at DESC);

CREATE TABLE IF NOT EXISTS spectra.endpoint_parameters (
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  endpoint_id     text NOT NULL REFERENCES spectra.endpoints(id) ON DELETE CASCADE,
  name            text NOT NULL,
  location        text NOT NULL CHECK (location IN ('query','path','header','cookie','body','form','multipart','file')),
  value_kind      text NOT NULL DEFAULT 'unknown',
  binding_source  text,
  shape           jsonb NOT NULL DEFAULT '{}'::jsonb,
  reaches_sinks   text[] NOT NULL DEFAULT '{}',
  first_seen_at   text NOT NULL,
  last_seen_at    text NOT NULL,
  PRIMARY KEY (tenant_id, endpoint_id, name, location)
);

-- Every verification the engine ran: benign probes, builds, tests, re-checks, regressions.
-- Stored in full so a result can be reproduced and audited.
CREATE TABLE IF NOT EXISTS spectra.security_verifications (
  id            text PRIMARY KEY,
  tenant_id     text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id    text NOT NULL,
  finding_id    text NOT NULL REFERENCES spectra.scan_findings(id) ON DELETE CASCADE,
  kind          text NOT NULL CHECK (kind IN ('safe-probe','build','functional-test','security-recheck','regression','compare')),
  outcome       text NOT NULL CHECK (outcome IN ('confirmed','not_confirmed','inconclusive','passed','failed','skipped')),
  summary       text NOT NULL,
  detail        jsonb NOT NULL DEFAULT '{}'::jsonb,
  scope         jsonb NOT NULL DEFAULT '{}'::jsonb,
  reproducible  integer NOT NULL DEFAULT 1,
  started_at    text NOT NULL,
  finished_at   text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_security_verifications_finding ON spectra.security_verifications (tenant_id, finding_id, started_at DESC);

-- Proposed fixes, classified. A proposal is never the source: applying one is a separate, recorded act.
CREATE TABLE IF NOT EXISTS spectra.remediation_proposals (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id      text NOT NULL,
  finding_id      text NOT NULL REFERENCES spectra.scan_findings(id) ON DELETE CASCADE,
  classification  text NOT NULL CHECK (classification IN ('SAFE_TO_AUTOFIX','REVIEW_BEFORE_FIX','MANUAL_REMEDIATION')),
  compat_risk     text NOT NULL CHECK (compat_risk IN ('LOW','MEDIUM','HIGH')),
  strategy_id     text NOT NULL,
  title           text NOT NULL,
  proposal        jsonb NOT NULL DEFAULT '{}'::jsonb,
  auto_applicable integer NOT NULL DEFAULT 0,
  applied_at      text,
  applied_by      text,
  created_at      text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_remediation_proposals_finding ON spectra.remediation_proposals (tenant_id, finding_id, created_at DESC);

CALL spectra.enable_tenant_rls('traffic_events', 'endpoints', 'endpoint_parameters', 'security_verifications', 'remediation_proposals');
