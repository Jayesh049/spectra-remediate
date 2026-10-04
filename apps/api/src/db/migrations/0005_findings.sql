-- Phase 1, WP-1.6: scans, findings and what they are made of.
--
-- The finding table is keyed by fingerprint, not by line number, so a finding survives the file
-- moving and the code around it changing. Occurrences record where it was seen in each scan.
-- Secrets get a side table that holds a hash and a masked preview, never the value.

ALTER TABLE spectra.projects ADD COLUMN IF NOT EXISTS installation_id text;
ALTER TABLE spectra.projects ADD COLUMN IF NOT EXISTS provider_repo_id text;
ALTER TABLE spectra.projects ADD COLUMN IF NOT EXISTS default_branch text;
ALTER TABLE spectra.projects ADD COLUMN IF NOT EXISTS archived integer NOT NULL DEFAULT 0;

ALTER TABLE spectra.github_installations ADD COLUMN IF NOT EXISTS account_type text;
ALTER TABLE spectra.github_installations ADD COLUMN IF NOT EXISTS suspended_at text;

CREATE TABLE IF NOT EXISTS spectra.scans (
  id             text PRIMARY KEY,
  tenant_id      text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id     text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  commit_sha     text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{7,40}$'),
  ref            text,
  trigger        text NOT NULL CHECK (trigger IN ('push','pull_request','manual','schedule','onboarding')),
  pr_number      integer,
  status         text NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued','fetching','analysing','normalising','completed','failed','cancelled')),
  is_default_branch integer NOT NULL DEFAULT 0,
  tool_versions  jsonb NOT NULL DEFAULT '{}'::jsonb,
  stats          jsonb NOT NULL DEFAULT '{}'::jsonb,
  error          text,
  created_at     text NOT NULL,
  finished_at    text
);
CREATE INDEX IF NOT EXISTS idx_scans_project ON spectra.scans (tenant_id, project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_commit ON spectra.scans (tenant_id, project_id, commit_sha);

CREATE TABLE IF NOT EXISTS spectra.scan_findings (
  id               text PRIMARY KEY,
  tenant_id        text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id       text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  fingerprint      text NOT NULL,
  kind             text NOT NULL CHECK (kind IN ('sast','secret','dependency','hygiene')),
  rule_id          text NOT NULL,
  title            text NOT NULL,
  message          text NOT NULL DEFAULT '',
  remediation      text NOT NULL DEFAULT '',
  cwe              integer[] NOT NULL DEFAULT '{}',
  owasp            text[] NOT NULL DEFAULT '{}',
  severity         text NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  confidence       text NOT NULL CHECK (confidence IN ('high','medium','low')),
  status           text NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open','confirmed','false_positive','accepted_risk','fixed')),
  status_reason    text,
  status_by        text,
  accepted_until   text,
  first_seen_scan  text NOT NULL,
  last_seen_scan   text NOT NULL,
  first_seen_at    text NOT NULL,
  last_seen_at     text NOT NULL,
  risk             jsonb NOT NULL DEFAULT '{}'::jsonb,
  extra            jsonb NOT NULL DEFAULT '{}'::jsonb,
  UNIQUE (tenant_id, project_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_scan_findings_project ON spectra.scan_findings (tenant_id, project_id, status);
CREATE INDEX IF NOT EXISTS idx_scan_findings_severity ON spectra.scan_findings (tenant_id, severity);

CREATE TABLE IF NOT EXISTS spectra.scan_finding_occurrences (
  tenant_id   text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id  text NOT NULL REFERENCES spectra.scan_findings(id) ON DELETE CASCADE,
  scan_id     text NOT NULL REFERENCES spectra.scans(id) ON DELETE CASCADE,
  path        text NOT NULL,
  start_line  integer NOT NULL DEFAULT 0,
  end_line    integer NOT NULL DEFAULT 0,
  snippet     text,
  trace       jsonb NOT NULL DEFAULT '[]'::jsonb,
  PRIMARY KEY (tenant_id, finding_id, scan_id)
);

-- Never the secret itself: a hash for grouping, and a preview that shows the shape.
CREATE TABLE IF NOT EXISTS spectra.secret_details (
  tenant_id        text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id       text NOT NULL REFERENCES spectra.scan_findings(id) ON DELETE CASCADE,
  secret_sha256    text NOT NULL,
  preview          text NOT NULL,
  detector         text NOT NULL,
  entropy          numeric,
  in_history_only  integer NOT NULL DEFAULT 0,
  commit_sha       text,
  PRIMARY KEY (tenant_id, finding_id)
);

CREATE TABLE IF NOT EXISTS spectra.dependencies (
  tenant_id   text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  scan_id     text NOT NULL REFERENCES spectra.scans(id) ON DELETE CASCADE,
  ecosystem   text NOT NULL,
  name        text NOT NULL,
  version     text NOT NULL,
  direct      integer NOT NULL DEFAULT 0,
  manifest    text NOT NULL,
  purl        text NOT NULL,
  licence     text,
  PRIMARY KEY (tenant_id, scan_id, purl, manifest)
);

-- Deliberately not tenant scoped: a webhook arrives before the tenant is known, and this table
-- holds nothing but an identifier and an event name, so that a redelivery is not scanned twice.
CREATE TABLE IF NOT EXISTS spectra.webhook_deliveries (
  delivery_id  text PRIMARY KEY,
  event        text NOT NULL,
  received_at  text NOT NULL
);
GRANT SELECT, INSERT, DELETE ON spectra.webhook_deliveries TO aise_app;

CALL spectra.enable_tenant_rls('scans', 'scan_findings', 'scan_finding_occurrences', 'secret_details', 'dependencies');

-- A webhook is verified by its signature before any tenant is known. This is the only way to read
-- the installation row without a tenant: one row, by the installation id the signature vouched for.
CREATE OR REPLACE FUNCTION spectra.lookup_installation(p_installation_id text)
  RETURNS TABLE (id text, tenant_id text, installation_id text, account_login text, suspended_at text)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = spectra, public
  AS $$
  SELECT i.id, i.tenant_id, i.installation_id, i.account_login, i.suspended_at
    FROM spectra.github_installations i
   WHERE i.installation_id = p_installation_id
   LIMIT 1
  $$;
REVOKE ALL ON FUNCTION spectra.lookup_installation(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_installation(text) TO aise_app;
