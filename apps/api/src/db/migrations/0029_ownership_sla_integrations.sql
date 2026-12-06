-- Phase 2 Slice D (WP-2.8). Remapped from Nov 28 plan's 0025_*.
-- Ownership, SLA clocks, and encrypted Jira/Slack integration records.

ALTER TABLE spectra.projects
  ADD COLUMN IF NOT EXISTS is_private boolean NOT NULL DEFAULT true;

-- Expand finding status for Jira "Done" → pending verification (never auto-fixed).
DO $$
DECLARE
  c record;
BEGIN
  FOR c IN
    SELECT conname FROM pg_constraint
     WHERE conrelid = 'spectra.scan_findings'::regclass
       AND contype = 'c'
       AND pg_get_constraintdef(oid) ILIKE '%status%'
  LOOP
    EXECUTE format('ALTER TABLE spectra.scan_findings DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

ALTER TABLE spectra.scan_findings
  ADD CONSTRAINT scan_findings_status_check
  CHECK (status IN (
    'open','confirmed','false_positive','accepted_risk','fixed',
    'fixed_pending_verification'
  ));

CREATE TABLE IF NOT EXISTS spectra.repository_commits (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id   text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  sha          text NOT NULL,
  author_email text NOT NULL,
  author_name  text,
  committed_at text NOT NULL,
  is_bot       boolean NOT NULL DEFAULT false,
  UNIQUE (tenant_id, project_id, sha)
);
CALL spectra.enable_tenant_rls('repository_commits');

CREATE TABLE IF NOT EXISTS spectra.finding_ownership (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id   text NOT NULL,
  owner_handle text NOT NULL,
  source       text NOT NULL CHECK (source IN ('codeowners','committer_fallback','manual')),
  created_at   text NOT NULL,
  UNIQUE (tenant_id, finding_id)
);
CALL spectra.enable_tenant_rls('finding_ownership');

CREATE TABLE IF NOT EXISTS spectra.sla_policy (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  act_days     integer NOT NULL DEFAULT 7,
  attend_days  integer NOT NULL DEFAULT 30,
  track_star_days integer,
  track_days   integer,
  updated_at   text NOT NULL,
  UNIQUE (tenant_id)
);
CALL spectra.enable_tenant_rls('sla_policy');

CREATE TABLE IF NOT EXISTS spectra.sla_alert_deliveries (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id   text NOT NULL,
  threshold    text NOT NULL,
  delivered_at text NOT NULL,
  UNIQUE (tenant_id, finding_id, threshold)
);
CALL spectra.enable_tenant_rls('sla_alert_deliveries');

CREATE TABLE IF NOT EXISTS spectra.tenant_integrations (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  provider        text NOT NULL CHECK (provider IN ('jira','slack')),
  config_enc      text NOT NULL,
  webhook_token   text NOT NULL,
  created_at      text NOT NULL,
  UNIQUE (tenant_id, provider),
  UNIQUE (webhook_token)
);
CALL spectra.enable_tenant_rls('tenant_integrations');

CREATE TABLE IF NOT EXISTS spectra.jira_issue_links (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id   text NOT NULL,
  issue_key    text NOT NULL,
  issue_url    text,
  label        text NOT NULL,
  created_at   text NOT NULL,
  UNIQUE (tenant_id, finding_id)
);
CALL spectra.enable_tenant_rls('jira_issue_links');

CREATE TABLE IF NOT EXISTS spectra.slack_notification_deliveries (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id   text NOT NULL,
  channel      text NOT NULL,
  delivered_at text NOT NULL
);
CALL spectra.enable_tenant_rls('slack_notification_deliveries');

-- Pre-tenant webhook lookup (token only; no aise_app grant of BYPASSRLS).
CREATE OR REPLACE FUNCTION spectra.lookup_integration_by_webhook_token(p_token text)
RETURNS TABLE (id text, tenant_id text, provider text, config_enc text)
LANGUAGE sql
SECURITY DEFINER
SET search_path = spectra, pg_temp
AS $$
  SELECT i.id, i.tenant_id, i.provider, i.config_enc
    FROM spectra.tenant_integrations i
   WHERE i.webhook_token = p_token
   LIMIT 1;
$$;
REVOKE ALL ON FUNCTION spectra.lookup_integration_by_webhook_token(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_integration_by_webhook_token(text) TO aise_app;
