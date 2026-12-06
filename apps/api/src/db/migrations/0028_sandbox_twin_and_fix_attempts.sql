-- Phase 2 Slice D (WP-2.6, WP-2.7, 05 TWIN-RUN). Remapped from Nov 28 plan's 0024_*.
-- Extends project_run_profile; adds fix_attempt state machine and write-once twin_run_reports.
-- Legacy remediation_fix_evidence (0011/0012) stays for search/prove workflows.

ALTER TABLE spectra.project_run_profile
  ADD COLUMN IF NOT EXISTS source text,
  ADD COLUMN IF NOT EXISTS config_sha256 text,
  ADD COLUMN IF NOT EXISTS fix_enabled boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS allowed_paths jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS max_diff_lines integer NOT NULL DEFAULT 60,
  ADD COLUMN IF NOT EXISTS test_timeout_seconds integer NOT NULL DEFAULT 900,
  ADD COLUMN IF NOT EXISTS runtime_spec jsonb;

CREATE TABLE IF NOT EXISTS spectra.fix_attempt (
  id               text PRIMARY KEY,
  tenant_id        text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id       text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  finding_id       text NOT NULL,
  attempt_no       integer NOT NULL CHECK (attempt_no BETWEEN 1 AND 3),
  state            text NOT NULL
    CHECK (state IN (
      'queued','preparing','verifying','verified','builds_but_unverified',
      'rejected_guards','failed','applied','abandoned'
    )),
  checks           jsonb NOT NULL DEFAULT '{}'::jsonb,
  classification   text,
  pr_url           text,
  idempotency_key  text NOT NULL,
  created_at       text NOT NULL,
  updated_at       text NOT NULL,
  UNIQUE (tenant_id, finding_id, attempt_no),
  UNIQUE (tenant_id, idempotency_key)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_fix_attempt_one_active
  ON spectra.fix_attempt (tenant_id, finding_id)
  WHERE state IN ('queued','preparing','verifying');
CALL spectra.enable_tenant_rls('fix_attempt');

CREATE TABLE IF NOT EXISTS spectra.twin_run_reports (
  id                text PRIMARY KEY,
  tenant_id         text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id        text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  finding_id        text NOT NULL,
  fix_attempt_id    text NOT NULL REFERENCES spectra.fix_attempt(id) ON DELETE CASCADE,
  benign_pass       boolean NOT NULL,
  attack_neutralized boolean NOT NULL,
  report            jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at        text NOT NULL
);
CALL spectra.enable_tenant_rls('twin_run_reports');
REVOKE UPDATE, DELETE ON spectra.twin_run_reports FROM aise_app;
