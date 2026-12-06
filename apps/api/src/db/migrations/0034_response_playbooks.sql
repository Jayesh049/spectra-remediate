-- Phase 6 (WP-6.1–6.8): SEAL playbooks, change records, kill switch.

CREATE TABLE IF NOT EXISTS spectra.playbook_versions (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  name         text NOT NULL,
  version      integer NOT NULL,
  body         jsonb NOT NULL,
  document     jsonb,
  created_by   text NOT NULL,
  created_at   text NOT NULL,
  UNIQUE (tenant_id, name, version)
);
CALL spectra.enable_tenant_rls('playbook_versions');

CREATE TABLE IF NOT EXISTS spectra.playbook_executions (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  playbook_id     text NOT NULL REFERENCES spectra.playbook_versions(id) ON DELETE CASCADE,
  mode            text NOT NULL CHECK (mode IN ('dry_run','live')),
  state           text NOT NULL DEFAULT 'planned'
    CHECK (state IN ('planned','awaiting_approval','applying','completed','failed','rolled_back')),
  status          text,
  approval_id     text REFERENCES spectra.approval_requests(id) ON DELETE SET NULL,
  created_by      text NOT NULL,
  created_at      text NOT NULL,
  updated_at      text NOT NULL,
  started_at      text,
  finished_at     text
);
CALL spectra.enable_tenant_rls('playbook_executions');

CREATE TABLE IF NOT EXISTS spectra.change_records (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  execution_id    text NOT NULL REFERENCES spectra.playbook_executions(id) ON DELETE CASCADE,
  adapter         text NOT NULL,
  target          text,
  action          text,
  before_state    jsonb NOT NULL DEFAULT '{}'::jsonb,
  after_state     jsonb NOT NULL DEFAULT '{}'::jsonb,
  detail          jsonb,
  status          text NOT NULL CHECK (status IN ('planned','applied','reverted','failed')),
  expires_at      text,
  created_at      text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_change_record_expiry
  ON spectra.change_records (tenant_id, expires_at)
  WHERE status = 'applied';
CALL spectra.enable_tenant_rls('change_records');
-- Append-friendly: status may move applied→reverted; hard deletes stay blocked.
REVOKE DELETE ON spectra.change_records FROM aise_app;

CREATE TABLE IF NOT EXISTS spectra.protected_targets (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  kind         text NOT NULL,
  value        text NOT NULL,
  reason       text NOT NULL,
  UNIQUE (tenant_id, kind, value)
);
CALL spectra.enable_tenant_rls('protected_targets');

CREATE TABLE IF NOT EXISTS spectra.response_settings (
  tenant_id    text PRIMARY KEY REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  kill_switch  boolean NOT NULL DEFAULT false,
  updated_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('response_settings');
