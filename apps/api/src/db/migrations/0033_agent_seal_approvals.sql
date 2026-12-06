-- Phase 5 (WP-5.1–5.9) + shared 10 SEAL approval core used by Phase 6.

CREATE TABLE IF NOT EXISTS spectra.agent_runs (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id   text,
  incident_id  text REFERENCES spectra.incidents(id) ON DELETE SET NULL,
  state        text NOT NULL DEFAULT 'running'
    CHECK (state IN ('running','paused','awaiting_approval','completed','failed','cancelled')),
  status       text,
  step_count   integer NOT NULL DEFAULT 0,
  steps_used   integer NOT NULL DEFAULT 0,
  cost_usd     numeric(12,6) NOT NULL DEFAULT 0,
  max_steps    integer NOT NULL DEFAULT 12,
  max_cost_usd numeric(12,6) NOT NULL DEFAULT 0.5,
  created_by   text NOT NULL,
  created_at   text NOT NULL,
  updated_at   text NOT NULL,
  finished_at  text
);
CALL spectra.enable_tenant_rls('agent_runs');

CREATE TABLE IF NOT EXISTS spectra.tool_calls (
  id             text PRIMARY KEY,
  tenant_id      text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  run_id         text NOT NULL REFERENCES spectra.agent_runs(id) ON DELETE CASCADE,
  tier           text NOT NULL CHECK (tier IN ('READ','PROPOSE','ACT')),
  tool_name      text NOT NULL,
  args_hash      text NOT NULL,
  args_json      jsonb NOT NULL DEFAULT '{}'::jsonb,
  result_json    jsonb,
  result_status  text,
  provenance     jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at     text NOT NULL
);
CALL spectra.enable_tenant_rls('tool_calls');

CREATE TABLE IF NOT EXISTS spectra.approval_requests (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  source_type     text NOT NULL CHECK (source_type IN ('agent','playbook','shield')),
  source_id       text NOT NULL,
  args_hash       text NOT NULL,
  token_hmac      text NOT NULL,
  nonce           text NOT NULL,
  provenance      jsonb NOT NULL DEFAULT '{}'::jsonb,
  action_tier     text NOT NULL CHECK (action_tier IN ('contain','block')),
  reauth_required boolean NOT NULL DEFAULT false,
  requested_by    text NOT NULL,
  approved_by     text,
  status          text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','approved','rejected','consumed','expired')),
  created_at      text NOT NULL,
  decided_at      text,
  CHECK (approved_by IS NULL OR approved_by <> requested_by)
);
CALL spectra.enable_tenant_rls('approval_requests');
CREATE UNIQUE INDEX IF NOT EXISTS idx_approval_token_hmac ON spectra.approval_requests (tenant_id, token_hmac);
