-- Phase 7 (WP-7.6–7.7): residency flags, CMK hooks on tenant_data_keys, hybrid runners.

ALTER TABLE spectra.tenants
  ADD COLUMN IF NOT EXISTS region text,
  ADD COLUMN IF NOT EXISTS deployment text,
  ADD COLUMN IF NOT EXISTS retention_policy jsonb;

CREATE INDEX IF NOT EXISTS idx_tenant_data_keys_cmk
  ON spectra.tenant_data_keys (tenant_id)
  WHERE cmk_key_arn IS NOT NULL;

CREATE TABLE IF NOT EXISTS spectra.runners (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  name         text NOT NULL,
  public_key   text NOT NULL,
  last_seen_at text,
  created_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('runners');

CREATE TABLE IF NOT EXISTS spectra.runner_tokens (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  runner_id    text NOT NULL REFERENCES spectra.runners(id) ON DELETE CASCADE,
  token_hash   text NOT NULL,
  expires_at   text NOT NULL,
  revoked_at   text,
  created_at   text NOT NULL DEFAULT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  UNIQUE (token_hash)
);
CALL spectra.enable_tenant_rls('runner_tokens');
