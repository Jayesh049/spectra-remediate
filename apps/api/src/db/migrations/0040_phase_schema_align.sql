-- Align interim Phase 3–8 tables (created under alternate drafts) with the console/API stores.
-- Every legacy backfill is gated on column existence so fresh installs (no source_path/etc.) succeed.

-- tenants (Phase 7 residency)
ALTER TABLE spectra.tenants
  ADD COLUMN IF NOT EXISTS deployment text,
  ADD COLUMN IF NOT EXISTS retention_policy jsonb;

-- openapi_specs
ALTER TABLE spectra.openapi_specs
  ADD COLUMN IF NOT EXISTS source text,
  ADD COLUMN IF NOT EXISTS version text,
  ADD COLUMN IF NOT EXISTS content_sha text,
  ADD COLUMN IF NOT EXISTS source_path text,
  ADD COLUMN IF NOT EXISTS spec_version text,
  ADD COLUMN IF NOT EXISTS sha256 text;

DO $$
BEGIN
  UPDATE spectra.openapi_specs
     SET source = COALESCE(source, source_path, 'upload')
   WHERE source IS NULL;
  UPDATE spectra.openapi_specs
     SET version = COALESCE(version, spec_version)
   WHERE version IS NULL;
  UPDATE spectra.openapi_specs
     SET content_sha = COALESCE(content_sha, sha256, '')
   WHERE content_sha IS NULL;
END $$;

-- edgemap_verdicts
ALTER TABLE spectra.edgemap_verdicts
  ADD COLUMN IF NOT EXISTS endpoint_id text,
  ADD COLUMN IF NOT EXISTS finding_id text,
  ADD COLUMN IF NOT EXISTS exposure_kind text,
  ADD COLUMN IF NOT EXISTS verdict text,
  ADD COLUMN IF NOT EXISTS confidence double precision NOT NULL DEFAULT 0;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'spectra' AND table_name = 'edgemap_verdicts' AND column_name = 'verdict'
  ) THEN
    UPDATE spectra.edgemap_verdicts
       SET exposure_kind = COALESCE(exposure_kind, verdict, 'unknown')
     WHERE exposure_kind IS NULL;
    UPDATE spectra.edgemap_verdicts
       SET verdict = COALESCE(verdict, exposure_kind, 'unknown')
     WHERE verdict IS NULL;
  ELSE
    UPDATE spectra.edgemap_verdicts
       SET exposure_kind = COALESCE(exposure_kind, 'unknown')
     WHERE exposure_kind IS NULL;
  END IF;
END $$;

-- runtime_alerts
ALTER TABLE spectra.runtime_alerts
  ADD COLUMN IF NOT EXISTS endpoint_id text,
  ADD COLUMN IF NOT EXISTS rule_id text NOT NULL DEFAULT 'unknown',
  ADD COLUMN IF NOT EXISTS suppressed boolean NOT NULL DEFAULT false;

-- entities
ALTER TABLE spectra.entities
  ADD COLUMN IF NOT EXISTS key text,
  ADD COLUMN IF NOT EXISTS label text,
  ADD COLUMN IF NOT EXISTS meta jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS first_ts text,
  ADD COLUMN IF NOT EXISTS last_ts text,
  ADD COLUMN IF NOT EXISTS value text,
  ADD COLUMN IF NOT EXISTS created_at text;

DO $$
BEGIN
  UPDATE spectra.entities SET key = COALESCE(key, value, id) WHERE key IS NULL;
  UPDATE spectra.entities
     SET first_ts = COALESCE(first_ts, created_at, to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
   WHERE first_ts IS NULL;
  UPDATE spectra.entities SET last_ts = COALESCE(last_ts, created_at, first_ts) WHERE last_ts IS NULL;
END $$;

-- incidents
ALTER TABLE spectra.incidents
  ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'open',
  ADD COLUMN IF NOT EXISTS narrative text,
  ADD COLUMN IF NOT EXISTS summary text,
  ADD COLUMN IF NOT EXISTS closed_at text,
  ADD COLUMN IF NOT EXISTS updated_at text;

DO $$
BEGIN
  UPDATE spectra.incidents SET narrative = COALESCE(narrative, summary) WHERE narrative IS NULL;
  UPDATE spectra.incidents SET updated_at = COALESCE(updated_at, created_at) WHERE updated_at IS NULL;
  UPDATE spectra.incidents SET status = 'closed' WHERE closed_at IS NOT NULL AND status = 'open';
END $$;

-- agent_runs
ALTER TABLE spectra.agent_runs
  ADD COLUMN IF NOT EXISTS incident_id text,
  ADD COLUMN IF NOT EXISTS state text,
  ADD COLUMN IF NOT EXISTS status text,
  ADD COLUMN IF NOT EXISTS step_count integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS steps_used integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS created_by text NOT NULL DEFAULT 'system',
  ADD COLUMN IF NOT EXISTS updated_at text,
  ADD COLUMN IF NOT EXISTS finished_at text;

DO $$
BEGIN
  UPDATE spectra.agent_runs SET state = COALESCE(state, status, 'running') WHERE state IS NULL;
  UPDATE spectra.agent_runs SET step_count = COALESCE(NULLIF(step_count, 0), steps_used, 0);
  UPDATE spectra.agent_runs SET updated_at = COALESCE(updated_at, finished_at, created_at) WHERE updated_at IS NULL;
END $$;

-- tool_calls
ALTER TABLE spectra.tool_calls
  ADD COLUMN IF NOT EXISTS args_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS result_json jsonb,
  ADD COLUMN IF NOT EXISTS provenance jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS args_hash text,
  ADD COLUMN IF NOT EXISTS result_status text;

-- playbook_versions
ALTER TABLE spectra.playbook_versions
  ADD COLUMN IF NOT EXISTS body jsonb,
  ADD COLUMN IF NOT EXISTS document jsonb,
  ADD COLUMN IF NOT EXISTS created_by text NOT NULL DEFAULT 'system';

DO $$
BEGIN
  UPDATE spectra.playbook_versions SET body = COALESCE(body, document, '{}'::jsonb) WHERE body IS NULL;
  UPDATE spectra.playbook_versions SET document = COALESCE(document, body) WHERE document IS NULL;
END $$;

-- playbook_executions
ALTER TABLE spectra.playbook_executions
  ADD COLUMN IF NOT EXISTS mode text NOT NULL DEFAULT 'dry_run',
  ADD COLUMN IF NOT EXISTS state text,
  ADD COLUMN IF NOT EXISTS status text,
  ADD COLUMN IF NOT EXISTS approval_id text,
  ADD COLUMN IF NOT EXISTS created_by text NOT NULL DEFAULT 'system',
  ADD COLUMN IF NOT EXISTS created_at text,
  ADD COLUMN IF NOT EXISTS updated_at text,
  ADD COLUMN IF NOT EXISTS started_at text,
  ADD COLUMN IF NOT EXISTS finished_at text;

DO $$
BEGIN
  UPDATE spectra.playbook_executions SET state = COALESCE(state, status, 'planned') WHERE state IS NULL;
  UPDATE spectra.playbook_executions SET created_at = COALESCE(created_at, started_at) WHERE created_at IS NULL;
  UPDATE spectra.playbook_executions SET updated_at = COALESCE(updated_at, finished_at, created_at) WHERE updated_at IS NULL;
END $$;

-- change_records
ALTER TABLE spectra.change_records
  ADD COLUMN IF NOT EXISTS adapter text,
  ADD COLUMN IF NOT EXISTS target text,
  ADD COLUMN IF NOT EXISTS action text,
  ADD COLUMN IF NOT EXISTS before_state jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS after_state jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS detail jsonb,
  ADD COLUMN IF NOT EXISTS expires_at text;

DO $$
BEGIN
  UPDATE spectra.change_records SET adapter = COALESCE(adapter, target, 'stub') WHERE adapter IS NULL;
END $$;

-- verified_domains
ALTER TABLE spectra.verified_domains
  ADD COLUMN IF NOT EXISTS enforce_sso boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS txt_token text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS created_at text;

-- Ensure response_settings exists even if 0034 was skipped under IF NOT EXISTS races
CREATE TABLE IF NOT EXISTS spectra.response_settings (
  tenant_id    text PRIMARY KEY REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  kill_switch  boolean NOT NULL DEFAULT false,
  updated_at   text NOT NULL
);
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_policies WHERE schemaname = 'spectra' AND tablename = 'response_settings'
  ) THEN
    CALL spectra.enable_tenant_rls('response_settings');
  END IF;
EXCEPTION WHEN OTHERS THEN
  NULL;
END $$;
