-- Phase 2 Slice D (WP-2.4, WP-2.5, WP-2.10): mandatory AiGateway accounting + triage advice.
-- Remapped from Nov 28 plan's 0023_* because live 0023–0026 already hold GitHub App / fix PR tables.
--
-- tenant_data_keys   AES-256-GCM wrapped DEKs per tenant (+ nullable CMK hooks for Phase 7).
-- tenant_ai_policy   per-tenant opt-out / model class policy.
-- ai_calls           zero-retention prompts, prompt_id/sha, cost_micros, expanded kinds/outcomes.
-- triage_suggestion  advice-only rows keyed to scan_findings (never auto-changes status).

CREATE TABLE IF NOT EXISTS spectra.tenant_data_keys (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  purpose         text NOT NULL,
  wrapped_dek     text NOT NULL,
  kek_version     integer NOT NULL DEFAULT 1,
  kms_provider    text,
  cmk_key_arn     text,
  cmk_external_id text,
  shredded_at     text,
  created_at      text NOT NULL,
  UNIQUE (tenant_id, purpose)
);
CALL spectra.enable_tenant_rls('tenant_data_keys');

CREATE TABLE IF NOT EXISTS spectra.tenant_ai_policy (
  tenant_id             text PRIMARY KEY REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  llm_enabled           boolean NOT NULL DEFAULT true,
  debug_retain_prompts  boolean NOT NULL DEFAULT false,
  preferred_model_class text NOT NULL DEFAULT 'small'
    CHECK (preferred_model_class IN ('small', 'large')),
  updated_at            text NOT NULL
);
CALL spectra.enable_tenant_rls('tenant_ai_policy');

-- Expand ai_calls for zero-retention and cost accounting (keep existing rows valid).
ALTER TABLE spectra.ai_calls DROP CONSTRAINT IF EXISTS ai_calls_call_kind_check;
ALTER TABLE spectra.ai_calls ADD CONSTRAINT ai_calls_call_kind_check
  CHECK (call_kind IN (
    'triage','validator','explain','score',
    'fix','narrative','schema_repaired','refused_by_policy'
  ));

ALTER TABLE spectra.ai_calls DROP CONSTRAINT IF EXISTS ai_calls_outcome_check;
ALTER TABLE spectra.ai_calls ADD CONSTRAINT ai_calls_outcome_check
  CHECK (outcome IN (
    'ok','rejected_canary','schema_failed','budget','gate_unavailable','span_too_large',
    'bad_token','provider_error','refused_by_policy','schema_repaired'
  ));

ALTER TABLE spectra.ai_calls ALTER COLUMN prompt DROP NOT NULL;
ALTER TABLE spectra.ai_calls ADD COLUMN IF NOT EXISTS prompt_id text;
ALTER TABLE spectra.ai_calls ADD COLUMN IF NOT EXISTS prompt_sha256 text;
ALTER TABLE spectra.ai_calls ADD COLUMN IF NOT EXISTS model_class text
  CHECK (model_class IS NULL OR model_class IN ('small', 'large'));
ALTER TABLE spectra.ai_calls ADD COLUMN IF NOT EXISTS redactions jsonb;
ALTER TABLE spectra.ai_calls ADD COLUMN IF NOT EXISTS cost_micros bigint;
ALTER TABLE spectra.ai_calls ADD COLUMN IF NOT EXISTS retain_until text;

CREATE TABLE IF NOT EXISTS spectra.triage_suggestion (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id      text NOT NULL,
  scan_id         text,
  verdict         text NOT NULL
    CHECK (verdict IN ('likely_true_positive', 'likely_false_positive', 'needs_human')),
  confidence      double precision NOT NULL,
  rationale       text NOT NULL,
  evidence_lines  jsonb NOT NULL DEFAULT '[]'::jsonb,
  ai_call_id      text REFERENCES spectra.ai_calls(id) ON DELETE SET NULL,
  human_feedback  text CHECK (human_feedback IS NULL OR human_feedback IN ('agree', 'disagree')),
  created_at      text NOT NULL,
  updated_at      text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_triage_suggestion_finding
  ON spectra.triage_suggestion (tenant_id, finding_id, created_at DESC);
CALL spectra.enable_tenant_rls('triage_suggestion');
