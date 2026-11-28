-- Every model call, accounted for (algorithm 06 QUARANTINE-GATE, P1, 13 October 2026).
--
-- One row per call the gate handled: triage, its validator, the fix explainer and the Python scoring
-- sidecar. The prompt is kept as the model saw it, which is after redaction: every secret the 24
-- detectors found is a typed placeholder, and the map from placeholder to value is never stored
-- anywhere. The reply is kept as returned. A call the gate refused (no model was called) is a row too,
-- with the outcome naming why, so the audit shows what did not happen as well as what did.
--
-- Write-once, like request_runs: a call happened or it did not. Each row is also announced to the
-- hash-chained audit log as action ai.call with the row id, so audit:verify covers it.
CREATE TABLE IF NOT EXISTS spectra.ai_calls (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id      text REFERENCES spectra.projects(id) ON DELETE SET NULL,
  call_kind       text NOT NULL CHECK (call_kind IN ('triage','validator','explain','score')),
  provider        text NOT NULL,
  model           text NOT NULL,
  prompt_version  text NOT NULL,
  -- The messages as sent: [{role, content}], redacted, placeholders only.
  prompt          jsonb NOT NULL,
  reply           text,
  tokens_in       integer,
  tokens_out      integer,
  cost_usd        numeric(12,6),
  latency_ms      integer,
  outcome         text NOT NULL CHECK (outcome IN ('ok','rejected_canary','schema_failed','budget','gate_unavailable','span_too_large','bad_token')),
  reason          text,
  -- Untrusted spans the gate flagged as prompt-injection attempts (score 0.9 or more).
  spans_flagged   integer NOT NULL DEFAULT 0,
  created_by      text NOT NULL,
  created_at      text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_calls_tenant_day ON spectra.ai_calls (tenant_id, created_at DESC);

CALL spectra.enable_tenant_rls('ai_calls');
REVOKE UPDATE, DELETE ON spectra.ai_calls FROM aise_app;
