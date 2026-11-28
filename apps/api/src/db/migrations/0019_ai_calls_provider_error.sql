-- P1 follow-up (22 October 2026): a model call that fails at the provider gets its own ai_calls row,
-- like every other outcome, instead of an audit entry alone. Every existing row satisfies the new check.
ALTER TABLE spectra.ai_calls DROP CONSTRAINT IF EXISTS ai_calls_outcome_check;
ALTER TABLE spectra.ai_calls ADD CONSTRAINT ai_calls_outcome_check
  CHECK (outcome IN ('ok','rejected_canary','schema_failed','budget','gate_unavailable','span_too_large','bad_token','provider_error'));
