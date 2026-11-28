-- 04 VERDICT-MEMORY (P2, 22 October 2026): decisions that are remembered on the shape of the code.
--
-- finding_signatures: the structural signature of each taint finding, one row per finding, refreshed by
--   every scan (the scan that last computed it is recorded).
-- verdict_signatures: an analyst's decision captured on a signature, within one project. A row with
--   counter = true is a disagreement, which stops further suggestions for that signature.
-- verdict_suggestions: the one current suggestion a finding carries, with its weight and what happened to it.
-- verdict_labels: what the Python model learns from, write-once, with the text already redacted.
CREATE TABLE IF NOT EXISTS spectra.finding_signatures (
  tenant_id   text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id  text NOT NULL REFERENCES spectra.scan_findings(id) ON DELETE CASCADE,
  project_id  text NOT NULL,
  scan_id     text NOT NULL,
  sig_hash    text NOT NULL,
  minhash     integer[] NOT NULL,
  parts       jsonb NOT NULL,
  computed_at text NOT NULL,
  PRIMARY KEY (tenant_id, finding_id)
);

CREATE INDEX IF NOT EXISTS idx_finding_signatures_hash ON spectra.finding_signatures (tenant_id, project_id, sig_hash);

CREATE TABLE IF NOT EXISTS spectra.verdict_signatures (
  id                text PRIMARY KEY,
  tenant_id         text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id        text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  sig_hash          text NOT NULL,
  minhash           integer[] NOT NULL,
  parts             jsonb NOT NULL,
  status            text NOT NULL CHECK (status IN ('confirmed','false_positive','accepted_risk')),
  reason_class      text CHECK (reason_class IS NULL OR reason_class IN ('false_positive','mitigated_elsewhere','test_code','accepted_risk')),
  reason            text,
  accepted_until    text,
  decided_by        text NOT NULL,
  decided_role      text,
  decided_at        text NOT NULL,
  count             integer NOT NULL DEFAULT 1,
  counter           boolean NOT NULL DEFAULT false,
  source_finding_id text,
  UNIQUE (tenant_id, project_id, sig_hash, status, counter)
);

CREATE INDEX IF NOT EXISTS idx_verdict_signatures_hash ON spectra.verdict_signatures (tenant_id, project_id, sig_hash);

CREATE TABLE IF NOT EXISTS spectra.verdict_suggestions (
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id   text NOT NULL REFERENCES spectra.scan_findings(id) ON DELETE CASCADE,
  verdict_id   text NOT NULL REFERENCES spectra.verdict_signatures(id) ON DELETE CASCADE,
  kind         text NOT NULL CHECK (kind IN ('exact','near')),
  weight       double precision NOT NULL CHECK (weight >= 0 AND weight <= 1),
  adjusts      boolean NOT NULL DEFAULT false,
  created_at   text NOT NULL,
  applied_at   text,
  disagreed_at text,
  PRIMARY KEY (tenant_id, finding_id)
);

CREATE TABLE IF NOT EXISTS spectra.verdict_labels (
  id          text PRIMARY KEY,
  tenant_id   text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id  text,
  finding_id  text,
  label       integer NOT NULL CHECK (label IN (0, 1)),
  source      text NOT NULL CHECK (source IN ('decision','applied','disagreed')),
  features    jsonb NOT NULL,
  created_at  text NOT NULL
);

CALL spectra.enable_tenant_rls('finding_signatures', 'verdict_signatures', 'verdict_suggestions', 'verdict_labels');
REVOKE UPDATE, DELETE ON spectra.verdict_labels FROM aise_app;
