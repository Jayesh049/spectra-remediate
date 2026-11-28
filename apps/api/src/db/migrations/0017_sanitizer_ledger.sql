-- 01 CLEANSE-INFER (P2, 22 October 2026): the functions a project's own code uses as sanitizers.
--
-- The Python plane infers them from the source and scores each one per sink class; an owner or admin
-- confirms or rejects an entry in the console, and only a confirmed entry changes a finding. Rows are
-- keyed by a shape hash of the function that survives renames and moves, so a decision stays with the
-- function; the locator columns (path, lines) are refreshed by every scan.
CREATE TABLE IF NOT EXISTS spectra.sanitizer_ledger (
  id             text PRIMARY KEY,
  tenant_id      text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id     text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  fn_hash        text NOT NULL,
  name           text NOT NULL,
  owner          text,
  arity          integer NOT NULL DEFAULT 0,
  language       text NOT NULL,
  path           text NOT NULL,
  line_start     integer NOT NULL,
  line_end       integer NOT NULL,
  -- {"html": {"score": 0.86, "evidence": ["calls escapeHtml", "every return path transforms the input"]}}
  classes        jsonb NOT NULL DEFAULT '{}'::jsonb,
  status         text NOT NULL DEFAULT 'inferred' CHECK (status IN ('inferred','confirmed','rejected')),
  decided_by     text,
  decided_role   text,
  decided_at     text,
  ledger_version text NOT NULL,
  first_seen_at  text NOT NULL,
  last_seen_at   text NOT NULL,
  UNIQUE (tenant_id, project_id, fn_hash)
);

CREATE INDEX IF NOT EXISTS idx_sanitizer_ledger_project ON spectra.sanitizer_ledger (tenant_id, project_id, status);

CALL spectra.enable_tenant_rls('sanitizer_ledger');
