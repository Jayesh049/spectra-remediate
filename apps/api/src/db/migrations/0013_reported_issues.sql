-- Issues reported from outside the scan, with the tester's evidence (5 Oct 2026).
--
-- A security audit finds issues by testing the running application with Burp, Postman or a browser,
-- and reports each with a screenshot and a description. A reported issue keeps that report against
-- the project: what the tester saw, the request they sent (with cookies and tokens taken out before
-- it is stored), the screenshots, and which of SPECTRA's own findings it turned out to be in the code.

-- 1. The reported issue ------------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS spectra.reported_issues (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id      text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  -- The analysis the issue was reported against, when there is one.
  session_id      text REFERENCES spectra.remediation_sessions(id) ON DELETE SET NULL,
  title           text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
  source          text NOT NULL CHECK (source IN ('burp','postman','browser','other')),
  -- As the tester wrote it down, which is often the live site's address.
  url             text,
  method          text,
  cwe             integer[] NOT NULL DEFAULT '{}',
  severity        text CHECK (severity IN ('critical','high','medium','low','info')),
  cvss            numeric(3,1) CHECK (cvss IS NULL OR (cvss >= 0 AND cvss <= 10)),
  owasp_category  text,
  description     text NOT NULL DEFAULT '',
  -- The request, with every credential value replaced by <redacted> before it was stored.
  request_text    text,
  -- open: nothing done yet; located: tied to findings in the code; not_in_code: SPECTRA looked and
  -- says why it is not in this code; the rest follow the fix and the retest.
  status          text NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open','located','not_in_code','fixing','fixed_retested','fixed_not_retested','fix_failed','not_reproduced')),
  linked_findings text[] NOT NULL DEFAULT '{}',
  -- What the last "find in code" said: [{findingId, file, line, reason}] or the reason it found none.
  located         jsonb,
  created_by      text NOT NULL,
  created_at      text NOT NULL,
  updated_at      text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reported_issues_project ON spectra.reported_issues (tenant_id, project_id, created_at);

CALL spectra.enable_tenant_rls('reported_issues');

-- 2. Evidence files: screenshots and request exports ------------------------------------------------
--
-- The bytes live on disk under <artifacts>/<tenant>/<project>/evidence/<issue>/. Freeing a project's
-- space keeps them; deleting the project removes them.
CREATE TABLE IF NOT EXISTS spectra.reported_issue_attachments (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  issue_id        text NOT NULL REFERENCES spectra.reported_issues(id) ON DELETE CASCADE,
  kind            text NOT NULL CHECK (kind IN ('screenshot','har','postman','request')),
  file_name       text NOT NULL,
  -- Decided from the bytes, never from the name or the browser's claim.
  mime            text NOT NULL,
  bytes           integer NOT NULL CHECK (bytes > 0),
  sha256          text NOT NULL,
  storage_key     text NOT NULL,
  -- Text read from a screenshot on this computer, with credential values redacted.
  ocr_text        text,
  ocr_confidence  numeric(5,2),
  ocr_at          text,
  created_by      text NOT NULL,
  created_at      text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reported_issue_attachments ON spectra.reported_issue_attachments (tenant_id, issue_id);

CALL spectra.enable_tenant_rls('reported_issue_attachments');

-- 3. Retest results, before and after a fix -----------------------------------------------------------

CREATE TABLE IF NOT EXISTS spectra.reported_issue_retests (
  id               text PRIMARY KEY,
  tenant_id        text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  issue_id         text NOT NULL REFERENCES spectra.reported_issues(id) ON DELETE CASCADE,
  job_id           text NOT NULL,
  phase            text NOT NULL CHECK (phase IN ('before','after')),
  check_id         text NOT NULL,
  status           text NOT NULL CHECK (status IN ('passed','failed','not_run')),
  detail           text NOT NULL DEFAULT '',
  -- Status line and headers of the answer, credential values redacted; never a body with data in it.
  response_excerpt text,
  created_at       text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reported_issue_retests ON spectra.reported_issue_retests (tenant_id, issue_id, job_id);

CALL spectra.enable_tenant_rls('reported_issue_retests');
-- A retest result is written once and never rewritten.
REVOKE UPDATE, DELETE ON spectra.reported_issue_retests FROM aise_app;

-- 4. Running a Windows-only application on this computer ----------------------------------------------
--
-- A .NET Framework application cannot run in the Linux containers; it can run under IIS Express on
-- the computer SPECTRA runs on. That only happens for a project an owner or admin allowed, and the
-- row says who and when.
CREATE TABLE IF NOT EXISTS spectra.project_host_run (
  tenant_id   text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id  text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  allowed_by  text NOT NULL,
  allowed_at  text NOT NULL,
  PRIMARY KEY (tenant_id, project_id)
);

CALL spectra.enable_tenant_rls('project_host_run');
