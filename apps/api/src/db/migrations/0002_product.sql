-- Phase 0, WP-0.5: the product tables, moved from SQLite to PostgreSQL with row-level security.
-- Shapes and ids are kept as they were (text ids, ISO-8601 text timestamps) so the move is about
-- isolation, not a rewrite of the product.

CREATE TABLE IF NOT EXISTS spectra.tenants (
  id          text PRIMARY KEY,
  name        text NOT NULL,
  slug        text NOT NULL UNIQUE,
  created_at  text NOT NULL
);

CREATE TABLE IF NOT EXISTS spectra.users (
  id             text PRIMARY KEY,
  tenant_id      text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  email          text NOT NULL,
  password_hash  text,
  name           text NOT NULL,
  role           text NOT NULL CHECK (role IN ('owner','admin','security_analyst','developer')),
  oidc_sub       text,
  created_at     text NOT NULL,
  UNIQUE (tenant_id, email)
);

CREATE TABLE IF NOT EXISTS spectra.projects (
  id                      text PRIMARY KEY,
  tenant_id               text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  name                    text NOT NULL,
  source                  text NOT NULL CHECK (source IN ('upload','github')),
  delivery_mode           text NOT NULL CHECK (delivery_mode IN ('git_pr','folder_bundle')),
  stack_backend           text NOT NULL,
  stack_frontend          text NOT NULL,
  github_repo_full_name   text,
  github_installation_id  text,
  staging_url             text,
  newman_collection_key   text,
  original_artifact_key   text,
  created_at              text NOT NULL,
  updated_at              text NOT NULL
);

CREATE TABLE IF NOT EXISTS spectra.findings (
  id                 text PRIMARY KEY,
  tenant_id          text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id         text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  delivery_mode      text NOT NULL,
  type               text NOT NULL,
  severity           text NOT NULL,
  cwe_id             text NOT NULL,
  title              text NOT NULL,
  description        text NOT NULL,
  file               text,
  line               integer,
  endpoint           text,
  payload_used       text,
  stack_backend      text NOT NULL,
  stack_frontend     text NOT NULL,
  source             text NOT NULL,
  status             text NOT NULL,
  pr_url             text,
  bundle_id          text,
  evidence_urls      text NOT NULL DEFAULT '[]',
  needs_extra_review integer NOT NULL DEFAULT 0,
  ai_meta_json       text NOT NULL DEFAULT '{}',
  created_at         text NOT NULL,
  updated_at         text NOT NULL
);

CREATE TABLE IF NOT EXISTS spectra.fix_bundles (
  id                     text PRIMARY KEY,
  tenant_id              text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id             text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  original_artifact_key  text NOT NULL,
  fixed_artifact_key     text NOT NULL,
  changelog_key          text NOT NULL,
  files_changed_json     text NOT NULL,
  expires_at             text NOT NULL,
  created_at             text NOT NULL
);

CREATE TABLE IF NOT EXISTS spectra.verification_runs (
  id                 text PRIMARY KEY,
  tenant_id          text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id         text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  finding_id         text NOT NULL REFERENCES spectra.findings(id) ON DELETE CASCADE,
  preview_url        text NOT NULL,
  dast_passed        integer,
  functional_passed  integer,
  status             text NOT NULL,
  details_json       text NOT NULL,
  created_at         text NOT NULL
);

CREATE TABLE IF NOT EXISTS spectra.github_installations (
  id               text PRIMARY KEY,
  tenant_id        text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  installation_id  text NOT NULL UNIQUE,
  account_login    text,
  created_at       text NOT NULL
);

CREATE TABLE IF NOT EXISTS spectra.jobs (
  id            text PRIMARY KEY,
  tenant_id     text NOT NULL,
  type          text NOT NULL,
  payload_json  text NOT NULL,
  status        text NOT NULL,
  result_json   text,
  error         text,
  created_at    text NOT NULL,
  updated_at    text NOT NULL
);

-- Remediation workflow: Analyze, Review, Fix, Changes, Deliver, Regenerate.
CREATE TABLE IF NOT EXISTS spectra.remediation_sessions (
  id                   text PRIMARY KEY,
  tenant_id            text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id           text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  stage                text NOT NULL CHECK (stage IN ('analyzed','approved','proposed','delivered')),
  approved_by          text,
  approved_at          text,
  current_delivery_id  text,
  created_by           text,
  created_at           text NOT NULL,
  updated_at           text NOT NULL
);

-- tenant_id is new on these two: in SQLite they were reached only through their session, which
-- leaves nothing for the database to enforce. Now every row states its tenant.
CREATE TABLE IF NOT EXISTS spectra.remediation_findings (
  tenant_id      text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  session_id     text NOT NULL REFERENCES spectra.remediation_sessions(id) ON DELETE CASCADE,
  finding_id     text NOT NULL REFERENCES spectra.findings(id) ON DELETE CASCADE,
  position       integer NOT NULL,
  file           text NOT NULL,
  language       text NOT NULL,
  line_start     integer NOT NULL,
  line_end       integer NOT NULL,
  scope_start    integer NOT NULL,
  scope_end      integer NOT NULL,
  match_start    integer NOT NULL,
  match_end      integer NOT NULL,
  vuln_class     text NOT NULL,
  rule_ids_json  text NOT NULL,
  name           text NOT NULL,
  attack_type    text NOT NULL,
  explanation    text NOT NULL,
  sink_line      integer,
  source_sha256  text NOT NULL,
  PRIMARY KEY (session_id, finding_id)
);

CREATE TABLE IF NOT EXISTS spectra.remediation_fixes (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  session_id      text NOT NULL REFERENCES spectra.remediation_sessions(id) ON DELETE CASCADE,
  finding_id      text NOT NULL REFERENCES spectra.findings(id) ON DELETE CASCADE,
  attempt         integer NOT NULL,
  outcome         text NOT NULL CHECK (outcome IN ('fix','no_safe_fix')),
  strategy_id     text,
  strategy_title  text,
  is_current      integer NOT NULL DEFAULT 0,
  edits_json      text NOT NULL DEFAULT '[]',
  helpers_json    text NOT NULL DEFAULT '[]',
  tried_json      text NOT NULL DEFAULT '[]',
  summary         text NOT NULL,
  why_safer       text NOT NULL DEFAULT '',
  feedback        text,
  created_at      text NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_tenant ON spectra.users (tenant_id);
CREATE INDEX IF NOT EXISTS idx_projects_tenant ON spectra.projects (tenant_id);
CREATE INDEX IF NOT EXISTS idx_findings_tenant ON spectra.findings (tenant_id);
CREATE INDEX IF NOT EXISTS idx_findings_project ON spectra.findings (project_id);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON spectra.jobs (status);
CREATE INDEX IF NOT EXISTS idx_remediation_sessions_tenant ON spectra.remediation_sessions (tenant_id);
CREATE INDEX IF NOT EXISTS idx_remediation_fixes_current ON spectra.remediation_fixes (session_id, finding_id, is_current);
CREATE INDEX IF NOT EXISTS idx_remediation_findings_tenant ON spectra.remediation_findings (tenant_id);
CREATE INDEX IF NOT EXISTS idx_remediation_fixes_tenant ON spectra.remediation_fixes (tenant_id);

CALL spectra.enable_tenant_rls(
  'users', 'projects', 'findings', 'fix_bundles', 'verification_runs',
  'github_installations', 'jobs', 'remediation_sessions', 'remediation_findings', 'remediation_fixes'
);

-- The tenants table has no tenant_id: a tenant may read only its own row.
ALTER TABLE spectra.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE spectra.tenants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS own_tenant ON spectra.tenants;
CREATE POLICY own_tenant ON spectra.tenants
  USING (id = spectra.current_tenant())
  WITH CHECK (id = spectra.current_tenant());
GRANT SELECT, INSERT, UPDATE ON spectra.tenants TO aise_app;

-- Signing in happens before a tenant is known. This is the only way into the users table without a
-- tenant: one row at a time, by exact email (and slug when given), returning just what sign-in needs.
CREATE OR REPLACE FUNCTION spectra.lookup_login(p_email text, p_tenant_slug text DEFAULT NULL)
  RETURNS TABLE (id text, tenant_id text, email text, password_hash text, name text, role text)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = spectra, public
  AS $$
  SELECT u.id, u.tenant_id, u.email, u.password_hash, u.name, u.role
    FROM spectra.users u
    JOIN spectra.tenants t ON t.id = u.tenant_id
   WHERE u.email = p_email
     AND (p_tenant_slug IS NULL OR t.slug = p_tenant_slug)
   ORDER BY u.created_at
   LIMIT 1
  $$;
REVOKE ALL ON FUNCTION spectra.lookup_login(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_login(text, text) TO aise_app;
