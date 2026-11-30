-- GitHub App created from the console, fix pull requests and their merge rate.
--
-- github_app_config  one row per deployment, keyed by the API's public address, so a local API and a hosted
--                    one can share a database and each keep its own App. Not tenant scoped: the App belongs to
--                    the deployment and a webhook needs its secret before any tenant is known. The secrets are
--                    stored sealed (AES-256-GCM); the database never holds them readable.
-- fix_pull_requests  one row per delivery opened as a pull request. state follows the pull request on GitHub,
--                    which is what the merge rate is counted from.
-- projects.github_synced_commit  the commit the project's source was downloaded at; a fix branch starts there.

CREATE TABLE IF NOT EXISTS spectra.github_app_config (
  api_base_url        text PRIMARY KEY,
  app_id              text NOT NULL,
  slug                text NOT NULL,
  client_id           text NOT NULL,
  html_url            text NOT NULL,
  client_secret_enc   text NOT NULL,
  private_key_enc     text NOT NULL,
  webhook_secret_enc  text NOT NULL,
  created_by_tenant   text,
  created_at          text NOT NULL
);
GRANT SELECT, INSERT ON spectra.github_app_config TO aise_app;

CREATE TABLE IF NOT EXISTS spectra.fix_pull_requests (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id      text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  session_id      text NOT NULL REFERENCES spectra.remediation_sessions(id) ON DELETE CASCADE,
  delivery_id     text NOT NULL,
  repo_full_name  text NOT NULL,
  number          integer NOT NULL,
  url             text NOT NULL,
  branch          text NOT NULL,
  head_sha        text NOT NULL,
  base_sha        text NOT NULL,
  state           text NOT NULL CHECK (state IN ('open', 'merged', 'closed')),
  opened_by       text,
  opened_at       text NOT NULL,
  merged_at       text,
  closed_at       text,
  UNIQUE (tenant_id, delivery_id)
);
CREATE INDEX IF NOT EXISTS idx_fix_pull_requests_repo ON spectra.fix_pull_requests (repo_full_name, number);

CALL spectra.enable_tenant_rls('fix_pull_requests');

ALTER TABLE spectra.projects ADD COLUMN IF NOT EXISTS github_synced_commit text;
