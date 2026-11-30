-- 0025: a GitHub account connected by sign-in (OAuth), so SPECTRA can create repositories in it.
-- One row per person in a workspace. The token is sealed (services/secrets/box), never stored in clear, and is
-- read only where a repository is created or filled. It is not an installation token: those are per App.

CREATE TABLE IF NOT EXISTS spectra.github_user_connections (
  tenant_id     text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  user_id       text NOT NULL,
  github_login  text NOT NULL,
  token_enc     text NOT NULL,
  created_at    text NOT NULL,
  PRIMARY KEY (tenant_id, user_id)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON spectra.github_user_connections TO aise_app;

CALL spectra.enable_tenant_rls('github_user_connections');
