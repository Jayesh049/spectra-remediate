-- Phase 7 (WP-7.2–7.3): SCIM, scoped RBAC, audit export and WORM anchors.

CREATE TABLE IF NOT EXISTS spectra.scim_tokens (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  token_hash   text NOT NULL,
  label        text NOT NULL DEFAULT '',
  revoked_at   text,
  created_at   text NOT NULL,
  UNIQUE (token_hash)
);
CALL spectra.enable_tenant_rls('scim_tokens');

CREATE TABLE IF NOT EXISTS spectra.teams (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  name         text NOT NULL,
  UNIQUE (tenant_id, name)
);
CALL spectra.enable_tenant_rls('teams');

CREATE TABLE IF NOT EXISTS spectra.team_members (
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  team_id      text NOT NULL REFERENCES spectra.teams(id) ON DELETE CASCADE,
  user_id      text NOT NULL,
  PRIMARY KEY (tenant_id, team_id, user_id)
);
CALL spectra.enable_tenant_rls('team_members');

CREATE TABLE IF NOT EXISTS spectra.custom_roles (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  name         text NOT NULL,
  capabilities jsonb NOT NULL DEFAULT '[]'::jsonb,
  UNIQUE (tenant_id, name)
);
CALL spectra.enable_tenant_rls('custom_roles');

CREATE TABLE IF NOT EXISTS spectra.role_bindings (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  principal    text NOT NULL,
  role_id      text NOT NULL,
  scope        text NOT NULL,
  created_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('role_bindings');

CREATE TABLE IF NOT EXISTS spectra.partner_delegations (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  partner      text NOT NULL,
  scopes       jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('partner_delegations');

CREATE TABLE IF NOT EXISTS spectra.audit_exports (
  id               text PRIMARY KEY,
  tenant_id        text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  last_exported_id text,
  row_count        integer NOT NULL DEFAULT 0,
  created_at       text NOT NULL
);
CALL spectra.enable_tenant_rls('audit_exports');

CREATE TABLE IF NOT EXISTS spectra.audit_anchors (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  tip_hash     text NOT NULL,
  tip_id       text NOT NULL,
  external_uri text,
  created_at   text NOT NULL
);
CALL spectra.enable_tenant_rls('audit_anchors');
REVOKE UPDATE, DELETE ON spectra.audit_anchors FROM aise_app;
