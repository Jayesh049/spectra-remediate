-- The API client: a request workspace inside SPECTRA, and running an uploaded application from the
-- browser (7 October 2026).
--
-- A tester builds a request, sends it to a host they own, reads the answer, keeps it in a collection
-- and sends it again later. Every send is recorded here in full, bodies included, because that is
-- what the person needs to read back; credential header values are stored as <masked>, and secret
-- variables never reach the server at all (they live in the browser and are filled in at send time).
-- Traffic the client sends is also recorded by the traffic engine, as its own test traffic, so Live
-- shows it and the endpoint map fills in without it ever counting as outside traffic.

-- 1. Hosts a tenant's owner or admin authorised, beside loopback and SPECTRA_AUTHORIZED_HOSTS ---------

CREATE TABLE IF NOT EXISTS spectra.authorized_hosts (
  id          text PRIMARY KEY,
  tenant_id   text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  -- A lower-case host name, or "*.suffix" for its subdomains. Never a scheme, port or path.
  host        text NOT NULL CHECK (length(host) BETWEEN 1 AND 253),
  note        text NOT NULL DEFAULT '',
  added_by    text NOT NULL,
  added_at    text NOT NULL,
  UNIQUE (tenant_id, host)
);

CALL spectra.enable_tenant_rls('authorized_hosts');

-- 2. Collections, folders and saved requests --------------------------------------------------------------

CREATE TABLE IF NOT EXISTS spectra.request_collections (
  id             text PRIMARY KEY,
  tenant_id      text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id     text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  name           text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  description    text NOT NULL DEFAULT '',
  -- [{key, value, enabled}]; a value is never a credential (the importer turns those into variables).
  variables      jsonb NOT NULL DEFAULT '[]'::jsonb,
  auth           jsonb NOT NULL DEFAULT '{"type":"noauth"}'::jsonb,
  source_format  text NOT NULL DEFAULT 'manual' CHECK (source_format IN ('manual','postman','curl','har','raw')),
  created_by     text NOT NULL,
  created_at     text NOT NULL,
  updated_at     text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_request_collections_project ON spectra.request_collections (tenant_id, project_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS spectra.request_folders (
  id             text PRIMARY KEY,
  tenant_id      text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  collection_id  text NOT NULL REFERENCES spectra.request_collections(id) ON DELETE CASCADE,
  parent_id      text REFERENCES spectra.request_folders(id) ON DELETE CASCADE,
  name           text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  description    text NOT NULL DEFAULT '',
  position       integer NOT NULL DEFAULT 0,
  auth           jsonb NOT NULL DEFAULT '{"type":"inherit"}'::jsonb,
  created_at     text NOT NULL,
  updated_at     text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_request_folders_collection ON spectra.request_folders (tenant_id, collection_id, parent_id, position);

CREATE TABLE IF NOT EXISTS spectra.saved_requests (
  id             text PRIMARY KEY,
  tenant_id      text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  collection_id  text NOT NULL REFERENCES spectra.request_collections(id) ON DELETE CASCADE,
  folder_id      text REFERENCES spectra.request_folders(id) ON DELETE CASCADE,
  name           text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  position       integer NOT NULL DEFAULT 0,
  method         text NOT NULL CHECK (method IN ('GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS','TRACE')),
  -- As typed, {{variables}} kept.
  url            text NOT NULL,
  query          jsonb NOT NULL DEFAULT '[]'::jsonb,
  -- [{key, value, enabled}]; a credential header's value is a {{variable}}, never the credential.
  headers        jsonb NOT NULL DEFAULT '[]'::jsonb,
  body           jsonb NOT NULL DEFAULT '{"mode":"none"}'::jsonb,
  auth           jsonb NOT NULL DEFAULT '{"type":"inherit"}'::jsonb,
  -- [{id, title, expect}], the same expectations spectra.checks.json uses.
  checks         jsonb NOT NULL DEFAULT '[]'::jsonb,
  description    text NOT NULL DEFAULT '',
  created_by     text NOT NULL,
  created_at     text NOT NULL,
  updated_at     text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_saved_requests_collection ON spectra.saved_requests (tenant_id, collection_id, folder_id, position);

-- 3. Environments: values for the variables. A secret variable keeps its name only; its value stays in
--    the browser of the person who typed it.
CREATE TABLE IF NOT EXISTS spectra.request_environments (
  id          text PRIMARY KEY,
  tenant_id   text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id  text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  -- [{key, value, secret, enabled}]; value is null when secret is true.
  variables   jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_by  text NOT NULL,
  created_at  text NOT NULL,
  updated_at  text NOT NULL,
  UNIQUE (tenant_id, project_id, name)
);

CALL spectra.enable_tenant_rls('request_collections', 'request_folders', 'saved_requests', 'request_environments');

-- 4. History: every send, written once -------------------------------------------------------------------
--
-- Bodies are kept as sent and received, up to 2 MB each (a larger one is cut and says so), because the
-- person reads them back later. Credential header values and secret variable values are <masked>.
CREATE TABLE IF NOT EXISTS spectra.request_runs (
  id                  text PRIMARY KEY,
  tenant_id           text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id          text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  saved_request_id    text REFERENCES spectra.saved_requests(id) ON DELETE SET NULL,
  collection_id       text REFERENCES spectra.request_collections(id) ON DELETE SET NULL,
  environment_id      text REFERENCES spectra.request_environments(id) ON DELETE SET NULL,
  collection_run_id   text,
  app_run_session_id  text,
  -- The traffic_events row the engine wrote for this send, when it did.
  traffic_event_id    text,
  target_kind         text NOT NULL CHECK (target_kind IN ('loopback','env_allowlist','tenant_allowlist','app_run')),
  method              text NOT NULL,
  -- Resolved, credentials in the URL dropped, secret values masked.
  url                 text NOT NULL,
  -- {headers:[{key,value}], body:{kind:'text'|'base64', text?, base64?, bytes, truncated, note?}}
  request             jsonb NOT NULL,
  -- {status, statusText, headers:[{key,value}], body:{...}, redirects:[{hop,status,location}]}
  response            jsonb,
  status_code         integer,
  duration_ms         integer,
  first_byte_ms       integer,
  request_bytes       integer NOT NULL DEFAULT 0,
  response_bytes      integer NOT NULL DEFAULT 0,
  outcome             text NOT NULL CHECK (outcome IN ('ok','refused','error','timeout')),
  error               text,
  checks              jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_by          text NOT NULL,
  created_at          text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_request_runs_project ON spectra.request_runs (tenant_id, project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_request_runs_saved ON spectra.request_runs (tenant_id, saved_request_id, created_at DESC);

CALL spectra.enable_tenant_rls('request_runs');
-- A send happened or it did not; the record is never rewritten. Deleting a project still removes its rows.
REVOKE UPDATE, DELETE ON spectra.request_runs FROM aise_app;

-- 5. Running a whole collection ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS spectra.collection_runs (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id      text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  collection_id   text NOT NULL REFERENCES spectra.request_collections(id) ON DELETE CASCADE,
  environment_id  text REFERENCES spectra.request_environments(id) ON DELETE SET NULL,
  status          text NOT NULL CHECK (status IN ('running','done','failed','stopped')),
  -- {items, passed, failed, errors, skipped}
  totals          jsonb NOT NULL DEFAULT '{}'::jsonb,
  -- [{savedRequestId, name, runId, status, statusCode, durationMs, checks}]
  items           jsonb NOT NULL DEFAULT '[]'::jsonb,
  error           text,
  started_by      text NOT NULL,
  started_at      text NOT NULL,
  finished_at     text
);
CREATE INDEX IF NOT EXISTS idx_collection_runs_collection ON spectra.collection_runs (tenant_id, collection_id, started_at DESC);

CALL spectra.enable_tenant_rls('collection_runs');

-- 6. Running an uploaded application so a person can use it from the browser ---------------------------
--
-- The copy runs under IIS Express (ASP.NET Framework, only for a project an owner allowed) or in
-- containers. SPECTRA's reverse proxy sits in front of it, so every click is observed as test traffic.
-- A run stops when the person stops it, when nobody has used it for idle_timeout_ms, or when the API
-- shuts down; a row left "running" by a crash is marked api_restart at the next start.
CREATE TABLE IF NOT EXISTS spectra.app_run_sessions (
  id                text PRIMARY KEY,
  tenant_id         text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  project_id        text NOT NULL REFERENCES spectra.projects(id) ON DELETE CASCADE,
  runner            text NOT NULL CHECK (runner IN ('iis-express','container')),
  stack             text,
  status            text NOT NULL CHECK (status IN ('starting','running','stopping','stopped','failed')),
  -- The application itself, and what the browser opens (SPECTRA's proxy in front of it).
  url               text,
  proxy_url         text,
  -- Why it is not running, in plain words.
  problem           text,
  -- Images, approvals, services started, connection strings neutralised, limits, needsApproval.
  notes             jsonb NOT NULL DEFAULT '{}'::jsonb,
  idle_timeout_ms   integer NOT NULL DEFAULT 1800000,
  last_activity_at  text NOT NULL,
  started_by        text NOT NULL,
  started_at        text NOT NULL,
  stopped_at        text,
  stopped_by        text,
  stop_reason       text CHECK (stop_reason IS NULL OR stop_reason IN ('user','idle','api_shutdown','api_restart','crashed','failed_to_start'))
);
CREATE INDEX IF NOT EXISTS idx_app_run_sessions_project ON spectra.app_run_sessions (tenant_id, project_id, started_at DESC);

CALL spectra.enable_tenant_rls('app_run_sessions');

-- 7. Test traffic ---------------------------------------------------------------------------------------
--
-- A request SPECTRA sent itself (the API client, or a person using the running copy through the proxy)
-- is recorded like any other, flagged, and counted apart from outside hits, so it fills the endpoint
-- map without ever raising a finding's exposure or risk.
ALTER TABLE spectra.traffic_events ADD COLUMN IF NOT EXISTS test_traffic   integer NOT NULL DEFAULT 0 CHECK (test_traffic IN (0, 1));
ALTER TABLE spectra.endpoints      ADD COLUMN IF NOT EXISTS test_hit_count integer NOT NULL DEFAULT 0;
