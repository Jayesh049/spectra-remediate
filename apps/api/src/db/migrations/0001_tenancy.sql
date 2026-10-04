-- Phase 0, WP-0.5 and WP-0.7: tenancy, row-level security and the hash-chained audit log.
-- Adapted from the phase documents' starter kit (tenancy.sql). Ids are text here, because the
-- product already uses nanoid ids everywhere; the isolation rules are unchanged.

CREATE SCHEMA IF NOT EXISTS spectra;

-- The application role. It does not own the tables and has no BYPASSRLS, so row-level security
-- always applies to it, even for the role's own queries.
DO $$
DECLARE
  app_password text := coalesce(nullif(current_setting('aise.app_password', true), ''), 'aise_app');
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aise_app') THEN
    EXECUTE format(
      'CREATE ROLE aise_app LOGIN PASSWORD %L NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE',
      app_password
    );
  END IF;
END $$;

GRANT USAGE ON SCHEMA spectra TO aise_app;
ALTER ROLE aise_app SET search_path = spectra, public;

-- The tenant and user for this transaction. Empty means "not set", which returns NULL and therefore
-- no rows: a query that forgot to set the tenant sees nothing rather than everything.
CREATE OR REPLACE FUNCTION spectra.current_tenant() RETURNS text
  LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.tenant_id', true), '') $$;

CREATE OR REPLACE FUNCTION spectra.current_app_user() RETURNS text
  LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.user_id', true), '') $$;

-- Every tenant-owned table gets the same treatment. Later migrations call this for their tables;
-- the catalogue check in the tests fails if a table with tenant_id is missed.
CREATE OR REPLACE PROCEDURE spectra.enable_tenant_rls(VARIADIC tables text[])
  LANGUAGE plpgsql
  AS $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY tables LOOP
    EXECUTE format('ALTER TABLE spectra.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE spectra.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON spectra.%I', t);
    EXECUTE format($p$CREATE POLICY tenant_isolation ON spectra.%I
                      USING (tenant_id = spectra.current_tenant())
                      WITH CHECK (tenant_id = spectra.current_tenant())$p$, t);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON spectra.%I TO aise_app', t);
  END LOOP;
END $$;

-- The audit log: append only, and every entry carries the hash of the one before it, so a changed
-- or removed entry breaks the chain and can be found.
CREATE TABLE IF NOT EXISTS spectra.audit_log (
  id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id    text NOT NULL,
  occurred_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
  actor_type   text NOT NULL CHECK (actor_type IN ('user','system','agent','integration')),
  actor_id     text NOT NULL,
  action       text NOT NULL,
  target_type  text,
  target_id    text,
  details      jsonb NOT NULL DEFAULT '{}'::jsonb,
  prev_hash    bytea,
  row_hash     bytea NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_log_tenant_idx ON spectra.audit_log (tenant_id, id);

CREATE OR REPLACE FUNCTION spectra.audit_content(a spectra.audit_log) RETURNS bytea
  LANGUAGE sql IMMUTABLE
  AS $$ SELECT convert_to(concat_ws('|',
           a.tenant_id,
           (extract(epoch FROM a.occurred_at) * 1000000)::bigint::text,
           a.actor_type, a.actor_id, a.action,
           coalesce(a.target_type, ''), coalesce(a.target_id, ''),
           a.details::text), 'UTF8') $$;

CREATE OR REPLACE FUNCTION spectra.audit_chain() RETURNS trigger
  LANGUAGE plpgsql
  AS $$
BEGIN
  -- One writer per tenant chain at a time, so two entries cannot claim the same predecessor.
  PERFORM pg_advisory_xact_lock(hashtextextended('audit:' || NEW.tenant_id, 0));
  SELECT row_hash INTO NEW.prev_hash
    FROM spectra.audit_log WHERE tenant_id = NEW.tenant_id
   ORDER BY id DESC LIMIT 1;
  NEW.row_hash := sha256(coalesce(NEW.prev_hash, ''::bytea) || spectra.audit_content(NEW));
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS audit_chain_before_insert ON spectra.audit_log;
CREATE TRIGGER audit_chain_before_insert
  BEFORE INSERT ON spectra.audit_log
  FOR EACH ROW EXECUTE FUNCTION spectra.audit_chain();

ALTER TABLE spectra.audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE spectra.audit_log FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON spectra.audit_log;
CREATE POLICY tenant_isolation ON spectra.audit_log
  USING (tenant_id = spectra.current_tenant())
  WITH CHECK (tenant_id = spectra.current_tenant());
-- Reading and appending only: no UPDATE, DELETE or TRUNCATE for the application role.
GRANT SELECT, INSERT ON spectra.audit_log TO aise_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA spectra TO aise_app;

-- Returns the entries whose hash or link is wrong. An empty result means the chain is intact.
CREATE OR REPLACE FUNCTION spectra.audit_verify(p_tenant text)
  RETURNS TABLE (bad_id bigint, reason text)
  LANGUAGE sql STABLE
  AS $$
  WITH ordered AS (
    SELECT a.id, a.prev_hash, a.row_hash,
           lag(a.row_hash) OVER (ORDER BY a.id) AS expected_prev,
           sha256(coalesce(a.prev_hash, ''::bytea) || spectra.audit_content(a)) AS expected_hash
      FROM spectra.audit_log a WHERE a.tenant_id = p_tenant
  )
  SELECT id, 'broken link' FROM ordered WHERE prev_hash IS DISTINCT FROM expected_prev
  UNION ALL
  SELECT id, 'content changed' FROM ordered WHERE row_hash <> expected_hash
  $$;
GRANT EXECUTE ON FUNCTION spectra.audit_verify(text) TO aise_app;
