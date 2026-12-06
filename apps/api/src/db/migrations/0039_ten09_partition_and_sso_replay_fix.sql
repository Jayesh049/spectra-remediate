-- Fix T-P0-TEN-09 after 0032/0035: force RLS on entity_edges child partitions when present,
-- and reshape sso_replay_cache into a non-RLS lookup keyed by nonce_hash (no tenant_id).

DO $$
BEGIN
  IF to_regclass('spectra.entity_edges_2026_12') IS NOT NULL THEN
    EXECUTE 'ALTER TABLE spectra.entity_edges_2026_12 ENABLE ROW LEVEL SECURITY';
    EXECUTE 'ALTER TABLE spectra.entity_edges_2026_12 FORCE ROW LEVEL SECURITY';
    EXECUTE 'DROP POLICY IF EXISTS tenant_isolation ON spectra.entity_edges_2026_12';
    EXECUTE $p$
      CREATE POLICY tenant_isolation ON spectra.entity_edges_2026_12
        USING (tenant_id = current_setting('app.tenant_id', true))
    $p$;
    EXECUTE 'REVOKE ALL ON TABLE spectra.entity_edges_2026_12 FROM aise_app';
  END IF;
END $$;

DO $$
BEGIN
  IF to_regclass('spectra.sso_replay_cache') IS NOT NULL THEN
    ALTER TABLE spectra.sso_replay_cache DISABLE ROW LEVEL SECURITY;
    DROP POLICY IF EXISTS tenant_isolation ON spectra.sso_replay_cache;
  END IF;
END $$;

-- Rebuild as the Phase 7 lookup shape when still on the interim id/tenant_id layout.
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'spectra' AND table_name = 'sso_replay_cache' AND column_name = 'assertion_id'
  ) THEN
    DROP TABLE spectra.sso_replay_cache;
    CREATE TABLE spectra.sso_replay_cache (
      nonce_hash       text PRIMARY KEY,
      resolved_tenant  text,
      seen_at          text NOT NULL,
      expires_at       text NOT NULL
    );
  ELSIF EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'spectra' AND table_name = 'sso_replay_cache' AND column_name = 'tenant_id'
  ) THEN
    ALTER TABLE spectra.sso_replay_cache RENAME COLUMN tenant_id TO resolved_tenant;
  END IF;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE ON spectra.sso_replay_cache TO aise_app;
