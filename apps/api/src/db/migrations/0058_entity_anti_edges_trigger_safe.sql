-- Fresh installs never had entity_anti_edges.src/dst. The 0056 sync trigger must not
-- reference NEW.src / NEW.dst unless those columns exist (Postgres error 42703).

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'spectra' AND table_name = 'entity_anti_edges' AND column_name = 'src'
  ) THEN
    EXECUTE $q$
      CREATE OR REPLACE FUNCTION spectra.entity_anti_edges_sync_ab()
      RETURNS trigger
      LANGUAGE plpgsql
      AS $fn$
      BEGIN
        IF NEW.a IS NULL AND NEW.src IS NOT NULL THEN NEW.a := NEW.src; END IF;
        IF NEW.b IS NULL AND NEW.dst IS NOT NULL THEN NEW.b := NEW.dst; END IF;
        IF NEW.src IS NULL AND NEW.a IS NOT NULL THEN NEW.src := NEW.a; END IF;
        IF NEW.dst IS NULL AND NEW.b IS NOT NULL THEN NEW.dst := NEW.b; END IF;
        IF NEW.created_at IS NULL THEN NEW.created_at := now()::text; END IF;
        IF NEW.reason IS NULL THEN NEW.reason := ''; END IF;
        RETURN NEW;
      END;
      $fn$
    $q$;
  ELSE
    EXECUTE $q$
      CREATE OR REPLACE FUNCTION spectra.entity_anti_edges_sync_ab()
      RETURNS trigger
      LANGUAGE plpgsql
      AS $fn$
      BEGIN
        IF NEW.created_at IS NULL THEN NEW.created_at := now()::text; END IF;
        IF NEW.reason IS NULL THEN NEW.reason := ''; END IF;
        RETURN NEW;
      END;
      $fn$
    $q$;
  END IF;
END $$;

DROP TRIGGER IF EXISTS entity_anti_edges_sync_ab ON spectra.entity_anti_edges;
CREATE TRIGGER entity_anti_edges_sync_ab
  BEFORE INSERT OR UPDATE ON spectra.entity_anti_edges
  FOR EACH ROW EXECUTE FUNCTION spectra.entity_anti_edges_sync_ab();
