-- Align CONSTELLATE anti-edges / edge columns with store.ts (a/b + reason).
-- Older DBs used src/dst on entity_anti_edges and omitted entity_edges.reason.

ALTER TABLE spectra.entity_anti_edges ADD COLUMN IF NOT EXISTS a text;
ALTER TABLE spectra.entity_anti_edges ADD COLUMN IF NOT EXISTS b text;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'spectra' AND table_name = 'entity_anti_edges' AND column_name = 'src'
  ) THEN
    EXECUTE $q$
      UPDATE spectra.entity_anti_edges
         SET a = COALESCE(a, src),
             b = COALESCE(b, dst)
       WHERE a IS NULL OR b IS NULL
    $q$;
  END IF;
END $$;

-- Backfill leftovers then enforce NOT NULL when possible.
UPDATE spectra.entity_anti_edges SET a = COALESCE(a, '') WHERE a IS NULL;
UPDATE spectra.entity_anti_edges SET b = COALESCE(b, '') WHERE b IS NULL;

ALTER TABLE spectra.entity_edges ADD COLUMN IF NOT EXISTS reason text;
ALTER TABLE spectra.entity_edges ADD COLUMN IF NOT EXISTS weight double precision;
UPDATE spectra.entity_edges SET weight = COALESCE(weight, 1) WHERE weight IS NULL;

ALTER TABLE spectra.entities ADD COLUMN IF NOT EXISTS is_stop boolean NOT NULL DEFAULT false;
ALTER TABLE spectra.entities ADD COLUMN IF NOT EXISTS popularity double precision NOT NULL DEFAULT 0;
ALTER TABLE spectra.entities ADD COLUMN IF NOT EXISTS value text;
UPDATE spectra.entities SET value = COALESCE(NULLIF(value, ''), key) WHERE value IS NULL OR value = '';
