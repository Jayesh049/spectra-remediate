-- Phase 2 Slice C closeout (CR-01, CR-13):
-- 1. Permit feed = 'fixes' in spectra.feed_import so PATCHLENS runs commit cleanly.
-- 2. Add (tenant_id, finding_id, computed_at DESC) index for risk v2 LATERAL reachability lookup.

DO $$
DECLARE
  c record;
BEGIN
  FOR c IN
    SELECT conname
      FROM pg_constraint
     WHERE conrelid = 'spectra.feed_import'::regclass
       AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%feed%'
  LOOP
    EXECUTE format('ALTER TABLE spectra.feed_import DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

ALTER TABLE spectra.feed_import
  ADD CONSTRAINT feed_import_feed_check
  CHECK (feed IN ('osv', 'epss', 'kev', 'symbols', 'import_names', 'fixes'));

CREATE INDEX IF NOT EXISTS idx_reachability_latest
  ON spectra.reachability_result (tenant_id, finding_id, computed_at DESC);
