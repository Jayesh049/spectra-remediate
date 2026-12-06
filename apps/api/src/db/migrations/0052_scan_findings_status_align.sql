-- Re-align scan_findings.status with Phase 1 / VERDICT-MEMORY (false_positive, not not_a_problem).
-- Safe when 0029 already applied: remaps legacy values then replaces the CHECK.

DO $$
DECLARE
  c record;
BEGIN
  FOR c IN
    SELECT conname FROM pg_constraint
     WHERE conrelid = 'spectra.scan_findings'::regclass
       AND contype = 'c'
       AND pg_get_constraintdef(oid) ILIKE '%status%'
  LOOP
    EXECUTE format('ALTER TABLE spectra.scan_findings DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

UPDATE spectra.scan_findings SET status = 'false_positive' WHERE status = 'not_a_problem';
UPDATE spectra.scan_findings SET status = 'open' WHERE status IN ('triaged', 'reopened');

ALTER TABLE spectra.scan_findings
  ADD CONSTRAINT scan_findings_status_check
  CHECK (status IN (
    'open','confirmed','false_positive','accepted_risk','fixed',
    'fixed_pending_verification'
  ));