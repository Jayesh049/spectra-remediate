-- The change a proven fix makes, kept with its evidence (Remediate search, 4 Oct 2026).
--
-- A fix for one of the session's own findings is saved in remediation_fixes as before. A fix for a
-- scan finding that is not one of them, such as a web.config setting, has no row there, so the
-- change itself is kept here beside the evidence: the file, the exact bytes it was made from, the
-- edits, and the diff a person reads before applying it. Originals are never written.

ALTER TABLE spectra.remediation_fix_evidence
  ADD COLUMN IF NOT EXISTS proposal jsonb NOT NULL DEFAULT '{}'::jsonb;
