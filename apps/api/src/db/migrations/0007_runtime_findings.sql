-- Real-time engine, Phase 2: a finding may come from traffic alone.
--
-- `kind` gains `runtime`; nothing else changes. The scan columns stay NOT NULL and hold the literal
-- `runtime` for such rows, since no scan produced them.

ALTER TABLE spectra.scan_findings DROP CONSTRAINT IF EXISTS scan_findings_kind_check;
ALTER TABLE spectra.scan_findings ADD CONSTRAINT scan_findings_kind_check CHECK (kind IN ('sast','secret','dependency','hygiene','runtime'));
