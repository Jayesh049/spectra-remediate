-- A send refused before the first byte (7 October 2026): nobody authorised the host, so the run has no
-- target kind. The row is still written, because the refusal is a fact the person reads back in history.
ALTER TABLE spectra.request_runs ALTER COLUMN target_kind DROP NOT NULL;
