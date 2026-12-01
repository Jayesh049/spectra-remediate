-- Track whether a merged fix PR landed with SPECTRA's exact commit SHA (no post-open human edits).
ALTER TABLE spectra.fix_pull_requests
  ADD COLUMN IF NOT EXISTS accepted_without_edits boolean;
