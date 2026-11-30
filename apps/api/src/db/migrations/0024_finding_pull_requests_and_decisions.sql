-- A single finding opened as a pull request, and a person's decision on a finding, with its reason.
--
-- fix_pull_requests  a pull request can now come from one finding (the Findings page) as well as from a
--                    delivery (Remediate). Such a row has no session; finding_id says which finding, and
--                    delivery_id is 'finding:<id>', so (tenant_id, delivery_id) still makes opening it twice
--                    return the same pull request. The merge rate counts both kinds.
-- findings.decision  'not_a_problem' or 'accepted_risk', with the reason a person gave, who and when, and the
--                    status it had before, so reopening puts it back where it was.

ALTER TABLE spectra.fix_pull_requests ALTER COLUMN session_id DROP NOT NULL;
ALTER TABLE spectra.fix_pull_requests ADD COLUMN IF NOT EXISTS finding_id text;

ALTER TABLE spectra.findings ADD COLUMN IF NOT EXISTS decision text;
ALTER TABLE spectra.findings ADD COLUMN IF NOT EXISTS decision_reason text;
ALTER TABLE spectra.findings ADD COLUMN IF NOT EXISTS decided_by text;
ALTER TABLE spectra.findings ADD COLUMN IF NOT EXISTS decided_at text;
ALTER TABLE spectra.findings ADD COLUMN IF NOT EXISTS status_before_decision text;
