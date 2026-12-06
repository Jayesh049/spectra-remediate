-- B8 SEAL: two-person approval for irreversible / block tiers.

ALTER TABLE spectra.approval_requests
  ADD COLUMN IF NOT EXISTS second_approved_by text,
  ADD COLUMN IF NOT EXISTS second_decided_at text;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'approval_requests_second_distinct'
  ) THEN
    ALTER TABLE spectra.approval_requests
      ADD CONSTRAINT approval_requests_second_distinct CHECK (
        second_approved_by IS NULL
        OR (
          second_approved_by <> requested_by
          AND (approved_by IS NULL OR second_approved_by <> approved_by)
        )
      );
  END IF;
END $$;