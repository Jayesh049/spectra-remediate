-- Align incident_feedback with store.ts (`payload` jsonb).
-- Older local DBs used `detail` only; CREATE TABLE IF NOT EXISTS never renamed it.

ALTER TABLE spectra.incident_feedback
  ADD COLUMN IF NOT EXISTS payload jsonb NOT NULL DEFAULT '{}'::jsonb;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
     WHERE table_schema = 'spectra' AND table_name = 'incident_feedback' AND column_name = 'detail'
  ) THEN
    EXECUTE $q$
      UPDATE spectra.incident_feedback
         SET payload = COALESCE(NULLIF(payload, '{}'::jsonb), detail, '{}'::jsonb)
    $q$;
  END IF;
END $$;
