-- Align audit_anchors column names with 0036 tip_* shape.
-- Some environments created the table with day/root_hash/object_uri aliases used by older store inserts.

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'spectra' AND table_name = 'audit_anchors' AND column_name = 'day'
  ) AND NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'spectra' AND table_name = 'audit_anchors' AND column_name = 'tip_id'
  ) THEN
    ALTER TABLE spectra.audit_anchors RENAME COLUMN day TO tip_id;
  END IF;

  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'spectra' AND table_name = 'audit_anchors' AND column_name = 'root_hash'
  ) AND NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'spectra' AND table_name = 'audit_anchors' AND column_name = 'tip_hash'
  ) THEN
    ALTER TABLE spectra.audit_anchors RENAME COLUMN root_hash TO tip_hash;
  END IF;

  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'spectra' AND table_name = 'audit_anchors' AND column_name = 'object_uri'
  ) AND NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'spectra' AND table_name = 'audit_anchors' AND column_name = 'external_uri'
  ) THEN
    ALTER TABLE spectra.audit_anchors RENAME COLUMN object_uri TO external_uri;
  END IF;
END $$;

REVOKE UPDATE, DELETE ON spectra.audit_anchors FROM aise_app;
