-- Phase 11: every fix the workflow proposes carries the mandate's classification and compatibility
-- risk, plus the control it introduces and how to validate it. Nullable and defaulted, so fixes made
-- before this migration read as the engine's conservative default (REVIEW_BEFORE_FIX at MEDIUM risk).
ALTER TABLE spectra.remediation_fixes ADD COLUMN IF NOT EXISTS remediation_class  text;
ALTER TABLE spectra.remediation_fixes ADD COLUMN IF NOT EXISTS compat_risk        text;
ALTER TABLE spectra.remediation_fixes ADD COLUMN IF NOT EXISTS control_introduced text NOT NULL DEFAULT '';
ALTER TABLE spectra.remediation_fixes ADD COLUMN IF NOT EXISTS validation_json    text NOT NULL DEFAULT '[]';

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'remediation_fixes_remediation_class_check') THEN
    ALTER TABLE spectra.remediation_fixes ADD CONSTRAINT remediation_fixes_remediation_class_check CHECK (
      remediation_class IS NULL OR remediation_class IN ('SAFE_TO_AUTOFIX','REVIEW_BEFORE_FIX','MANUAL_REMEDIATION'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'remediation_fixes_compat_risk_check') THEN
    ALTER TABLE spectra.remediation_fixes ADD CONSTRAINT remediation_fixes_compat_risk_check CHECK (
      compat_risk IS NULL OR compat_risk IN ('LOW','MEDIUM','HIGH'));
  END IF;
END $$;
