-- Phase 8 (WP-8.1..8.8): isolated metrics + legal schemas for aise_finance.
-- Remapped from Nov 28 plan's 0034_*. aise_app must not read these schemas.

CREATE SCHEMA IF NOT EXISTS metrics;
CREATE SCHEMA IF NOT EXISTS legal;

CREATE TABLE IF NOT EXISTS metrics.saas_snapshots (
  id              text PRIMARY KEY,
  as_of           text NOT NULL,
  mrr_minor       bigint NOT NULL,
  nrr_bps         integer,
  grr_bps         integer,
  currency        text NOT NULL,
  pack_sha256     text,
  created_at      text NOT NULL
);

CREATE TABLE IF NOT EXISTS legal.ip_assignments (
  id              text PRIMARY KEY,
  party           text NOT NULL,
  instrument      text NOT NULL,
  section19_ok    boolean,
  evidence_uri    text,
  created_at      text NOT NULL
);

REVOKE ALL ON SCHEMA metrics FROM PUBLIC;
REVOKE ALL ON SCHEMA legal FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA metrics FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA legal FROM PUBLIC;

-- Application role must not see corporate finance / legal tables.
REVOKE ALL ON SCHEMA metrics FROM aise_app;
REVOKE ALL ON SCHEMA legal FROM aise_app;
REVOKE ALL ON ALL TABLES IN SCHEMA metrics FROM aise_app;
REVOKE ALL ON ALL TABLES IN SCHEMA legal FROM aise_app;

-- Finance role is created out-of-band in production; grant when present.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aise_finance') THEN
    GRANT USAGE ON SCHEMA metrics, legal TO aise_finance;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA metrics TO aise_finance;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA legal TO aise_finance;
  END IF;
END $$;
