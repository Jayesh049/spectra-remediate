-- Phase 8 (WP-8.1+): finance/legal schemas unreachable by aise_app.
-- Prefer a separate DB in production; locally we isolate by schema + role grants.

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aise_finance') THEN
    CREATE ROLE aise_finance NOINHERIT;
  END IF;
END $$;

CREATE SCHEMA IF NOT EXISTS metrics;
CREATE SCHEMA IF NOT EXISTS legal;

REVOKE ALL ON SCHEMA metrics FROM PUBLIC, aise_app;
REVOKE ALL ON SCHEMA legal FROM PUBLIC, aise_app;
GRANT USAGE ON SCHEMA metrics TO aise_finance;
GRANT USAGE ON SCHEMA legal TO aise_finance;

CREATE TABLE IF NOT EXISTS metrics.customer (
  id           text PRIMARY KEY,
  name         text NOT NULL,
  created_at   text NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics.subscription_line (
  id             text PRIMARY KEY,
  customer_id    text NOT NULL REFERENCES metrics.customer(id),
  amount_minor   bigint NOT NULL,
  currency       text NOT NULL,
  recurring      boolean NOT NULL DEFAULT true,
  as_of          text NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics.fx_rate (
  currency     text NOT NULL,
  as_of        text NOT NULL,
  rate_to_usd  numeric(18,8) NOT NULL,
  PRIMARY KEY (currency, as_of)
);

CREATE TABLE IF NOT EXISTS metrics.missing_fx_rate (
  currency     text PRIMARY KEY,
  noted_at     text NOT NULL
);

CREATE TABLE IF NOT EXISTS metrics.mrr_month (
  month        text NOT NULL,
  customer_id  text NOT NULL,
  mrr_minor    bigint NOT NULL,
  currency     text NOT NULL,
  PRIMARY KEY (month, customer_id, currency)
);

CREATE TABLE IF NOT EXISTS legal.contract (
  id           text PRIMARY KEY,
  counterparty text NOT NULL,
  kind         text NOT NULL,
  meta         jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at   text NOT NULL
);

CREATE TABLE IF NOT EXISTS legal.contract_red_flags (
  id           text PRIMARY KEY,
  contract_id  text NOT NULL REFERENCES legal.contract(id) ON DELETE CASCADE,
  flag         text NOT NULL,
  detail       text
);

CREATE TABLE IF NOT EXISTS legal.ip_agreement (
  id           text PRIMARY KEY,
  party        text NOT NULL,
  status       text NOT NULL,
  created_at   text NOT NULL
);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA metrics TO aise_finance;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA legal TO aise_finance;
ALTER DEFAULT PRIVILEGES IN SCHEMA metrics GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO aise_finance;
ALTER DEFAULT PRIVILEGES IN SCHEMA legal GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO aise_finance;
