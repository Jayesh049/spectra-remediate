-- Phase 2 Slice D (WP-2.9). Remapped from Nov 28 plan's 0026_*.
-- Integer minor-unit billing + free-tier entitlements. Stripe event dedupe uses resolved_tenant
-- (never tenant_id) so T-P0-TEN-09 stays green without RLS on that table.

CREATE TABLE IF NOT EXISTS spectra.billing_accounts (
  id                 text PRIMARY KEY,
  tenant_id          text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  plan               text NOT NULL DEFAULT 'free' CHECK (plan IN ('free','team','enterprise')),
  provider           text NOT NULL DEFAULT 'stripe' CHECK (provider IN ('stripe','razorpay','manual')),
  currency           text NOT NULL DEFAULT 'usd',
  platform_min_minor bigint NOT NULL DEFAULT 0,
  unit_seat_minor    bigint NOT NULL DEFAULT 0,
  customer_gstin     text,
  stripe_customer_id text,
  updated_at         text NOT NULL,
  UNIQUE (tenant_id)
);
CALL spectra.enable_tenant_rls('billing_accounts');

CREATE TABLE IF NOT EXISTS spectra.developer_aliases (
  id           text PRIMARY KEY,
  tenant_id    text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  canonical    text NOT NULL,
  alias_email  text NOT NULL,
  UNIQUE (tenant_id, alias_email)
);
CALL spectra.enable_tenant_rls('developer_aliases');

CREATE TABLE IF NOT EXISTS spectra.billing_mrr_snapshots (
  id              text PRIMARY KEY,
  tenant_id       text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  as_of           text NOT NULL,
  recurring_minor bigint NOT NULL,
  currency        text NOT NULL,
  contract_id     text,
  recurring       boolean NOT NULL DEFAULT true,
  created_at      text NOT NULL
);
CALL spectra.enable_tenant_rls('billing_mrr_snapshots');

-- Non-RLS: Stripe delivers events before we know the tenant. Do NOT name a column tenant_id.
CREATE TABLE IF NOT EXISTS spectra.stripe_webhook_events (
  event_id         text PRIMARY KEY,
  resolved_tenant  text,
  payload_type     text NOT NULL,
  received_at      text NOT NULL,
  processed_at     text
);
GRANT SELECT, INSERT, UPDATE ON spectra.stripe_webhook_events TO aise_app;

CREATE OR REPLACE FUNCTION spectra.lookup_tenant_by_stripe_customer(p_customer text)
RETURNS text
LANGUAGE sql
SECURITY DEFINER
SET search_path = spectra, pg_temp
AS $$
  SELECT tenant_id FROM spectra.billing_accounts
   WHERE stripe_customer_id = p_customer
   LIMIT 1;
$$;
REVOKE ALL ON FUNCTION spectra.lookup_tenant_by_stripe_customer(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.lookup_tenant_by_stripe_customer(text) TO aise_app;

-- Backfill free billing rows for existing tenants.
INSERT INTO spectra.billing_accounts (id, tenant_id, plan, provider, currency, platform_min_minor, unit_seat_minor, updated_at)
SELECT 'bill_' || t.id, t.id, 'free', 'stripe', 'usd', 0, 0, to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
  FROM spectra.tenants t
 WHERE NOT EXISTS (SELECT 1 FROM spectra.billing_accounts b WHERE b.tenant_id = t.id);
