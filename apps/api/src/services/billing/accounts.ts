/**
 * Billing accounts (Phase 2 Slice D, WP-2.9).
 *
 * Amounts are integer minor units (paise / cents). Stripe is first; Razorpay hooks stay nullable.
 */
import { randomUUID } from 'node:crypto';
import { q1, exec } from '../../db/client';

export interface BillingAccount {
  id: string;
  tenantId: string;
  plan: string;
  provider: string;
  currency: string;
  customerGstin: string | null;
  stripeCustomerId: string | null;
  updatedAt: string;
}

export async function getBillingAccount(tenantId: string): Promise<BillingAccount | null> {
  const row = await q1<Record<string, unknown>>(
    `SELECT * FROM billing_accounts WHERE tenant_id = $1 LIMIT 1`,
    [tenantId],
  );
  if (!row) return null;
  return {
    id: String(row.id),
    tenantId: String(row.tenant_id),
    plan: String(row.plan),
    provider: String(row.provider),
    currency: String(row.currency),
    customerGstin: row.customer_gstin == null ? null : String(row.customer_gstin),
    stripeCustomerId: row.stripe_customer_id == null ? null : String(row.stripe_customer_id),
    updatedAt: String(row.updated_at),
  };
}

export async function ensureBillingAccount(input: {
  tenantId: string;
  provider?: string;
  currency?: string;
  customerGstin?: string | null;
}): Promise<BillingAccount> {
  const existing = await getBillingAccount(input.tenantId);
  if (existing) return existing;
  const id = randomUUID();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO billing_accounts
       (id, tenant_id, plan, provider, currency, platform_min_minor, unit_seat_minor, customer_gstin, stripe_customer_id, updated_at)
     VALUES
       ($1, $2, 'free', $3, $4, 0, 0, $5, NULL, $6)`,
    [id, input.tenantId, input.provider ?? 'stripe', input.currency ?? 'usd', input.customerGstin ?? null, now],
  );
  const saved = await getBillingAccount(input.tenantId);
  if (!saved) throw new Error('billing_accounts insert did not round-trip');
  return saved;
}

export async function setBillingPlan(tenantId: string, plan: 'free' | 'team' | 'enterprise'): Promise<BillingAccount> {
  await ensureBillingAccount({ tenantId });
  const now = new Date().toISOString();
  await exec(
    `UPDATE billing_accounts SET plan = $2, updated_at = $3 WHERE tenant_id = $1`,
    [tenantId, plan, now],
  );
  const saved = await getBillingAccount(tenantId);
  if (!saved) throw new Error('billing_accounts plan update did not round-trip');
  return saved;
}
