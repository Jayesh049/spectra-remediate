/**
 * Server-side plan entitlements (Phase 2 Slice D, WP-2.9).
 *
 * Free: 1 private repo, no fix PRs, no Jira/Slack.
 * Team / enterprise: all listed features.
 */
import { q1 } from '../../db/client';
import { ensureBillingAccount, getBillingAccount } from './accounts';

export type EntitlementFeature = 'fix_pr' | 'jira' | 'slack' | 'private_repo_extra';

export type EntitlementOk = { ok: true; plan: string };
export type EntitlementDenied = {
  ok: false;
  code: 'entitlement';
  plan: string;
  feature: EntitlementFeature;
};

export type EntitlementResult = EntitlementOk | EntitlementDenied;

export class EntitlementError extends Error {
  readonly code = 'entitlement' as const;
  readonly status = 402;

  constructor(
    readonly plan: string,
    readonly feature: EntitlementFeature,
  ) {
    super(`Plan '${plan}' does not include '${feature}'`);
    this.name = 'EntitlementError';
  }
}

const PAID = new Set(['team', 'enterprise']);

async function resolvePlan(tenantId: string): Promise<string> {
  const account = (await getBillingAccount(tenantId)) ?? (await ensureBillingAccount({ tenantId }));
  return account.plan;
}

/** Count private projects for the free-tier private-repo allowance. */
async function privateProjectCount(tenantId: string): Promise<number> {
  const row = await q1<{ n: number }>(
    `SELECT count(*)::int AS n FROM projects WHERE tenant_id = $1 AND is_private = true`,
    [tenantId],
  );
  return row?.n ?? 0;
}

/**
 * Check whether `tenantId` may use `feature`.
 * Returns `{ ok:true, plan }` or `{ ok:false, code:'entitlement', plan }` — never throws.
 */
export async function assertEntitlement(
  tenantId: string,
  feature: EntitlementFeature,
): Promise<EntitlementResult> {
  const plan = await resolvePlan(tenantId);

  if (PAID.has(plan)) {
    return { ok: true, plan };
  }

  // free (and any unknown plan treated as free)
  if (feature === 'fix_pr' || feature === 'jira' || feature === 'slack') {
    return { ok: false, code: 'entitlement', plan, feature };
  }

  if (feature === 'private_repo_extra') {
    const count = await privateProjectCount(tenantId);
    // Free includes one private repo; a second (or more) needs team/enterprise.
    if (count >= 1) {
      return { ok: false, code: 'entitlement', plan, feature };
    }
    return { ok: true, plan };
  }

  return { ok: false, code: 'entitlement', plan, feature };
}

/** Like assertEntitlement, but throws EntitlementError (HTTP 402) when denied. */
export async function requireEntitlement(
  tenantId: string,
  feature: EntitlementFeature,
): Promise<EntitlementOk> {
  const result = await assertEntitlement(tenantId, feature);
  if (!result.ok) throw new EntitlementError(result.plan, feature);
  return result;
}
