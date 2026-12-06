/**
 * In-process FakeWaf adapter for CI / dry-run playbooks (Phase 6 Bar B).
 * plan → apply → observe → revert. No real provider credentials.
 */

export type FakeWafAction = 'block_ip' | 'unblock_ip' | 'stub';

export interface FakeWafPlan {
  adapter: 'fake_waf';
  action: FakeWafAction;
  target: string;
  expiresAt: string | null;
  undo: { action: FakeWafAction; target: string };
  blastRadius: string[];
}

export interface FakeWafApplyResult {
  providerRef: string;
  afterState: { blocked: boolean; target: string; action: FakeWafAction };
}

export interface FakeWafObserveResult {
  blocked: boolean;
  target: string;
  drifted: boolean;
}

const blocks = new Map<string, { expiresAt: string | null; ref: string }>();
let applyCount = 0;
let revertCount = 0;
let forcedApplyError: Error | null = null;

function keyOf(tenantId: string, target: string): string {
  return `${tenantId}::${target}`;
}

export function fakeWafReset(): void {
  blocks.clear();
  applyCount = 0;
  revertCount = 0;
  forcedApplyError = null;
}

export function fakeWafForceApplyError(error: Error | null): void {
  forcedApplyError = error;
}

export function fakeWafStats(): { applyCount: number; revertCount: number; blocked: number } {
  return { applyCount, revertCount, blocked: blocks.size };
}

export function planFakeWaf(input: {
  action?: string;
  target?: string;
  args?: Record<string, unknown>;
  ttlSeconds?: number;
}): FakeWafPlan {
  const actionRaw = (input.action ?? input.args?.action ?? 'block_ip') as string;
  const action: FakeWafAction =
    actionRaw === 'unblock_ip' ? 'unblock_ip' : actionRaw === 'stub' ? 'stub' : 'block_ip';
  const target = String(
    input.target ?? input.args?.ip ?? input.args?.target ?? input.args?.cidr ?? '0.0.0.0/0',
  );
  const ttl = input.ttlSeconds ?? (typeof input.args?.ttlSeconds === 'number' ? input.args.ttlSeconds : 3600);
  const expiresAt =
    action === 'block_ip' ? new Date(Date.now() + ttl * 1000).toISOString() : null;
  return {
    adapter: 'fake_waf',
    action,
    target,
    expiresAt,
    undo: {
      action: action === 'block_ip' ? 'unblock_ip' : action === 'unblock_ip' ? 'block_ip' : 'stub',
      target,
    },
    blastRadius: [target],
  };
}

export function applyFakeWaf(input: {
  tenantId: string;
  plan: FakeWafPlan;
}): FakeWafApplyResult {
  if (forcedApplyError) throw forcedApplyError;
  applyCount += 1;
  const ref = `fakewaf-${applyCount}-${Date.now().toString(36)}`;
  const k = keyOf(input.tenantId, input.plan.target);
  if (input.plan.action === 'block_ip' || input.plan.action === 'stub') {
    blocks.set(k, { expiresAt: input.plan.expiresAt, ref });
    return {
      providerRef: ref,
      afterState: { blocked: true, target: input.plan.target, action: input.plan.action },
    };
  }
  blocks.delete(k);
  return {
    providerRef: ref,
    afterState: { blocked: false, target: input.plan.target, action: input.plan.action },
  };
}

export function observeFakeWaf(input: {
  tenantId: string;
  target: string;
  expectedBlocked: boolean;
}): FakeWafObserveResult {
  const entry = blocks.get(keyOf(input.tenantId, input.target));
  const blocked = Boolean(entry);
  return {
    blocked,
    target: input.target,
    drifted: blocked !== input.expectedBlocked,
  };
}

export function revertFakeWaf(input: {
  tenantId: string;
  target: string;
}): FakeWafApplyResult {
  revertCount += 1;
  const k = keyOf(input.tenantId, input.target);
  blocks.delete(k);
  return {
    providerRef: `fakewaf-revert-${revertCount}-${Date.now().toString(36)}`,
    afterState: { blocked: false, target: input.target, action: 'unblock_ip' },
  };
}

/** Adapter surface used by the playbook apply path. */
export const FakeWaf = {
  plan: planFakeWaf,
  apply: applyFakeWaf,
  revert: revertFakeWaf,
  observe: observeFakeWaf,
  reset: fakeWafReset,
  stats: fakeWafStats,
  forceApplyError: fakeWafForceApplyError,
};
