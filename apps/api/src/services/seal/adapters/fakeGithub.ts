/**
 * Fake GitHub PR adapter for CI / SEAL-wrapped ACT (Bar B).
 * Never calls api.github.com; mirrors plan/apply/revert/observe.
 */

export type FakeGithubAction = 'open_pr' | 'close_pr' | 'stub';

export interface FakeGithubPlan {
  adapter: 'fake_github';
  action: FakeGithubAction;
  target: string;
  expiresAt: string | null;
  undo: { action: FakeGithubAction; target: string };
  title: string;
  branch: string;
  blastRadius: string[];
}

export interface FakeGithubApplyResult {
  providerRef: string;
  afterState: { open: boolean; target: string; url: string; action: FakeGithubAction };
}

export interface FakeGithubObserveResult {
  open: boolean;
  target: string;
  drifted: boolean;
}

const prs = new Map<string, { url: string; ref: string }>();
let applyCount = 0;
let revertCount = 0;
let forcedApplyError: Error | null = null;

function keyOf(tenantId: string, target: string): string {
  return `${tenantId}::${target}`;
}

export function fakeGithubReset(): void {
  prs.clear();
  applyCount = 0;
  revertCount = 0;
  forcedApplyError = null;
}

export function fakeGithubForceApplyError(error: Error | null): void {
  forcedApplyError = error;
}

export function fakeGithubStats(): { applyCount: number; revertCount: number; open: number } {
  return { applyCount, revertCount, open: prs.size };
}

export function planFakeGithub(input: {
  action?: string;
  target?: string;
  args?: Record<string, unknown>;
}): FakeGithubPlan {
  const actionRaw = String(input.action ?? input.args?.action ?? 'open_pr');
  const action: FakeGithubAction =
    actionRaw === 'close_pr' ? 'close_pr' : actionRaw === 'stub' ? 'stub' : 'open_pr';
  const repo = String(input.args?.repo ?? input.args?.repoFullName ?? 'acme/app');
  const branch = String(input.args?.branch ?? `aise/fix/${String(input.args?.fixId ?? 'demo')}`);
  const target = String(input.target ?? `${repo}@${branch}`);
  const title = String(input.args?.title ?? 'SPECTRA fix');
  return {
    adapter: 'fake_github',
    action,
    target,
    expiresAt: null,
    undo: { action: action === 'open_pr' ? 'close_pr' : 'open_pr', target },
    title,
    branch,
    blastRadius: [repo, branch],
  };
}

export function applyFakeGithub(input: {
  tenantId: string;
  plan: FakeGithubPlan;
}): FakeGithubApplyResult {
  if (forcedApplyError) throw forcedApplyError;
  applyCount += 1;
  const k = keyOf(input.tenantId, input.plan.target);
  if (input.plan.action === 'close_pr') {
    prs.delete(k);
    return {
      providerRef: `fakegh-close-${applyCount}`,
      afterState: { open: false, target: input.plan.target, url: '', action: 'close_pr' },
    };
  }
  const url = `https://github.example.local/${input.plan.target}/pull/${applyCount}`;
  const ref = `fakegh-${applyCount}-${Date.now().toString(36)}`;
  prs.set(k, { url, ref });
  return {
    providerRef: ref,
    afterState: { open: true, target: input.plan.target, url, action: 'open_pr' },
  };
}

export function observeFakeGithub(input: {
  tenantId: string;
  target: string;
  expectedOpen: boolean;
}): FakeGithubObserveResult {
  const entry = prs.get(keyOf(input.tenantId, input.target));
  const open = Boolean(entry);
  return { open, target: input.target, drifted: open !== input.expectedOpen };
}

export function revertFakeGithub(input: {
  tenantId: string;
  target: string;
}): FakeGithubApplyResult {
  revertCount += 1;
  prs.delete(keyOf(input.tenantId, input.target));
  return {
    providerRef: `fakegh-revert-${revertCount}`,
    afterState: { open: false, target: input.target, url: '', action: 'close_pr' },
  };
}

export const FakeGithub = {
  plan: planFakeGithub,
  apply: applyFakeGithub,
  revert: revertFakeGithub,
  observe: observeFakeGithub,
  reset: fakeGithubReset,
  stats: fakeGithubStats,
  forceApplyError: fakeGithubForceApplyError,
};
