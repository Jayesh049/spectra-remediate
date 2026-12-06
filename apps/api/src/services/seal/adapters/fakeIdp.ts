/**
 * Fake IdP adapter for SEAL two-person / disable-user (Bar B).
 */
const disabled = new Set<string>();
let applyCount = 0;

function keyOf(tenantId: string, user: string): string {
  return `${tenantId}::${user}`;
}

export function fakeIdpReset(): void {
  disabled.clear();
  applyCount = 0;
}

export function planFakeIdp(input: {
  action?: string;
  target?: string;
  user?: string;
  args?: Record<string, unknown>;
}) {
  const user = String(
    input.target ?? input.user ?? input.args?.user ?? input.args?.target ?? 'unknown',
  );
  const actionRaw = String(input.action ?? input.args?.action ?? 'disable_user').toLowerCase();
  const action = actionRaw === 'enable_user' ? ('enable_user' as const) : ('disable_user' as const);
  return {
    adapter: 'fake_idp' as const,
    action,
    target: user,
    expiresAt: null as string | null,
    undo: {
      action: action === 'disable_user' ? ('enable_user' as const) : ('disable_user' as const),
      target: user,
    },
    blastRadius: [user],
    twoPersonRequired: true,
  };
}

export type FakeIdpPlan = ReturnType<typeof planFakeIdp>;

export function applyFakeIdp(input: { tenantId: string; plan: FakeIdpPlan }) {
  applyCount += 1;
  const k = keyOf(input.tenantId, input.plan.target);
  if (input.plan.action === 'disable_user') disabled.add(k);
  else disabled.delete(k);
  return {
    providerRef: `fakeidp-${applyCount}`,
    afterState: { disabled: input.plan.action === 'disable_user', user: input.plan.target },
  };
}

export function observeFakeIdp(input: {
  tenantId: string;
  target: string;
  expectedDisabled: boolean;
}) {
  const isDisabled = disabled.has(keyOf(input.tenantId, input.target));
  return {
    disabled: isDisabled,
    target: input.target,
    drifted: isDisabled !== input.expectedDisabled,
  };
}

export function revertFakeIdp(input: { tenantId: string; target: string }) {
  disabled.delete(keyOf(input.tenantId, input.target));
  return {
    providerRef: `fakeidp-revert-${Date.now().toString(36)}`,
    afterState: { disabled: false, user: input.target },
  };
}

export function isUserDisabled(tenantId: string, user: string): boolean {
  return disabled.has(keyOf(tenantId, user));
}

export const FakeIdp = {
  plan: planFakeIdp,
  apply: applyFakeIdp,
  observe: observeFakeIdp,
  revert: revertFakeIdp,
  isDisabled: isUserDisabled,
  reset: fakeIdpReset,
};
