/**
 * SEAL gate: argument binding, kill switch, TX consume + ledger-before-adapter.
 */
import { randomUUID } from 'node:crypto';
import { FakeWaf } from './adapters/fakeWaf';
import { FakeIdp } from './adapters/fakeIdp';
import { FakeGithub } from './adapters/fakeGithub';
import {
  consumeApprovalTransactional,
  getApproval,
  hashArgs,
  isApprovalAuthorizedForExecution,
  type ApprovalRequest,
} from './approvals';
import { appendPlannedLedger, finalizeAppliedLedger, markLedgerFailed } from './ledger';
import { assertLiveSealAllowed } from './killSwitch';
import { withSavepoint } from '../../db/client';

export type PlaybookStep = {
  adapter?: string;
  action?: string;
  target?: string;
  args?: Record<string, unknown>;
  ttlSeconds?: number;
};

export interface SealedApplyInput {
  tenantId: string;
  executionId: string;
  mode: 'dry_run' | 'live';
  steps: PlaybookStep[];
  /** Optional originating alert id for T-P6-TRACE chain. */
  alertId?: string | null;
  approval?: {
    id: string;
    tokenHmac: string;
    args: unknown;
  };
}

export interface SealedApplyResult {
  executionId: string;
  changeIds: string[];
  state: 'completed' | 'failed';
  adapter: string;
  target: string;
}

/** Test-only hook to prove ledger precedes adapter side effects. */
let beforeAdapterHook: (() => void) | null = null;

export function setSealGateTestHook(hook: (() => void) | null): void {
  beforeAdapterHook = hook;
}

export function sealEnabled(): boolean {
  const flag = (process.env.ALG_SEAL_ENABLED ?? 'true').toLowerCase();
  return flag !== '0' && flag !== 'false' && flag !== 'off';
}

function resolveAdapter(step: PlaybookStep): 'fake_waf' | 'fake_idp' | 'fake_github' | 'stub' {
  const adapterName = String(step.adapter ?? 'stub').toLowerCase();
  const action = String(step.action ?? '').toLowerCase();
  if (
    adapterName === 'fake_idp' ||
    adapterName === 'fakeidp' ||
    action === 'disable_user' ||
    action === 'enable_user'
  ) {
    return 'fake_idp';
  }
  if (
    adapterName === 'fake_github' ||
    adapterName === 'fakegithub' ||
    action === 'open_pr' ||
    action === 'open_github_pr' ||
    action === 'close_pr'
  ) {
    return 'fake_github';
  }
  if (
    adapterName === 'stub' ||
    adapterName === 'fake_waf' ||
    adapterName === 'fakewaf' ||
    action === 'block_ip' ||
    action === 'unblock_ip'
  ) {
    return 'fake_waf';
  }
  return 'stub';
}

async function requireLiveApproval(input: SealedApplyInput): Promise<ApprovalRequest> {
  if (!input.approval?.id || !input.approval.tokenHmac) {
    throw Object.assign(new Error('Live execution requires a SEAL approval token'), { status: 403, code: 'seal' });
  }
  const approval = await getApproval(input.tenantId, input.approval.id);
  if (!approval) {
    throw Object.assign(new Error('Approval not found'), { status: 404, code: 'not_found' });
  }
  if (!isApprovalAuthorizedForExecution(approval)) {
    throw Object.assign(new Error('Approval is not fully authorized (two-person rule)'), {
      status: 403,
      code: 'two_person',
    });
  }
  if (approval.argsHash !== hashArgs(input.approval.args)) {
    throw Object.assign(new Error('Approval token rejected'), { status: 403, code: 'seal_args' });
  }
  return approval;
}

export async function executeSealedPlaybook(input: SealedApplyInput): Promise<SealedApplyResult> {
  if (!sealEnabled()) {
    throw Object.assign(new Error('SEAL gate is disabled'), { status: 503, code: 'seal_disabled' });
  }

  const step = input.steps[0] ?? { adapter: 'stub', action: 'block_ip' };
  const adapterKind = resolveAdapter(step);
  const changeIds: string[] = [];

  if (input.mode === 'live') {
    await assertLiveSealAllowed(input.tenantId);
    const approval = await requireLiveApproval(input);
    const consumed = await consumeApprovalTransactional({
      tenantId: input.tenantId,
      id: approval.id,
      tokenHmac: input.approval!.tokenHmac,
      args: input.approval!.args,
    });
    if (consumed !== 'consumed') {
      throw Object.assign(new Error('Approval token rejected'), { status: 403, code: 'seal' });
    }

    let plan:
      | ReturnType<typeof FakeWaf.plan>
      | ReturnType<typeof FakeIdp.plan>
      | ReturnType<typeof FakeGithub.plan>;
    let beforeState: unknown;
    let adapter = 'stub';
    let target = 'stub';
    let action = 'apply';
    let expiresAt: string | null = null;

    if (adapterKind === 'fake_idp') {
      plan = FakeIdp.plan({
        action: step.action,
        target: step.target,
        args: step.args,
      });
      beforeState = FakeIdp.observe({
        tenantId: input.tenantId,
        target: plan.target,
        expectedDisabled: false,
      });
      adapter = 'fake_idp';
      target = plan.target;
      action = plan.action;
      expiresAt = plan.expiresAt;
    } else if (adapterKind === 'fake_github') {
      plan = FakeGithub.plan({
        action: step.action,
        target: step.target,
        args: step.args,
      });
      beforeState = FakeGithub.observe({
        tenantId: input.tenantId,
        target: plan.target,
        expectedOpen: false,
      });
      adapter = 'fake_github';
      target = plan.target;
      action = plan.action;
      expiresAt = plan.expiresAt;
    } else {
      plan = FakeWaf.plan({
        action: step.action,
        target: step.target,
        args: step.args,
        ttlSeconds: step.ttlSeconds,
      });
      beforeState = FakeWaf.observe({
        tenantId: input.tenantId,
        target: plan.target,
        expectedBlocked: false,
      });
      adapter = 'fake_waf';
      target = plan.target;
      action = plan.action;
      expiresAt = plan.expiresAt;
    }

    const alertId =
      typeof input.alertId === 'string' && input.alertId.trim() ? input.alertId.trim() : null;
    const ledger = await appendPlannedLedger({
      tenantId: input.tenantId,
      executionId: input.executionId,
      adapter,
      target,
      action,
      beforeState,
      undo: plan.undo,
      approvalId: approval.id,
      expiresAt,
    });
    changeIds.push(ledger.id);

    beforeAdapterHook?.();

    const withTrace = (detail: Record<string, unknown>) => ({
      ...detail,
      ...(alertId ? { alertId } : {}),
      approvalId: approval.id,
    });

    try {
      if (adapterKind === 'fake_idp') {
        const applied = FakeIdp.apply({ tenantId: input.tenantId, plan: plan as ReturnType<typeof FakeIdp.plan> });
        const observed = FakeIdp.observe({
          tenantId: input.tenantId,
          target: plan.target,
          expectedDisabled: applied.afterState.disabled,
        });
        await finalizeAppliedLedger({
          tenantId: input.tenantId,
          changeId: ledger.id,
          afterState: applied.afterState,
          detail: withTrace({ providerRef: applied.providerRef, observe: observed, undo: plan.undo }),
        });
      } else if (adapterKind === 'fake_github') {
        const applied = FakeGithub.apply({
          tenantId: input.tenantId,
          plan: plan as ReturnType<typeof FakeGithub.plan>,
        });
        const observed = FakeGithub.observe({
          tenantId: input.tenantId,
          target: plan.target,
          expectedOpen: applied.afterState.open,
        });
        await finalizeAppliedLedger({
          tenantId: input.tenantId,
          changeId: ledger.id,
          afterState: applied.afterState,
          detail: withTrace({ providerRef: applied.providerRef, observe: observed, undo: plan.undo }),
        });
      } else {
        const applied = FakeWaf.apply({ tenantId: input.tenantId, plan: plan as ReturnType<typeof FakeWaf.plan> });
        const observed = FakeWaf.observe({
          tenantId: input.tenantId,
          target: plan.target,
          expectedBlocked: applied.afterState.blocked,
        });
        await finalizeAppliedLedger({
          tenantId: input.tenantId,
          changeId: ledger.id,
          afterState: applied.afterState,
          detail: withTrace({ providerRef: applied.providerRef, observe: observed, undo: plan.undo }),
        });
      }
    } catch (error) {
      await withSavepoint('seal_mark_failed', async () => {
        await markLedgerFailed({
          tenantId: input.tenantId,
          changeId: ledger.id,
          detail: { error: error instanceof Error ? error.message : String(error) },
        });
      });
      throw error;
    }

    return {
      executionId: input.executionId,
      changeIds,
      state: 'completed',
      adapter,
      target,
    };
  }

  // Dry-run: plan only, no adapter counters.
  const dryPlan =
    adapterKind === 'fake_idp'
      ? FakeIdp.plan({ action: step.action, target: step.target, args: step.args })
      : adapterKind === 'fake_github'
        ? FakeGithub.plan({ action: step.action, target: step.target, args: step.args })
        : FakeWaf.plan({
            action: step.action,
            target: step.target,
            args: step.args,
            ttlSeconds: step.ttlSeconds,
          });
  const changeId = randomUUID();
  changeIds.push(changeId);
  return {
    executionId: input.executionId,
    changeIds,
    state: 'completed',
    adapter:
      adapterKind === 'fake_idp'
        ? 'fake_idp'
        : adapterKind === 'fake_github'
          ? 'fake_github'
          : 'fake_waf',
    target: dryPlan.target,
  };
}
