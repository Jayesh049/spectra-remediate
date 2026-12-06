/**
 * Response playbook store (Phase 6).
 */
import { randomUUID } from 'node:crypto';
import { exec, q, q1 } from '../../db/client';
import { assertLivePlaybooksAllowed } from './playbooks';
import { plannedTargets, validatePlaybookBody, type PlaybookStep } from './schema';
import {
  assertRateOkOrPage,
  parsePlaybookLimits,
  recordAction,
} from './rateLimits';
import { createApproval } from '../seal/approvals';
import { executeSealedPlaybook } from '../seal/gate';
import { compensateInReverseOrder } from '../seal/compensation';
import { activateKillSwitch, deactivateKillSwitch } from '../seal/killSwitch';

function redactCredentialShape(value: unknown): unknown {
  const raw = JSON.stringify(value ?? null);
  const scrubbed = raw
    .replace(/sk-[A-Za-z0-9]{16,}/g, '[REDACTED]')
    .replace(/(api[_-]?key|secret|token|password|credential)\s*[:=]\s*["']?[^"',}\s]+/gi, '$1=[REDACTED]');
  try {
    return JSON.parse(scrubbed);
  } catch {
    return { redacted: true };
  }
}

export async function listPlaybooks(tenantId: string) {
  return q(
    `SELECT * FROM playbook_versions WHERE tenant_id = $1 ORDER BY name, version DESC`,
    [tenantId],
  );
}

export async function savePlaybook(input: {
  tenantId: string;
  name: string;
  body: unknown;
  createdBy: string;
}) {
  const validated = validatePlaybookBody(input.body);
  const latest = await q1<{ version: number }>(
    `SELECT version FROM playbook_versions WHERE tenant_id = $1 AND name = $2 ORDER BY version DESC LIMIT 1`,
    [input.tenantId, input.name],
  );
  const version = (latest?.version ?? 0) + 1;
  const id = randomUUID();
  const now = new Date().toISOString();
  const bodyJson = JSON.stringify(validated);
  await exec(
    `INSERT INTO playbook_versions (id, tenant_id, name, version, body, document, created_by, created_at)
     VALUES ($1,$2,$3,$4,$5::jsonb,$5::jsonb,$6,$7)`,
    [id, input.tenantId, input.name, version, bodyJson, input.createdBy, now],
  );
  return { id, version, createdAt: now, steps: validated.steps.length };
}

export async function getResponseSettings(tenantId: string) {
  const row = await q1<{ kill_switch: boolean; updated_at: string }>(
    `SELECT kill_switch, updated_at FROM response_settings WHERE tenant_id = $1`,
    [tenantId],
  );
  return row ?? { kill_switch: false, updated_at: null };
}

export async function setKillSwitch(tenantId: string, on: boolean) {
  if (on) {
    const result = await activateKillSwitch(tenantId);
    return { ...(await getResponseSettings(tenantId)), undone: result.undone };
  }
  await deactivateKillSwitch(tenantId);
  return { ...(await getResponseSettings(tenantId)), undone: 0 };
}

export async function isProtectedTarget(
  tenantId: string,
  target: string,
): Promise<boolean> {
  const row = await q1(
    `SELECT 1 AS ok FROM protected_targets
      WHERE tenant_id = $1 AND (value = $2 OR cidr = $2)
      LIMIT 1`,
    [tenantId, target],
  );
  return Boolean(row);
}

export async function assertNotProtected(tenantId: string, steps: PlaybookStep[]): Promise<void> {
  for (const step of steps) {
    const target = String(step.target ?? step.args?.ip ?? step.args?.target ?? '');
    if (target && (await isProtectedTarget(tenantId, target))) {
      throw Object.assign(new Error(`Target ${target} is protected`), {
        status: 403,
        code: 'protected_target',
      });
    }
  }
}

export async function planExecution(input: {
  tenantId: string;
  playbookId: string;
  mode: 'dry_run' | 'live';
  createdBy: string;
  args?: unknown;
  /** Optional originating alert for T-P6-TRACE. */
  alertId?: string;
}) {
  if (input.mode === 'live') {
    await assertLivePlaybooksAllowed(input.tenantId);
  }
  const pb = await q1<{ id: string; body: unknown; document: unknown }>(
    `SELECT id, body, document FROM playbook_versions WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.playbookId],
  );
  if (!pb) throw Object.assign(new Error('Playbook not found'), { status: 404 });

  const body = validatePlaybookBody(pb.body ?? pb.document ?? {});
  await assertNotProtected(input.tenantId, body.steps);

  const id = randomUUID();
  const now = new Date().toISOString();
  let approvalId: string | null = null;
  const stepApprovals: Array<{ stepIndex: number; approvalId: string }> = [];
  let state: 'planned' | 'awaiting_approval' = 'planned';

  if (input.mode === 'live') {
    const steps = body.steps.length
      ? body.steps
      : [{ adapter: 'stub', action: 'block_ip', ttlSeconds: 3600 }];
    for (let i = 0; i < steps.length; i++) {
      const step = steps[i]!;
      // Single-step keeps legacy args shape so existing SEAL consumers still bind.
      const stepArgs =
        input.args ??
        (steps.length === 1
          ? { playbookId: input.playbookId }
          : { playbookId: input.playbookId, stepIndex: i, step });
      const approval = await createApproval({
        tenantId: input.tenantId,
        sourceType: 'playbook',
        sourceId: steps.length === 1 ? id : `${id}:${i}`,
        args: stepArgs,
        actionTier: step.adminApproval || step.irreversible ? 'block' : 'contain',
        requestedBy: input.createdBy,
        provenance: {
          stepIndex: i,
          action: step.action,
          ...(input.alertId?.trim() ? { alertId: input.alertId.trim() } : {}),
        },
      });
      stepApprovals.push({ stepIndex: i, approvalId: approval.id });
      if (i === 0) approvalId = approval.id;
    }
    state = 'awaiting_approval';
  }

  await exec(
    `INSERT INTO playbook_executions
       (id, tenant_id, playbook_id, mode, state, status, approval_id, created_by, created_at, updated_at, started_at)
     VALUES ($1,$2,$3,$4,$5,$5,$6,$7,$8,$8,$8)`,
    [id, input.tenantId, input.playbookId, input.mode, state, approvalId, input.createdBy, now],
  );

  const dryPlan = {
    mode: input.mode,
    targets: plannedTargets(
      body.steps.length ? body.steps : [{ adapter: 'stub', action: 'block_ip', ttlSeconds: 3600 }],
    ),
    steps: body.steps,
    ...(input.alertId?.trim() ? { alertId: input.alertId.trim() } : {}),
  };

  return {
    id,
    state,
    approvalId,
    stepApprovals,
    dryPlan: redactCredentialShape(dryPlan),
    createdAt: now,
  };
}

export async function applyExecution(input: {
  tenantId: string;
  executionId: string;
  tokenHmac?: string;
  args?: unknown;
  /** Optional originating alert for T-P6-TRACE (else read from approval provenance). */
  alertId?: string;
  /** Optional per-step tokens: [{ stepIndex, tokenHmac }] */
  stepTokens?: Array<{ stepIndex: number; tokenHmac: string; approvalId?: string }>;
}) {
  const ex = await q1<Record<string, unknown>>(
    `SELECT * FROM playbook_executions WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.executionId],
  );
  if (!ex) throw Object.assign(new Error('Execution not found'), { status: 404 });

  const mode = ex.mode === 'live' ? 'live' : 'dry_run';
  if (mode === 'live') {
    await assertLivePlaybooksAllowed(input.tenantId);
  }

  const pb = await q1<{ body: unknown; document: unknown }>(
    `SELECT body, document FROM playbook_versions WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, String(ex.playbook_id)],
  );
  const body = validatePlaybookBody(pb?.body ?? pb?.document ?? {});
  const steps: PlaybookStep[] = body.steps.length
    ? body.steps
    : [{ adapter: 'stub', action: 'block_ip', ttlSeconds: 3600 }];
  await assertNotProtected(input.tenantId, steps);

  const limits = parsePlaybookLimits(body);
  if (mode === 'live') {
    assertRateOkOrPage({
      tenantId: input.tenantId,
      playbookId: String(ex.playbook_id),
      limits,
    });
  }

  const now = new Date().toISOString();
  await exec(
    `UPDATE playbook_executions SET state = 'applying', updated_at = $3 WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.executionId, now],
  );

  const changeIds: string[] = [];
  const appliedTargets: string[] = [];

  let resolvedAlertId = input.alertId?.trim() || '';
  if (!resolvedAlertId && mode === 'live' && ex.approval_id) {
    const { getApproval } = await import('../seal/approvals');
    const appr = await getApproval(input.tenantId, String(ex.approval_id));
    const prov = (appr?.provenance ?? {}) as { alertId?: string };
    if (typeof prov.alertId === 'string' && prov.alertId.trim()) {
      resolvedAlertId = prov.alertId.trim();
    }
  }

  try {
    for (let i = 0; i < steps.length; i++) {
      const step = steps[i]!;
      const stepToken = input.stepTokens?.find((t) => t.stepIndex === i);
      const applyArgs =
        input.args ??
        (steps.length === 1
          ? { playbookId: ex.playbook_id }
          : { playbookId: ex.playbook_id, stepIndex: i, step });
      const sealed = await executeSealedPlaybook({
        tenantId: input.tenantId,
        executionId: input.executionId,
        mode,
        steps: [step],
        alertId: resolvedAlertId || null,
        approval:
          mode === 'live'
            ? {
                id: String(stepToken?.approvalId ?? ex.approval_id ?? ''),
                tokenHmac: String(stepToken?.tokenHmac ?? input.tokenHmac ?? ''),
                args: applyArgs,
              }
            : undefined,
      });
      changeIds.push(...sealed.changeIds);
      appliedTargets.push(sealed.target);
    }
  } catch (err) {
    // WP-6.2: later-step failure undoes earlier applied steps (T-P6-COMP-01).
    if (changeIds.length > 0) {
      try {
        await compensateInReverseOrder(input.tenantId, changeIds);
      } catch {
        /* best-effort compensation; surface original error */
      }
    }
    await exec(
      `UPDATE playbook_executions SET state = 'failed', updated_at = $3 WHERE tenant_id = $1 AND id = $2`,
      [input.tenantId, input.executionId, new Date().toISOString()],
    );
    throw err;
  }

  await exec(
    `UPDATE playbook_executions SET state = 'completed', updated_at = $3 WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.executionId, new Date().toISOString()],
  );

  if (mode === 'live') {
    recordAction({
      tenantId: input.tenantId,
      playbookId: String(ex.playbook_id),
      limits,
    });
  }

  return redactCredentialShape({
    executionId: input.executionId,
    changeId: changeIds[0] ?? null,
    changeIds,
    state: 'completed',
    targets: appliedTargets,
    plannedTargets: plannedTargets(steps),
    parity: plannedTargets(steps).every((t, idx) => t === appliedTargets[idx] || appliedTargets[idx]?.includes(String(t).split('@')[0] ?? '')),
  });
}

export async function listExecutions(tenantId: string) {
  return q(
    `SELECT * FROM playbook_executions WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 50`,
    [tenantId],
  );
}

export async function listChangeRecords(tenantId: string) {
  return q(
    `SELECT * FROM change_records WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 100`,
    [tenantId],
  );
}

export async function addProtectedTarget(input: {
  tenantId: string;
  kind: string;
  value: string;
  reason: string;
}) {
  const id = randomUUID();
  const now = new Date().toISOString();
  // Dual-write kind/value/reason and legacy cidr/note shapes.
  await exec(
    `INSERT INTO protected_targets (id, tenant_id, kind, value, reason, cidr, note, created_at)
     VALUES ($1,$2,$3,$4,$5,$4,$5,$6)
     ON CONFLICT (id) DO UPDATE
       SET kind = EXCLUDED.kind,
           value = EXCLUDED.value,
           reason = EXCLUDED.reason,
           cidr = EXCLUDED.cidr,
           note = EXCLUDED.note`,
    [id, input.tenantId, input.kind, input.value, input.reason, now],
  );
  return { id };
}

export async function listProtectedTargets(tenantId: string) {
  return q(
    `SELECT id, kind, value, reason, cidr, note, created_at
       FROM protected_targets
      WHERE tenant_id = $1
      ORDER BY created_at DESC
      LIMIT 100`,
    [tenantId],
  );
}

/** T-P6-SEC-03 helper: assert adapter payloads never contain credential shapes. */
export function assertNoCredentials(payload: unknown): void {
  const blob = JSON.stringify(payload ?? '');
  if (/sk-[A-Za-z0-9]{16,}/.test(blob) || /AWS_SECRET|Bearer\s+[A-Za-z0-9._-]{20,}/.test(blob)) {
    throw new Error('T-P6-SEC-03: credential-shaped string in payload');
  }
}
