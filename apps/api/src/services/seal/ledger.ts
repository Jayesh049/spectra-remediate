/**
 * SEAL ledger backed by change_records — pending row BEFORE adapter, then finalize.
 */
import { randomUUID } from 'node:crypto';
import { exec, q, q1 } from '../../db/client';
import { writeAudit } from '../audit';

export type LedgerStatus = 'planned' | 'applied' | 'reverted' | 'failed' | 'expired';

export interface LedgerRow {
  id: string;
  tenantId: string;
  executionId: string;
  adapter: string;
  target: string;
  action: string;
  status: LedgerStatus;
  beforeState: unknown;
  afterState: unknown;
  detail: unknown;
  expiresAt: string | null;
  createdAt: string;
}

function rowOf(r: Record<string, unknown>): LedgerRow {
  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    executionId: String(r.execution_id),
    adapter: String(r.adapter),
    target: String(r.target ?? ''),
    action: String(r.action ?? ''),
    status: r.status as LedgerStatus,
    beforeState: r.before_state ?? {},
    afterState: r.after_state ?? {},
    detail: r.detail ?? null,
    expiresAt: r.expires_at == null ? null : String(r.expires_at),
    createdAt: String(r.created_at),
  };
}

/** Insert planned/pending ledger row (must complete before adapter side effects). */
export async function appendPlannedLedger(input: {
  tenantId: string;
  executionId: string;
  adapter: string;
  target: string;
  action: string;
  beforeState: unknown;
  undo: unknown;
  approvalId?: string | null;
  expiresAt?: string | null;
}): Promise<LedgerRow> {
  const id = randomUUID();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO change_records
       (id, tenant_id, execution_id, adapter, target, action, before_state, after_state, status, expires_at, created_at, detail)
     VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,'planned',$9,$10,$11::jsonb)`,
    [
      id,
      input.tenantId,
      input.executionId,
      input.adapter,
      input.target,
      input.action,
      JSON.stringify(input.beforeState ?? {}),
      JSON.stringify({}),
      input.expiresAt ?? null,
      now,
      JSON.stringify({ undo: input.undo, approvalId: input.approvalId ?? null, phase: 'pending_adapter' }),
    ],
  );
  await writeAudit({
    tenantId: input.tenantId,
    actorType: 'system',
    action: 'seal.ledger.planned',
    resourceType: 'change_record',
    resourceId: id,
    metadata: { executionId: input.executionId, adapter: input.adapter, target: input.target },
  });
  const row = await getChangeRecord(input.tenantId, id);
  if (!row) throw new Error('appendPlannedLedger did not round-trip');
  return row;
}

export async function finalizeAppliedLedger(input: {
  tenantId: string;
  changeId: string;
  afterState: unknown;
  detail?: unknown;
}): Promise<LedgerRow> {
  const current = await getChangeRecord(input.tenantId, input.changeId);
  if (!current) throw new Error('ledger row missing');
  const detail = {
    ...((current.detail as object) ?? {}),
    ...((input.detail as object) ?? {}),
    phase: 'applied',
  };
  await exec(
    `UPDATE change_records
        SET status = 'applied', after_state = $3::jsonb, detail = $4::jsonb
      WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.changeId, JSON.stringify(input.afterState ?? {}), JSON.stringify(detail)],
  );
  await writeAudit({
    tenantId: input.tenantId,
    actorType: 'system',
    action: 'seal.ledger.applied',
    resourceType: 'change_record',
    resourceId: input.changeId,
    metadata: {},
  });
  const row = await getChangeRecord(input.tenantId, input.changeId);
  if (!row) throw new Error('finalizeAppliedLedger did not round-trip');
  return row;
}

export async function markLedgerFailed(input: {
  tenantId: string;
  changeId: string;
  detail?: unknown;
}): Promise<void> {
  await exec(
    `UPDATE change_records SET status = 'failed', detail = COALESCE(detail, '{}'::jsonb) || $3::jsonb
      WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.changeId, JSON.stringify(input.detail ?? {})],
  );
}

export async function markLedgerReverted(input: {
  tenantId: string;
  changeId: string;
  detail?: unknown;
}): Promise<void> {
  await exec(
    `UPDATE change_records SET status = 'reverted', detail = COALESCE(detail, '{}'::jsonb) || $3::jsonb
      WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.changeId, JSON.stringify(input.detail ?? {})],
  );
}

export async function getChangeRecord(tenantId: string, changeId: string): Promise<LedgerRow | null> {
  const row = await q1<Record<string, unknown>>(
    `SELECT * FROM change_records WHERE tenant_id = $1 AND id = $2`,
    [tenantId, changeId],
  );
  return row ? rowOf(row) : null;
}

export async function listChangeRecords(tenantId: string): Promise<LedgerRow[]> {
  const rows = await q<Record<string, unknown>>(
    `SELECT * FROM change_records WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 200`,
    [tenantId],
  );
  return rows.map(rowOf);
}
