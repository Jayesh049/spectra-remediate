/**
 * Per-tenant SEAL kill switch: blocks live execution and reverts expiring changes.
 */
import { exec, q } from '../../db/client';
import { killSwitchEnabled } from '../response/playbooks';
import { revertChangeRecord } from './compensation';
import type { LedgerRow } from './ledger';

export async function assertLiveSealAllowed(tenantId: string): Promise<void> {
  if (await killSwitchEnabled(tenantId)) {
    throw Object.assign(new Error('SEAL kill switch is on; live actions are blocked'), {
      status: 403,
      code: 'kill_switch',
    });
  }
}

export async function listAppliedExpiringChanges(tenantId: string): Promise<LedgerRow[]> {
  const rows = await q<Record<string, unknown>>(
    `SELECT * FROM change_records
      WHERE tenant_id = $1 AND status = 'applied' AND expires_at IS NOT NULL
      ORDER BY created_at ASC`,
    [tenantId],
  );
  return rows.map((r) => ({
    id: String(r.id),
    tenantId: String(r.tenant_id),
    executionId: String(r.execution_id),
    adapter: String(r.adapter),
    target: String(r.target ?? ''),
    action: String(r.action ?? ''),
    status: r.status as LedgerRow['status'],
    beforeState: r.before_state ?? {},
    afterState: r.after_state ?? {},
    detail: r.detail ?? null,
    expiresAt: r.expires_at == null ? null : String(r.expires_at),
    createdAt: String(r.created_at),
  }));
}

/** Enable kill switch and undo every applied change that carries an expiry. */
export async function activateKillSwitch(tenantId: string): Promise<{ undone: number }> {
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO response_settings (tenant_id, kill_switch, updated_at)
     VALUES ($1, true, $2)
     ON CONFLICT (tenant_id) DO UPDATE SET kill_switch = true, updated_at = EXCLUDED.updated_at`,
    [tenantId, now],
  );
  const expiring = await listAppliedExpiringChanges(tenantId);
  let undone = 0;
  for (const row of expiring) {
    await revertChangeRecord(tenantId, row.id);
    undone += 1;
  }
  return { undone };
}

export async function deactivateKillSwitch(tenantId: string): Promise<void> {
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO response_settings (tenant_id, kill_switch, updated_at)
     VALUES ($1, false, $2)
     ON CONFLICT (tenant_id) DO UPDATE SET kill_switch = false, updated_at = EXCLUDED.updated_at`,
    [tenantId, now],
  );
}