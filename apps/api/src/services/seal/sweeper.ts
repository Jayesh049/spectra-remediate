/**
 * SEAL sweeper — expire applied change_records and detect FakeWaf drift.
 */
import { FakeWaf } from './adapters/fakeWaf';
import { revertChangeRecord } from './compensation';
import { listChangeRecords } from './ledger';
import { killSwitchEnabled } from '../response/playbooks';
import { activateKillSwitch } from './killSwitch';

export interface SweepResult {
  expired: string[];
  drifted: string[];
  killUndone: number;
}

export async function sweepTenant(tenantId: string, asOf = Date.now()): Promise<SweepResult> {
  const rows = await listChangeRecords(tenantId);
  const expired: string[] = [];
  const drifted: string[] = [];

  for (const row of rows.filter((e) => e.status === 'applied')) {
    if (row.expiresAt && Date.parse(row.expiresAt) <= asOf) {
      await revertChangeRecord(tenantId, row.id);
      expired.push(row.id);
      continue;
    }
    if (row.adapter === 'fake_waf') {
      const expectedBlocked = Boolean((row.afterState as { blocked?: boolean } | null)?.blocked);
      const obs = FakeWaf.observe({ tenantId, target: row.target, expectedBlocked });
      if (obs.drifted) drifted.push(row.id);
    }
  }

  let killUndone = 0;
  if (await killSwitchEnabled(tenantId)) {
    const result = await activateKillSwitch(tenantId);
    killUndone = result.undone;
  }

  return { expired, drifted, killUndone };
}

export function detectAdapterDrift(
  tenantId: string,
  row: Awaited<ReturnType<typeof listChangeRecords>>[number],
): { changeId: string; adapter: string; target: string; detail: string } | null {
  if (row.adapter === 'fake_waf' || row.adapter === 'fakewaf' || row.adapter === 'stub') {
    const expectedBlocked = Boolean((row.afterState as { blocked?: boolean } | null)?.blocked);
    const obs = FakeWaf.observe({ tenantId, target: row.target, expectedBlocked });
    if (obs.drifted) {
      return {
        changeId: row.id,
        adapter: row.adapter,
        target: row.target,
        detail: 'provider state does not match ledger after-state',
      };
    }
  }
  return null;
}

export async function sweepExpiredChanges(tenantId: string, asOf = Date.now()): Promise<{ reverted: string[] }> {
  const result = await sweepTenant(tenantId, asOf);
  return { reverted: result.expired };
}
