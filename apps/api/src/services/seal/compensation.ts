/**
 * SEAL compensation: revert applied changes in reverse order.
 */
import { FakeWaf } from './adapters/fakeWaf';
import { FakeIdp } from './adapters/fakeIdp';
import { FakeGithub } from './adapters/fakeGithub';
import { getChangeRecord, markLedgerReverted } from './ledger';

async function adapterRevert(tenantId: string, adapter: string, target: string, detail: unknown): Promise<unknown> {
  const undo = (detail as { undo?: { action?: string; target?: string } } | null)?.undo;
  const adapterKey = adapter.toLowerCase();
  if (adapterKey === 'fake_waf' || adapterKey === 'fakewaf' || adapterKey === 'stub') {
    return FakeWaf.revert({ tenantId, target: undo?.target ?? target });
  }
  if (adapterKey === 'fake_idp' || adapterKey === 'fakeidp') {
    return FakeIdp.revert({ tenantId, target: undo?.target ?? target });
  }
  if (adapterKey === 'fake_github' || adapterKey === 'fakegithub') {
    return FakeGithub.revert({ tenantId, target: undo?.target ?? target });
  }
  return { note: 'no adapter revert', adapter, target };
}

export async function revertChangeRecord(tenantId: string, changeId: string): Promise<void> {
  const row = await getChangeRecord(tenantId, changeId);
  if (!row || row.status === 'reverted') return;
  const reverted = await adapterRevert(tenantId, row.adapter, row.target, row.detail);
  await markLedgerReverted({
    tenantId,
    changeId,
    detail: { ...(row.detail as object), compensation: reverted },
  });
}

/** Undo the listed change ids from last to first (step k failure → k-1 … 1). */
export async function compensateInReverseOrder(tenantId: string, changeIds: string[]): Promise<void> {
  for (let i = changeIds.length - 1; i >= 0; i -= 1) {
    await revertChangeRecord(tenantId, changeIds[i]!);
  }
}