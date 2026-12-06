/**
 * T-P6-EXP / T-P6-DRIFT — natural TTL expiry + provider drift via response sweeper.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import {
  applyExecution,
  listChangeRecords,
  planExecution,
  savePlaybook,
} from '../src/services/response/store';
import { decideApproval, getApproval } from '../src/services/seal/approvals';
import { FakeWaf } from '../src/services/seal/adapters/fakeWaf';
import { getChangeRecord, listChangeRecords as listLedgerChanges } from '../src/services/seal/ledger';
import { detectAdapterDrift, sweepTenant } from '../src/services/seal/sweeper';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';

describe('T-P6 response sweep (expiry + drift)', () => {
  let tenant: TestTenant;
  let approver = '';

  before(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'resp-sweep-secret';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'resp-sweep-hmac';
    process.env.ALG_SEAL_ENABLED = 'true';
    await prepareDatabase();
    tenant = await createTenant('respsweep');
    approver = `appr-${tenant.userId.slice(0, 8)}`;
    FakeWaf.reset();
  });

  after(async () => {
    FakeWaf.reset();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P6-EXP-01 expired applied change is undone by sweep', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const target = '198.51.100.201';
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `exp-${Date.now()}`,
        body: {
          steps: [{ adapter: 'fake_waf', action: 'block_ip', target, ttlSeconds: 60 }],
        },
        createdBy: tenant.userId,
      });
      const live = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'live',
        createdBy: tenant.userId,
      });
      await decideApproval({
        tenantId: tenant.tenantId,
        id: live.approvalId!,
        decision: 'approved',
        decidedBy: approver,
      });
      const approval = await getApproval(tenant.tenantId, live.approvalId!);
      await applyExecution({
        tenantId: tenant.tenantId,
        executionId: live.id,
        tokenHmac: approval!.tokenHmac,
      });
      assert.equal(
        FakeWaf.observe({ tenantId: tenant.tenantId, target, expectedBlocked: true }).blocked,
        true,
      );

      const future = Date.now() + 120_000;
      const sweep = await sweepTenant(tenant.tenantId, future);
      assert.ok(sweep.expired.length >= 1, 'at least one expired change');
      assert.equal(
        FakeWaf.observe({ tenantId: tenant.tenantId, target, expectedBlocked: false }).blocked,
        false,
      );
      const changes = (await listChangeRecords(tenant.tenantId)) as Array<{
        execution_id?: string;
        status?: string;
      }>;
      const row = changes.find((c) => c.execution_id === live.id);
      assert.equal(row?.status, 'reverted');
    });
  });

  test('T-P6-DRIFT-01 provider remove is detected as drift', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const target = '198.51.100.202';
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `drift-${Date.now()}`,
        body: {
          steps: [{ adapter: 'fake_waf', action: 'block_ip', target, ttlSeconds: 3600 }],
        },
        createdBy: tenant.userId,
      });
      const live = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'live',
        createdBy: tenant.userId,
      });
      await decideApproval({
        tenantId: tenant.tenantId,
        id: live.approvalId!,
        decision: 'approved',
        decidedBy: approver,
      });
      const approval = await getApproval(tenant.tenantId, live.approvalId!);
      await applyExecution({
        tenantId: tenant.tenantId,
        executionId: live.id,
        tokenHmac: approval!.tokenHmac,
      });

      FakeWaf.revert({ tenantId: tenant.tenantId, target });
      const ledgerRows = await listLedgerChanges(tenant.tenantId);
      const row = ledgerRows.find((c) => c.executionId === live.id && c.status === 'applied');
      assert.ok(row);
      const drift = detectAdapterDrift(tenant.tenantId, row!);
      assert.ok(drift);
      const refreshed = await getChangeRecord(tenant.tenantId, row!.id);
      assert.ok(refreshed);

      const sweep = await sweepTenant(tenant.tenantId);
      assert.ok(sweep.drifted.includes(row!.id));
    });
  });
});
