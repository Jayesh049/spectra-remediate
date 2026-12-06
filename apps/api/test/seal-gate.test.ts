/**
 * T-A6-SEAL — gate, ledger-before-adapter, kill, two-person, FakeWaf/FakeIdp.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { randomUUID } from 'node:crypto';
import {
  createApproval,
  decideApproval,
  decideSecondApproval,
  twoPersonRequired,
} from '../src/services/seal/approvals';
import { executeSealedPlaybook, setSealGateTestHook } from '../src/services/seal/gate';
import { activateKillSwitch, deactivateKillSwitch, assertLiveSealAllowed } from '../src/services/seal/killSwitch';
import { getChangeRecord, listChangeRecords } from '../src/services/seal/ledger';
import { compensateInReverseOrder } from '../src/services/seal/compensation';
import { FakeWaf } from '../src/services/seal/adapters/fakeWaf';
import { FakeIdp } from '../src/services/seal/adapters/fakeIdp';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, exec } from '../src/db/pg';

async function seedExecution(tenantId: string, userId: string): Promise<string> {
  const playbookId = randomUUID();
  const executionId = randomUUID();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO playbook_versions (id, tenant_id, name, version, body, document, created_by, created_at)
     VALUES ($1,$2,$3,1,'{}'::jsonb,'{}'::jsonb,$4,$5)`,
    [playbookId, tenantId, `seal-test-${playbookId.slice(0, 8)}`, userId, now],
  );
  await exec(
    `INSERT INTO playbook_executions
       (id, tenant_id, playbook_id, mode, state, status, approval_id, created_by, created_at, updated_at, started_at)
     VALUES ($1,$2,$3,'live','applying','applying',NULL,$4,$5,$5,$5)`,
    [executionId, tenantId, playbookId, userId, now],
  );
  return executionId;
}

describe('SEAL gate / ledger (T-A6-SEAL)', () => {
  let tenant: TestTenant;
  let approver = '';
  let second = '';

  before(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'seal-gate-secret';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'seal-gate-hmac';
    process.env.ALG_SEAL_ENABLED = 'true';
    await prepareDatabase();
    // Ensure 0045 two-person columns exist if migrate hasn't been re-run in this DB.
    await prepareDatabase();
    tenant = await createTenant('sealg');
    approver = `appr-${tenant.userId.slice(0, 8)}`;
    second = `sec-${tenant.userId.slice(0, 8)}`;
    FakeWaf.reset();
    FakeIdp.reset();
  });

  after(async () => {
    setSealGateTestHook(null);
    FakeWaf.reset();
    FakeIdp.reset();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-A6-SEAL-01 kill switch blocks live', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await activateKillSwitch(tenant.tenantId);
      await assert.rejects(() => assertLiveSealAllowed(tenant.tenantId), /kill switch/i);
      await deactivateKillSwitch(tenant.tenantId);
    });
  });

  test('T-A6-SEAL-02 live without token refused', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await assert.rejects(
        () =>
          executeSealedPlaybook({
            tenantId: tenant.tenantId,
            executionId: randomUUID(),
            mode: 'live',
            steps: [{ adapter: 'fake_waf', action: 'block_ip', target: '1.2.3.4' }],
          }),
        /approval token/i,
      );
    });
  });

  test('T-A6-SEAL-03 ledger row exists before adapter apply', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const args = { playbookId: 'pb', ip: '9.9.9.9' };
      const approval = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'playbook',
        sourceId: 'pb-1',
        args,
        actionTier: 'contain',
        requestedBy: tenant.userId,
      });
      await decideApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: approver,
        decision: 'approved',
      });

      const before = FakeWaf.stats().applyCount;
      let sawPlanned = false;
      setSealGateTestHook(() => {
        sawPlanned = true;
        assert.equal(FakeWaf.stats().applyCount, before, 'adapter must not run before ledger hook');
      });

      const executionId = await seedExecution(tenant.tenantId, tenant.userId);
      let result;
      try {
        result = await executeSealedPlaybook({
          tenantId: tenant.tenantId,
          executionId,
          mode: 'live',
          steps: [{ adapter: 'fake_waf', action: 'block_ip', target: '9.9.9.9' }],
          approval: { id: approval.id, tokenHmac: approval.tokenHmac, args },
        });
      } finally {
        setSealGateTestHook(null);
      }
      assert.ok(sawPlanned);
      assert.equal(FakeWaf.stats().applyCount, before + 1);
      assert.ok(result!.changeIds[0]);
      const row = await getChangeRecord(tenant.tenantId, result!.changeIds[0]!);
      assert.equal(row?.status, 'applied');
      assert.equal(row?.adapter, 'fake_waf');
    });
  });

  test('T-A6-SEAL-04 args mismatch refuses', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const args = { ip: '8.8.8.8' };
      const approval = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'agent',
        sourceId: 'ag-1',
        args,
        actionTier: 'contain',
        requestedBy: tenant.userId,
      });
      await decideApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: approver,
        decision: 'approved',
      });
      await assert.rejects(
        () =>
          executeSealedPlaybook({
            tenantId: tenant.tenantId,
            executionId: randomUUID(),
            mode: 'live',
            steps: [{ adapter: 'fake_waf', action: 'block_ip', target: '8.8.8.8' }],
            approval: { id: approval.id, tokenHmac: approval.tokenHmac, args: { ip: '1.1.1.1' } },
          }),
        /rejected|args/i,
      );
    });
  });

  test('T-A6-SEAL-05 compensation reverse order', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const args = { ip: '5.5.5.5' };
      const approval = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'playbook',
        sourceId: 'pb-c',
        args,
        actionTier: 'contain',
        requestedBy: tenant.userId,
      });
      await decideApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: approver,
        decision: 'approved',
      });
      const executionId = await seedExecution(tenant.tenantId, tenant.userId);
      const sealed = await executeSealedPlaybook({
        tenantId: tenant.tenantId,
        executionId,
        mode: 'live',
        steps: [{ adapter: 'fake_waf', action: 'block_ip', target: '5.5.5.5' }],
        approval: { id: approval.id, tokenHmac: approval.tokenHmac, args },
      });
      assert.equal(
        FakeWaf.observe({ tenantId: tenant.tenantId, target: '5.5.5.5', expectedBlocked: true }).blocked,
        true,
      );
      await compensateInReverseOrder(tenant.tenantId, sealed.changeIds);
      assert.equal(
        FakeWaf.observe({ tenantId: tenant.tenantId, target: '5.5.5.5', expectedBlocked: false }).blocked,
        false,
      );
    });
  });

  test('T-A6-SEAL-06 twoPersonRequired for block tier', () => {
    assert.equal(twoPersonRequired('block'), true);
    assert.equal(twoPersonRequired('contain'), false);
  });

  test('T-A6-SEAL-07 FakeIdp + second approval for block', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const args = { user: 'bob' };
      const approval = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'agent',
        sourceId: 'idp-1',
        args,
        actionTier: 'block',
        requestedBy: tenant.userId,
      });
      await decideApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: approver,
        decision: 'approved',
      });
      // First approve alone must not authorize block-tier.
      await assert.rejects(
        () =>
          executeSealedPlaybook({
            tenantId: tenant.tenantId,
            executionId: randomUUID(),
            mode: 'live',
            steps: [{ adapter: 'fake_idp', action: 'disable_user', target: 'bob' }],
            approval: { id: approval.id, tokenHmac: approval.tokenHmac, args },
          }),
        /two-person|authorized/i,
      );
      await decideSecondApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: second,
      });
      const executionId = await seedExecution(tenant.tenantId, tenant.userId);
      const sealed = await executeSealedPlaybook({
        tenantId: tenant.tenantId,
        executionId,
        mode: 'live',
        steps: [{ adapter: 'fake_idp', action: 'disable_user', target: 'bob' }],
        approval: { id: approval.id, tokenHmac: approval.tokenHmac, args },
      });
      assert.equal(sealed.adapter, 'fake_idp');
      assert.equal(FakeIdp.isDisabled(tenant.tenantId, 'bob'), true);
    });
  });

  test('T-A6-SEAL-08 dry_run completes without approval', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const sealed = await executeSealedPlaybook({
        tenantId: tenant.tenantId,
        executionId: randomUUID(),
        mode: 'dry_run',
        steps: [{ adapter: 'fake_waf', action: 'block_ip', target: '0.0.0.0/0' }],
      });
      assert.equal(sealed.state, 'completed');
    });
  });
});
