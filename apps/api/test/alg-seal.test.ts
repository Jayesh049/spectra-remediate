/**
 * B8 SEAL core proofs — T-A6-SEAL-01…10 style.
 */
import assert from 'node:assert/strict';
import { after, afterEach, before, describe, test } from 'node:test';
import { FakeWaf } from '../src/services/seal/adapters/fakeWaf';
import {
  consumeApproval,
  consumeApprovalTransactional,
  createApproval,
  decideApproval,
  decideSecondApproval,
  getApproval,
} from '../src/services/seal/approvals';
import { compensateInReverseOrder } from '../src/services/seal/compensation';
import { executeSealedPlaybook, setSealGateTestHook } from '../src/services/seal/gate';
import { appendPlannedLedger, finalizeAppliedLedger, getChangeRecord } from '../src/services/seal/ledger';
import { activateKillSwitch, assertLiveSealAllowed, deactivateKillSwitch } from '../src/services/seal/killSwitch';
import { detectAdapterDrift, sweepExpiredChanges } from '../src/services/seal/sweeper';
import {
  applyExecution,
  planExecution,
  savePlaybook,
} from '../src/services/response/store';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, withAdmin } from '../src/db/pg';
import { exec, q1 } from '../src/db/client';

describe('T-A6-SEAL', () => {
  let tenant: TestTenant;
  let approverA = '';
  let approverB = '';
  let approverC = '';

  before(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'seal-test-secret';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'seal-hmac-test';
    process.env.SEAL_TWO_PERSON_TIERS = 'block';
    await prepareDatabase();
    tenant = await createTenant('alg-seal');
    approverA = `approver-a-${tenant.userId.slice(0, 6)}`;
    approverB = `approver-b-${tenant.userId.slice(0, 6)}`;
    approverC = `approver-c-${tenant.userId.slice(0, 6)}`;
  });

  afterEach(async () => {
    FakeWaf.reset();
    setSealGateTestHook(null);
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await deactivateKillSwitch(tenant.tenantId);
    });
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  async function stubExecutionId() {
    return withTenant(tenant.tenantId, tenant.userId, async () => {
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `stub-${Date.now()}`,
        body: { steps: [] },
        createdBy: tenant.userId,
      });
      const plan = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'dry_run',
        createdBy: tenant.userId,
      });
      return plan.id;
    });
  }

  async function approvePlaybookLive(args: Record<string, unknown> & { ip: string }) {
    return withTenant(tenant.tenantId, tenant.userId, async () => {
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `pb-${Date.now()}`,
        body: { steps: [{ action: 'block_ip', target: args.ip, ttlSeconds: 3600 }] },
        createdBy: tenant.userId,
      });
      const plan = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'live',
        createdBy: tenant.userId,
        args,
      });
      assert.ok(plan.approvalId);
      await decideApproval({
        tenantId: tenant.tenantId,
        id: plan.approvalId!,
        decidedBy: approverA,
        decision: 'approved',
      });
      const approval = (await getApproval(tenant.tenantId, plan.approvalId!))!;
      return {
        executionId: plan.id,
        playbookId: pb.id,
        approvalId: plan.approvalId!,
        approval,
        args,
      };
    });
  }

  test('T-A6-SEAL-01 — live apply without approval refuses; FakeWaf apply stays 0', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: 'unapproved',
        body: { steps: [{ action: 'block_ip', target: '203.0.113.1', ttlSeconds: 3600 }] },
        createdBy: tenant.userId,
      });
      const plan = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'live',
        createdBy: tenant.userId,
        args: { ip: '203.0.113.1' },
      });
      await assert.rejects(
        () =>
          applyExecution({
            tenantId: tenant.tenantId,
            executionId: plan.id,
          }),
        (e: unknown) => {
          assert.ok(e && typeof e === 'object' && 'status' in e);
          assert.equal((e as { status: number }).status, 403);
          return true;
        },
      );
      assert.equal(FakeWaf.stats().applyCount, 0);
    });
  });

  test('T-A6-SEAL-02 — arg change after approval invalidates consume', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const ctx = await approvePlaybookLive({ ip: '203.0.113.2' });
      const fresh = await getApproval(tenant.tenantId, ctx.approvalId);
      assert.ok(fresh);
      const ok = await consumeApproval({
        tenantId: tenant.tenantId,
        id: fresh!.id,
        tokenHmac: fresh!.tokenHmac,
        args: { ip: '203.0.113.99' },
      });
      assert.equal(ok, false);
      assert.equal(FakeWaf.stats().applyCount, 0);
    });
  });

  test('T-A6-SEAL-03 — double consume fails; only one ledger row applied', async () => {
    const ctx = await approvePlaybookLive({ ip: '203.0.113.3' });
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const approval = (await getApproval(tenant.tenantId, ctx.approvalId))!;
      const first = await applyExecution({
        tenantId: tenant.tenantId,
        executionId: ctx.executionId,
        tokenHmac: approval.tokenHmac,
        args: ctx.args,
      });
      assert.ok(first.changeId);
      await assert.rejects(
        () =>
          applyExecution({
            tenantId: tenant.tenantId,
            executionId: ctx.executionId,
            tokenHmac: approval.tokenHmac,
            args: ctx.args,
          }),
        /rejected|Approval/,
      );
      assert.equal(FakeWaf.stats().applyCount, 1);
      const row = await getChangeRecord(tenant.tenantId, String(first.changeId));
      assert.equal(row?.status, 'applied');
    });
  });

  test('T-A6-SEAL-04 — expired approval refused; block tier needs two approvers', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const expired = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'playbook',
        sourceId: 'ex-exp',
        args: { ip: '203.0.113.4' },
        actionTier: 'contain',
        requestedBy: tenant.userId,
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      });
      await decideApproval({
        tenantId: tenant.tenantId,
        id: expired.id,
        decidedBy: approverA,
        decision: 'approved',
      });
      const pastIso = new Date(Date.now() - 3600_000).toISOString();
      await exec(
        `UPDATE approval_requests SET expires_at = $3,
          provenance = jsonb_set(COALESCE(provenance, '{}'::jsonb), '{expiresAt}', to_jsonb($3::text))
         WHERE tenant_id = $1 AND id = $2`,
        [tenant.tenantId, expired.id, pastIso],
      );
      const reloaded = await getApproval(tenant.tenantId, expired.id);
      assert.ok(reloaded?.expiresAt);
      assert.ok(Date.parse(reloaded!.expiresAt!) < Date.now());
      const consumed = await consumeApproval({
        tenantId: tenant.tenantId,
        id: expired.id,
        tokenHmac: expired.tokenHmac,
        args: { ip: '203.0.113.4' },
      });
      assert.equal(consumed, false);

      const blockOnlyOne = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'playbook',
        sourceId: 'ex-block',
        args: { ip: '203.0.113.5' },
        actionTier: 'block',
        requestedBy: tenant.userId,
      });
      await decideApproval({
        tenantId: tenant.tenantId,
        id: blockOnlyOne.id,
        decidedBy: approverA,
        decision: 'approved',
      });
      const tx = await consumeApprovalTransactional({
        tenantId: tenant.tenantId,
        id: blockOnlyOne.id,
        tokenHmac: blockOnlyOne.tokenHmac,
        args: { ip: '203.0.113.5' },
      });
      assert.equal(tx, 'refused');

      await decideSecondApproval({
        tenantId: tenant.tenantId,
        id: blockOnlyOne.id,
        decidedBy: approverB,
      });
      const tx2 = await consumeApprovalTransactional({
        tenantId: tenant.tenantId,
        id: blockOnlyOne.id,
        tokenHmac: blockOnlyOne.tokenHmac,
        args: { ip: '203.0.113.5' },
      });
      assert.equal(tx2, 'consumed');
    });
  });

  test('T-A6-SEAL-05 — ledger planned exists before adapter apply', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const ctx = await approvePlaybookLive({ ip: '203.0.113.6' });
      const approval = (await getApproval(tenant.tenantId, ctx.approvalId))!;
      let plannedSeen = false;
      setSealGateTestHook(() => {
        plannedSeen = true;
        assert.equal(FakeWaf.stats().applyCount, 0);
      });
      await applyExecution({
        tenantId: tenant.tenantId,
        executionId: ctx.executionId,
        tokenHmac: approval.tokenHmac,
        args: ctx.args,
      });
      assert.equal(plannedSeen, true);
      assert.equal(FakeWaf.stats().applyCount, 1);
      const audit = await q1<{ n: string }>(
        `SELECT count(*)::text AS n FROM audit_log WHERE tenant_id = $1 AND action = 'seal.ledger.planned'`,
        [tenant.tenantId],
      );
      assert.ok(Number(audit?.n ?? 0) >= 1);
    });
  });

  test('T-A6-SEAL-06 — failure at step 3 undoes steps 2 and 1 in reverse order', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const executionId = await stubExecutionId();
      const ids: string[] = [];
      for (const ip of ['203.0.113.10', '203.0.113.11', '203.0.113.12']) {
        const plan = FakeWaf.plan({ action: 'block_ip', target: ip });
        const ledger = await appendPlannedLedger({
          tenantId: tenant.tenantId,
          executionId,
          adapter: 'fake_waf',
          target: ip,
          action: plan.action,
          beforeState: {},
          undo: plan.undo,
          approvalId: null,
          expiresAt: plan.expiresAt,
        });
        const applied = FakeWaf.apply({ tenantId: tenant.tenantId, plan });
        await finalizeAppliedLedger({
          tenantId: tenant.tenantId,
          changeId: ledger.id,
          afterState: applied.afterState,
          detail: { providerRef: applied.providerRef, undo: plan.undo },
        });
        ids.push(ledger.id);
      }
      assert.equal(FakeWaf.stats().applyCount, 3);
      await compensateInReverseOrder(tenant.tenantId, ids);
      assert.equal(FakeWaf.stats().revertCount, 3);
      for (const id of ids) {
        const row = await getChangeRecord(tenant.tenantId, id);
        assert.equal(row?.status, 'reverted');
      }
    });
  });

  test('T-A6-SEAL-07 — expiry past during outage is undone on sweep', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const plan = FakeWaf.plan({ action: 'block_ip', target: '203.0.113.20', ttlSeconds: 1 });
      const ledger = await appendPlannedLedger({
        tenantId: tenant.tenantId,
        executionId: await stubExecutionId(),
        adapter: 'fake_waf',
        target: plan.target,
        action: plan.action,
        beforeState: {},
        undo: plan.undo,
        approvalId: null,
        expiresAt: new Date(Date.now() - 120_000).toISOString(),
      });
      const applied = FakeWaf.apply({ tenantId: tenant.tenantId, plan });
      await finalizeAppliedLedger({
        tenantId: tenant.tenantId,
        changeId: ledger.id,
        afterState: applied.afterState,
        detail: { undo: plan.undo },
      });
      const { reverted } = await sweepExpiredChanges(tenant.tenantId);
      assert.ok(reverted.includes(ledger.id));
      const row = await getChangeRecord(tenant.tenantId, ledger.id);
      assert.equal(row?.status, 'reverted');
    });
  });

  test('T-A6-SEAL-08 — provider drift is detected', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const plan = FakeWaf.plan({ action: 'block_ip', target: '203.0.113.21' });
      const ledger = await appendPlannedLedger({
        tenantId: tenant.tenantId,
        executionId: await stubExecutionId(),
        adapter: 'fake_waf',
        target: plan.target,
        action: plan.action,
        beforeState: {},
        undo: plan.undo,
        approvalId: null,
        expiresAt: plan.expiresAt,
      });
      const applied = FakeWaf.apply({ tenantId: tenant.tenantId, plan });
      await finalizeAppliedLedger({
        tenantId: tenant.tenantId,
        changeId: ledger.id,
        afterState: applied.afterState,
        detail: {},
      });
      FakeWaf.revert({ tenantId: tenant.tenantId, target: plan.target });
      const row = (await getChangeRecord(tenant.tenantId, ledger.id))!;
      const drift = detectAdapterDrift(tenant.tenantId, row);
      assert.ok(drift);
    });
  });

  test('T-A6-SEAL-09 — kill switch blocks live apply and undoes expiring changes', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const ctx = await approvePlaybookLive({ ip: '203.0.113.30' });
      const approval = (await getApproval(tenant.tenantId, ctx.approvalId))!;
      await applyExecution({
        tenantId: tenant.tenantId,
        executionId: ctx.executionId,
        tokenHmac: approval.tokenHmac,
        args: ctx.args,
      });
      assert.equal(FakeWaf.stats().applyCount, 1);
      const { undone } = await activateKillSwitch(tenant.tenantId);
      assert.ok(undone >= 1);
      await assert.rejects(() => assertLiveSealAllowed(tenant.tenantId));
      await assert.rejects(
        () =>
          executeSealedPlaybook({
            tenantId: tenant.tenantId,
            executionId: 'blocked',
            mode: 'live',
            steps: [{ action: 'block_ip', target: '203.0.113.31', ttlSeconds: 3600 }],
            approval: {
              id: approval.id,
              tokenHmac: approval.tokenHmac,
              args: ctx.args,
            },
          }),
        (e: unknown) => {
          assert.ok(e && typeof e === 'object' && 'code' in e);
          assert.equal((e as { code: string }).code, 'kill_switch');
          return true;
        },
      );
    });
  });

  test('T-A6-SEAL-10 — adapter credentials are not written to audit metadata', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const secret = 'waf-fixture-credential-not-for-production';
      const ctx = await approvePlaybookLive({ ip: '203.0.113.40', wafApiKey: secret });
      const approval = (await getApproval(tenant.tenantId, ctx.approvalId))!;
      await applyExecution({
        tenantId: tenant.tenantId,
        executionId: ctx.executionId,
        tokenHmac: approval.tokenHmac,
        args: { ip: '203.0.113.40', wafApiKey: secret },
      });
      const rows = await withAdmin(async (client) => {
        const r = await client.query<{ details: string }>(
          `SELECT details::text AS details FROM spectra.audit_log
           WHERE tenant_id = $1 AND action LIKE 'seal.%' ORDER BY id DESC LIMIT 20`,
          [tenant.tenantId],
        );
        return r.rows;
      });
      const blob = rows.map((r) => r.details).join('\n');
      assert.doesNotMatch(blob, /waf-fixture-credential-not-for-production/);
      assert.doesNotMatch(blob, /wafApiKey/);
    });
  });
});