/**
 * B10 — playbook schema, protected targets, kill undo, dry-run≡live, T-P6-SEC-03.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { validatePlaybookBody, PlaybookSchemaError } from '../src/services/response/schema';
import {
  addProtectedTarget,
  applyExecution,
  assertNoCredentials,
  listChangeRecords,
  listExecutions,
  planExecution,
  savePlaybook,
  setKillSwitch,
} from '../src/services/response/store';
import { extractActionTrace } from '../src/services/response/trace';
import { decideApproval, getApproval } from '../src/services/seal/approvals';
import { FakeWaf } from '../src/services/seal/adapters/fakeWaf';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';

describe('Response schema / engine (B10)', () => {
  let tenant: TestTenant;
  let approver = '';

  before(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'resp-schema-secret';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'resp-schema-hmac';
    process.env.ALG_SEAL_ENABLED = 'true';
    await prepareDatabase();
    tenant = await createTenant('respb');
    approver = `appr-${tenant.userId.slice(0, 8)}`;
    FakeWaf.reset();
  });

  after(async () => {
    FakeWaf.reset();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P6-SCH-01 block without TTL refused', () => {
    assert.throws(
      () => validatePlaybookBody({ steps: [{ action: 'block_ip', target: '1.2.3.4' }] }),
      (e: unknown) => e instanceof PlaybookSchemaError && e.code === 'block_wo_ttl',
    );
  });

  test('T-P6-SCH-02 irreversible without admin refused', () => {
    assert.throws(
      () =>
        validatePlaybookBody({
          steps: [{ action: 'disable_user', target: 'user-1', irreversible: true }],
        }),
      (e: unknown) => e instanceof PlaybookSchemaError && e.code === 'irreversible_wo_admin',
    );
  });

  test('T-P6-SEC-01 kill switch blocks new live apply', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      await setKillSwitch(tenant.tenantId, true);
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `sec01-${Date.now()}`,
        body: {
          steps: [{ adapter: 'fake_waf', action: 'block_ip', target: '203.0.113.41', ttlSeconds: 300 }],
        },
        createdBy: tenant.userId,
      });
      await assert.rejects(
        () =>
          planExecution({
            tenantId: tenant.tenantId,
            playbookId: pb.id,
            mode: 'live',
            createdBy: tenant.userId,
          }),
        /kill/i,
      );
      assert.equal(FakeWaf.stats().applyCount, 0);
      await setKillSwitch(tenant.tenantId, false);
    });
  });

  test('T-P6-SEC-02 live without approval never applies FakeWaf', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `sec02-${Date.now()}`,
        body: {
          steps: [{ adapter: 'fake_waf', action: 'block_ip', target: '203.0.113.42', ttlSeconds: 300 }],
        },
        createdBy: tenant.userId,
      });
      const live = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'live',
        createdBy: tenant.userId,
      });
      await assert.rejects(
        () => applyExecution({ tenantId: tenant.tenantId, executionId: live.id }),
        /approv|token|seal/i,
      );
      assert.equal(FakeWaf.stats().applyCount, 0);
    });
  });

  test('T-P6-SEC-03 no credentials in dry-plan payload', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `sec03-${Date.now()}`,
        body: {
          steps: [{ action: 'block_ip', target: '203.0.113.40', ttlSeconds: 600 }],
        },
        createdBy: tenant.userId,
      });
      const plan = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'dry_run',
        createdBy: tenant.userId,
        args: { playbookId: pb.id, aws_secret: 'fixture-credential-should-never-leak-abcdefgh' },
      });
      assertNoCredentials(plan.dryPlan);
    });
  });

  test('T-P6-SEC-03b no credentials in apply result, executions, or change records', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const secret = 'fixture-credential-should-never-leak-xyzzy12345';
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `sec03b-${Date.now()}`,
        body: {
          steps: [{ adapter: 'fake_waf', action: 'block_ip', target: '203.0.113.41', ttlSeconds: 600 }],
        },
        createdBy: tenant.userId,
      });
      const plan = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'dry_run',
        createdBy: tenant.userId,
        args: { playbookId: pb.id, token: secret, AWS_SECRET: secret },
      });
      assertNoCredentials(plan.dryPlan);
      const applied = await applyExecution({
        tenantId: tenant.tenantId,
        executionId: plan.id,
        args: { token: secret },
      });
      assertNoCredentials(applied);
      assertNoCredentials(await listExecutions(tenant.tenantId));
      assertNoCredentials(await listChangeRecords(tenant.tenantId));
    });
  });

  test('T-P6-PROT-01 protected target refuses plan', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await addProtectedTarget({
        tenantId: tenant.tenantId,
        kind: 'ip',
        value: '203.0.113.77',
        reason: 'vip',
      });
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `prot-${Date.now()}`,
        body: {
          steps: [{ action: 'block_ip', target: '203.0.113.77', ttlSeconds: 300 }],
        },
        createdBy: tenant.userId,
      });
      await assert.rejects(
        () =>
          planExecution({
            tenantId: tenant.tenantId,
            playbookId: pb.id,
            mode: 'dry_run',
            createdBy: tenant.userId,
          }),
        /protected/i,
      );
    });
  });

  test('T-P6-PARITY-01 dry-run targets match live apply', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const target = '198.51.100.44';
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `parity-${Date.now()}`,
        body: {
          steps: [{ adapter: 'fake_waf', action: 'block_ip', target, ttlSeconds: 900 }],
        },
        createdBy: tenant.userId,
      });
      const dry = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'dry_run',
        createdBy: tenant.userId,
      });
      const dryApply = await applyExecution({
        tenantId: tenant.tenantId,
        executionId: dry.id,
      });
      assert.deepEqual((dry.dryPlan as { targets: string[] }).targets, [target]);
      assert.equal((dryApply as { targets: string[] }).targets[0], target);

      const live = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'live',
        createdBy: tenant.userId,
      });
      assert.ok(live.approvalId);
      await decideApproval({
        tenantId: tenant.tenantId,
        id: live.approvalId!,
        decision: 'approved',
        decidedBy: approver,
      });
      const approval = await getApproval(tenant.tenantId, live.approvalId!);
      const liveApply = await applyExecution({
        tenantId: tenant.tenantId,
        executionId: live.id,
        tokenHmac: approval!.tokenHmac,
      });
      assert.equal((liveApply as { targets: string[] }).targets[0], target);
      assert.equal(FakeWaf.stats().applyCount, 1);
    });
  });

  test('T-P6-KILL-01 kill undoes expiring applied changes', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const target = '203.0.113.88';
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `kill-${Date.now()}`,
        body: {
          steps: [{ adapter: 'fake_waf', action: 'block_ip', target, ttlSeconds: 120 }],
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
      assert.equal(FakeWaf.stats().applyCount, 1);
      assert.equal(FakeWaf.observe({ tenantId: tenant.tenantId, target, expectedBlocked: true }).blocked, true);

      const kill = await setKillSwitch(tenant.tenantId, true);
      assert.ok((kill as { undone?: number }).undone >= 1);
      assert.equal(FakeWaf.observe({ tenantId: tenant.tenantId, target, expectedBlocked: false }).blocked, false);
      await setKillSwitch(tenant.tenantId, false);
    });
  });

  test('T-P6-COMP-01 later step failure compensates earlier applies', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const t1 = '198.51.100.11';
      const t2 = '198.51.100.12';
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `comp-${Date.now()}`,
        body: {
          steps: [
            { adapter: 'fake_waf', action: 'block_ip', target: t1, ttlSeconds: 300 },
            { adapter: 'fake_waf', action: 'block_ip', target: t2, ttlSeconds: 300 },
          ],
        },
        createdBy: tenant.userId,
      });
      const live = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'live',
        createdBy: tenant.userId,
      });
      assert.equal(live.stepApprovals.length, 2);
      const tokens: Array<{ stepIndex: number; tokenHmac: string; approvalId: string }> = [];
      for (const sa of live.stepApprovals) {
        await decideApproval({
          tenantId: tenant.tenantId,
          id: sa.approvalId,
          decision: 'approved',
          decidedBy: approver,
        });
        const appr = await getApproval(tenant.tenantId, sa.approvalId);
        tokens.push({ stepIndex: sa.stepIndex, tokenHmac: appr!.tokenHmac, approvalId: sa.approvalId });
      }

      let calls = 0;
      const orig = FakeWaf.apply.bind(FakeWaf);
      FakeWaf.apply = ((args: Parameters<typeof FakeWaf.apply>[0]) => {
        calls += 1;
        if (calls >= 2) throw new Error('injected mid-playbook failure');
        return orig(args);
      }) as typeof FakeWaf.apply;

      try {
        await assert.rejects(
          () =>
            applyExecution({
              tenantId: tenant.tenantId,
              executionId: live.id,
              stepTokens: tokens,
            }),
          /injected mid-playbook failure/,
        );
      } finally {
        FakeWaf.apply = orig;
      }

      assert.equal(
        FakeWaf.observe({ tenantId: tenant.tenantId, target: t1, expectedBlocked: false }).blocked,
        false,
        'step1 compensated after step2 failure',
      );
      assert.equal(
        FakeWaf.observe({ tenantId: tenant.tenantId, target: t2, expectedBlocked: false }).blocked,
        false,
      );
    });
  });

  test('T-P6-TRACE-01 alertId flows plan → approval → change detail → providerRef', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      FakeWaf.reset();
      const alertId = `alert-trace-${Date.now()}`;
      const target = '198.51.100.77';
      const pb = await savePlaybook({
        tenantId: tenant.tenantId,
        name: `trace-${Date.now()}`,
        body: {
          steps: [{ adapter: 'fake_waf', action: 'block_ip', target, ttlSeconds: 300 }],
        },
        createdBy: tenant.userId,
      });
      const live = await planExecution({
        tenantId: tenant.tenantId,
        playbookId: pb.id,
        mode: 'live',
        createdBy: tenant.userId,
        alertId,
      });
      assert.equal((live.dryPlan as { alertId?: string }).alertId, alertId);
      assert.ok(live.approvalId);
      await decideApproval({
        tenantId: tenant.tenantId,
        id: live.approvalId!,
        decision: 'approved',
        decidedBy: approver,
      });
      const approval = await getApproval(tenant.tenantId, live.approvalId!);
      assert.equal((approval!.provenance as { alertId?: string }).alertId, alertId);
      await applyExecution({
        tenantId: tenant.tenantId,
        executionId: live.id,
        tokenHmac: approval!.tokenHmac,
      });
      const changes = (await listChangeRecords(tenant.tenantId)) as Array<{
        detail?: unknown;
        execution_id?: string;
      }>;
      const row = changes.find((c) => c.execution_id === live.id);
      assert.ok(row, 'change record for execution');
      const trace = extractActionTrace(row!.detail);
      assert.equal(trace.alertId, alertId);
      assert.equal(trace.approvalId, live.approvalId);
      assert.ok(trace.providerRef);
      assert.equal(trace.complete, true);
    });
  });
});
