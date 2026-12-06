/**
 * WP-5.9 / WP-5.3 — budget pause is resumable; client costUsd is ignored.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import {
  getAgentRun,
  recordToolCall,
  resumePausedRun,
  startAgentRun,
} from '../src/services/agent/store';
import { TOOL_COST_USD } from '../src/services/agent/loop';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';

describe('Agent budget (WP-5.9)', () => {
  let tenant: TestTenant;

  before(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'agent-bud-secret';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'agent-bud-hmac';
    process.env.ALG_SEAL_ENABLED = 'true';
    await prepareDatabase();
    tenant = await createTenant('agbud');
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P5-BUD-01 budget exhaustion pauses (not failed) and is resumable', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const run = await startAgentRun({
        tenantId: tenant.tenantId,
        createdBy: tenant.userId,
        maxSteps: 2,
        maxCostUsd: 1,
      });
      await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'list_findings',
        args: { limit: 5 },
      });
      await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'check_package',
        args: { name: 'left-pad', version: '1.0.0' },
      });
      await assert.rejects(
        () =>
          recordToolCall({
            tenantId: tenant.tenantId,
            runId: run.id,
            createdBy: tenant.userId,
            toolName: 'list_findings',
            args: { limit: 3 },
          }),
        (err: Error & { code?: string; status?: number }) => {
          assert.equal(err.code, 'budget');
          assert.equal(err.status, 429);
          return true;
        },
      );
      const paused = await getAgentRun(tenant.tenantId, run.id);
      assert.equal(paused?.state, 'paused');
      assert.notEqual(paused?.state, 'failed');

      const resumed = await resumePausedRun({
        tenantId: tenant.tenantId,
        runId: run.id,
        extendSteps: 4,
        extendCostUsd: 0.5,
      });
      assert.equal(resumed?.state, 'running');
      assert.ok(Number(resumed?.max_steps) >= 6);

      const after = await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'list_findings',
        args: { limit: 2 },
      });
      assert.equal(after.resultStatus, 'ok');
    });
  });

  test('T-P5-BUD-02 client costUsd is ignored; server READ tariff applies', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const run = await startAgentRun({
        tenantId: tenant.tenantId,
        createdBy: tenant.userId,
      });
      const call = await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'list_findings',
        args: { limit: 1 },
        costUsd: 99.99,
      });
      assert.equal(call.costUsd, TOOL_COST_USD.READ);
      const row = await getAgentRun(tenant.tenantId, run.id);
      assert.ok(Math.abs(Number(row?.cost_usd) - TOOL_COST_USD.READ) < 1e-9);
      assert.ok(Number(row?.cost_usd) < 1);
    });
  });
});
