/**
 * T-P5-LOOP — bounded scripted investigate over ToolRegistry (eng deepening).
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import {
  getAgentRun,
  listToolCalls,
  runScriptedInvestigate,
  startAgentRun,
} from '../src/services/agent/store';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';

describe('T-P5-LOOP scripted investigate', () => {
  let tenant: TestTenant;

  before(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'agent-loop-secret';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'agent-loop-hmac';
    process.env.ALG_SEAL_ENABLED = 'true';
    await prepareDatabase();
    tenant = await createTenant('agloop');
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P5-LOOP-01 scripted READ→PROPOSE→finish completes run', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const started = await startAgentRun({
        tenantId: tenant.tenantId,
        createdBy: tenant.userId,
      });
      const result = await runScriptedInvestigate({
        tenantId: tenant.tenantId,
        runId: started.id,
        createdBy: tenant.userId,
        steps: [
          { toolName: 'list_findings', args: { limit: 3 } },
          { toolName: 'propose_fix', args: { findingId: 'f-demo', summary: 'harden input' } },
          {
            toolName: 'finish_investigation',
            args: { narrative: 'Scripted loop concluded without ACT.' },
          },
        ],
      });
      assert.equal(result.outcomes.length, 3);
      assert.ok(result.outcomes.every((o) => o.ok));
      assert.equal(result.run?.state, 'completed');
      const calls = await listToolCalls(tenant.tenantId, started.id);
      assert.equal(calls.length, 3);
      assert.match(result.note ?? '', /Scripted/);
    });
  });

  test('T-P5-LOOP-02 identical tool repeats stop with loop code', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const started = await startAgentRun({
        tenantId: tenant.tenantId,
        createdBy: tenant.userId,
      });
      const result = await runScriptedInvestigate({
        tenantId: tenant.tenantId,
        runId: started.id,
        createdBy: tenant.userId,
        steps: [
          { toolName: 'list_findings', args: { limit: 1 } },
          { toolName: 'list_findings', args: { limit: 1 } },
          { toolName: 'list_findings', args: { limit: 1 } },
          { toolName: 'finish_investigation', args: { narrative: 'should not run' } },
        ],
      });
      assert.ok(result.outcomes.some((o) => o.code === 'loop'));
      const run = await getAgentRun(tenant.tenantId, started.id);
      assert.notEqual(run?.state, 'completed');
    });
  });

  test('T-P5-LOOP-03 empty steps refused', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const started = await startAgentRun({
        tenantId: tenant.tenantId,
        createdBy: tenant.userId,
      });
      await assert.rejects(
        () =>
          runScriptedInvestigate({
            tenantId: tenant.tenantId,
            runId: started.id,
            createdBy: tenant.userId,
            steps: [],
          }),
        (err: unknown) => (err as { code?: string }).code === 'steps_required',
      );
    });
  });
});
