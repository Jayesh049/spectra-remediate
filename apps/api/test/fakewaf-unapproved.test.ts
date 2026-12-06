/**
 * Phase 5/6 FakeWaf: unapproved apply counter must stay 0 across refuse paths.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { FakeWaf } from '../src/services/seal/adapters/fakeWaf';
import { recordToolCall, startAgentRun } from '../src/services/agent/store';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';

describe('FakeWaf unapproved apply counter', () => {
  let tenant: TestTenant;

  before(async () => {
    process.env.ALG_SEAL_ENABLED = 'true';
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'fw-test';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'fw-hmac';
    await prepareDatabase();
    tenant = await createTenant('fwzero');
    FakeWaf.reset();
  });

  after(async () => {
    FakeWaf.reset();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P5-ACT-UNAPP-01 ACT without approval leaves FakeWaf applyCount at 0', async () => {
    FakeWaf.reset();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const run = await startAgentRun({ tenantId: tenant.tenantId, createdBy: tenant.userId });
      const parked = await recordToolCall({
        tenantId: tenant.tenantId,
        runId: run.id,
        createdBy: tenant.userId,
        toolName: 'block_ip',
        args: { ip: '203.0.113.99', evidence: '203.0.113.99 alert' },
      });
      assert.equal(parked.resultStatus, 'awaiting_approval');
      assert.equal(FakeWaf.stats().applyCount, 0);
    });
  });
});
