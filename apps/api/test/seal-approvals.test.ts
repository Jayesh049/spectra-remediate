/**
 * SEAL approvals: canonical mint, expiresAt in provenance, self-approval refuse, arg bind.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import {
  consumeApproval,
  createApproval,
  decideApproval,
  decideSecondApproval,
  hashArgs,
  mintTokenHmac,
} from '../src/services/seal/approvals';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';

describe('seal approvals', () => {
  let tenant: TestTenant;
  let otherUserId = '';

  before(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'seal-test-secret';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'seal-hmac-test';
    await prepareDatabase();
    tenant = await createTenant('seal');
    otherUserId = `approver-${tenant.userId.slice(0, 8)}`;
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('mint includes expiresAt and hash uses canonical args', () => {
    const expiresAt = '2030-01-01T00:00:00.000Z';
    const args = { b: 2, a: 1 };
    const argsHash = hashArgs(args);
    const hmac = mintTokenHmac({
      tenantId: tenant.tenantId,
      sourceType: 'agent',
      sourceId: 'src-1',
      argsHash,
      nonce: 'abc',
      expiresAt,
    });
    assert.equal(hmac.length, 64);
    const otherExpiry = mintTokenHmac({
      tenantId: tenant.tenantId,
      sourceType: 'agent',
      sourceId: 'src-1',
      argsHash,
      nonce: 'abc',
      expiresAt: '2030-01-02T00:00:00.000Z',
    });
    assert.notEqual(hmac, otherExpiry);
    assert.equal(argsHash, hashArgs({ a: 1, b: 2 }));
  });

  test('create stores expiresAt in provenance; self-approval refused', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const approval = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'agent',
        sourceId: 'run-1',
        args: { ip: '203.0.113.10', reason: 'probe' },
        actionTier: 'contain',
        requestedBy: tenant.userId,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
      });
      assert.equal(approval.status, 'pending');
      assert.ok(approval.expiresAt);
      assert.equal(approval.provenance.expiresAt, approval.expiresAt);

      await assert.rejects(
        () =>
          decideApproval({
            tenantId: tenant.tenantId,
            id: approval.id,
            decidedBy: tenant.userId,
            decision: 'approved',
          }),
        (e: unknown) => {
          assert.ok(e && typeof e === 'object' && 'code' in e);
          assert.equal((e as { code: string }).code, 'self_approval');
          return true;
        },
      );

      const decided = await decideApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: otherUserId,
        decision: 'approved',
      });
      assert.equal(decided.status, 'approved');
      assert.equal(decided.approvedBy, otherUserId);

      const args = { ip: '203.0.113.10', reason: 'probe' };
      const ok = await consumeApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        tokenHmac: approval.tokenHmac,
        args,
      });
      assert.equal(ok, true);

      const again = await consumeApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        tokenHmac: approval.tokenHmac,
        args,
      });
      assert.equal(again, false);
    });
  });

  test('arg mutation invalidates consume', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const a2 = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'playbook',
        sourceId: 'ex-1',
        args: { ip: '203.0.113.11' },
        actionTier: 'contain',
        requestedBy: tenant.userId,
      });
      await decideApproval({
        tenantId: tenant.tenantId,
        id: a2.id,
        decidedBy: otherUserId,
        decision: 'approved',
      });
      const mutated = await consumeApproval({
        tenantId: tenant.tenantId,
        id: a2.id,
        tokenHmac: a2.tokenHmac,
        args: { ip: '203.0.113.99' },
      });
      assert.equal(mutated, false);
    });
  });

  test('T-P5-SECOND-CONC concurrent second approver loses with 409', async () => {
    const secondA = `sec-a-${tenant.userId.slice(0, 6)}`;
    const secondB = `sec-b-${tenant.userId.slice(0, 6)}`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const approval = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'agent',
        sourceId: 'run-block-1',
        args: { ip: '203.0.113.55' },
        actionTier: 'block',
        requestedBy: tenant.userId,
      });
      await decideApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: otherUserId,
        decision: 'approved',
      });
      const first = await decideSecondApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: secondA,
      });
      assert.equal(first.secondApprovedBy, secondA);
      await assert.rejects(
        () =>
          decideSecondApproval({
            tenantId: tenant.tenantId,
            id: approval.id,
            decidedBy: secondB,
          }),
        (e: unknown) => {
          assert.ok(e && typeof e === 'object' && 'code' in e);
          const code = (e as { code: string }).code;
          assert.ok(code === 'already_second' || code === 'concurrent_second', code);
          return true;
        },
      );
    });
  });
});
