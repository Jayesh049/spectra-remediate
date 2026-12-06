/**
 * Phase 7 B11: scoped RBAC for SEAL approve tiers.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { nanoid } from 'nanoid';
import bcrypt from 'bcryptjs';
import {
  consumeApproval,
  createApproval,
  decideApproval,
  decideSecondApproval,
  mintTokenHmac,
  hashArgs,
} from '../src/services/seal/approvals';
import { bindRole, listRoleBindings } from '../src/services/enterprise/scopedRbac';
import { recordSessionReauth } from '../src/services/enterprise/sessionPolicy';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { exec, withTenant } from '../src/db/pg';

describe('T-P7-RBAC scoped SEAL approve', () => {
  let tenant: TestTenant;
  let analystId = '';
  let approverId = '';
  let secondApproverId = '';

  before(async () => {
    process.env.JWT_SECRET = process.env.JWT_SECRET || 'seal-test-secret';
    process.env.SEAL_HMAC_SECRET = process.env.SEAL_HMAC_SECRET || 'seal-hmac-test';
    await prepareDatabase();
    tenant = await createTenant('rbac');
    analystId = nanoid();
    approverId = nanoid();
    secondApproverId = nanoid();
    const hash = bcrypt.hashSync('test-password-1', 10);
    const now = new Date().toISOString();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `INSERT INTO users (id, tenant_id, email, password_hash, name, role, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7),
                ($8,$2,$9,$4,$10,$6,$7),
                ($11,$2,$12,$4,$13,$6,$7)`,
        [
          analystId,
          tenant.tenantId,
          `analyst@${tenant.slug}.test`,
          hash,
          'Analyst',
          'developer',
          now,
          approverId,
          `approver@${tenant.slug}.test`,
          'Approver',
          secondApproverId,
          `second@${tenant.slug}.test`,
          'Second',
        ],
      );
      await bindRole({
        tenantId: tenant.tenantId,
        principal: approverId,
        roleId: 'admin',
        scope: 'tenant',
      });
    });
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P7-RBAC-01 developer cannot approve block tier', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const approval = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'playbook',
        sourceId: 'pb-1',
        args: { ip: '198.51.100.9' },
        actionTier: 'block',
        requestedBy: tenant.userId,
        reauthRequired: true,
      });
      await assert.rejects(
        () =>
          decideApproval({
            tenantId: tenant.tenantId,
            id: approval.id,
            decidedBy: analystId,
            decision: 'approved',
            deciderRole: 'developer',
          }),
        (err: unknown) => (err as { code?: string }).code === 'rbac_scope',
      );
    });
  });

  test('T-P7-RBAC-02 scoped binding allows block approve for bound principal', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const approval = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'playbook',
        sourceId: 'pb-2',
        args: { ip: '198.51.100.10' },
        actionTier: 'block',
        requestedBy: tenant.userId,
        reauthRequired: true,
      });
      const decided = await decideApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: approverId,
        decision: 'approved',
        deciderRole: 'developer',
      });
      assert.equal(decided.status, 'approved');
      await decideSecondApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: secondApproverId,
      });
      assert.ok(decided.nonce);
      assert.ok(decided.expiresAt);
    });
  });

  test('T-P7-RBAC-03 consume requires fresh reauth on session sid', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const approval = await createApproval({
        tenantId: tenant.tenantId,
        sourceType: 'playbook',
        sourceId: 'pb-3',
        args: { ip: '198.51.100.11' },
        actionTier: 'block',
        requestedBy: tenant.userId,
        reauthRequired: true,
      });
      const decided = await decideApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: approverId,
        decision: 'approved',
        deciderRole: 'developer',
      });
      assert.equal(decided.status, 'approved');
      await decideSecondApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        decidedBy: secondApproverId,
      });

      const args = { ip: '198.51.100.11' };
      const hmac = mintTokenHmac({
        tenantId: tenant.tenantId,
        sourceType: 'playbook',
        sourceId: 'pb-3',
        argsHash: hashArgs(args),
        nonce: decided.nonce,
        expiresAt: decided.expiresAt!,
      });
      const refused = await consumeApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        tokenHmac: hmac,
        args,
        sessionSid: 'missing-sid',
      });
      assert.equal(refused, false);

      await exec(
        `INSERT INTO sessions (id, tenant_id, user_id, sid, expires_at, revoked_at, created_at, last_activity_at, idle_timeout_seconds, absolute_timeout_seconds)
         VALUES ($1,$2,$3,$4,$5,NULL,$6,$6,43200,86400)`,
        [
          nanoid(),
          tenant.tenantId,
          approverId,
          'reauth-test-sid',
          new Date(Date.now() + 3_600_000).toISOString(),
          new Date().toISOString(),
        ],
      );
      await recordSessionReauth(tenant.tenantId, 'reauth-test-sid');

      const consumed = await consumeApproval({
        tenantId: tenant.tenantId,
        id: approval.id,
        tokenHmac: hmac,
        args,
        sessionSid: 'reauth-test-sid',
      });
      assert.equal(consumed, true);
    });
  });

  test('T-P7-RBAC-04 listRoleBindings returns tenant bindings', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const rows = await listRoleBindings(tenant.tenantId);
      assert.ok(rows.length >= 1);
      assert.ok(rows.some((r) => r.principal === approverId && r.roleId === 'admin'));
      assert.ok(rows.every((r) => r.id && r.scope && r.createdAt));
    });
  });
});