/**
 * T-P7-RUN-01 cosign fixture + T-P7-AUD-01 audit tip hash.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import {
  contentDigest,
  signImageDigest,
  verifyCosignFixture,
} from '../src/services/enterprise/cosignFixture';
import {
  assertAuditAnchorInput,
  isValidTipHash,
  nextAuditTipHash,
} from '../src/services/enterprise/auditAnchor';
import {
  latestAuditTipHash,
  verifyAuditWithAnchor,
  writeAudit,
} from '../src/services/audit';
import { withTenant } from '../src/db/pg';

describe('T-P7-RUN cosign fixture', () => {
  test('T-P7-RUN-01 unsigned / tampered refuse; good signature ok', () => {
    const digest = contentDigest('spectra-runner-image-v1');
    assert.equal(verifyCosignFixture({ digest }).ok, false);
    assert.equal(verifyCosignFixture({ digest, signature: '' }).code, 'unsigned');
    assert.equal(verifyCosignFixture({ digest, signature: 'deadbeef' }).code, 'tampered');
    const sig = signImageDigest(digest);
    const ok = verifyCosignFixture({ digest, signature: sig });
    assert.equal(ok.ok, true);
  });

  test('T-P7-RUN-01 malformed digest refused', () => {
    assert.equal(verifyCosignFixture({ digest: 'not-a-digest', signature: 'x' }).code, 'malformed');
  });
});

describe('T-P7-AUD audit anchors', { concurrency: false }, () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('aud');
    app = await buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P7-AUD-01 tip hash shape + chain step + route reject', async () => {
    assert.equal(isValidTipHash('a'.repeat(64)), true);
    assert.equal(isValidTipHash('zz'), false);
    const next = nextAuditTipHash('b'.repeat(64), 'evt-1');
    assert.equal(next.length, 64);
    assert.equal(assertAuditAnchorInput({ tipHash: 'bad', tipId: 'x' }).ok, false);

    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    const token = (login.json() as { token: string }).token;
    const auth = { authorization: `Bearer ${token}` };

    const bad = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/audit-anchors',
      headers: auth,
      payload: { tipHash: 'not-hex', tipId: 'tip-1' },
    });
    assert.equal(bad.statusCode, 400, bad.body);

    const tipHash = nextAuditTipHash('0'.repeat(64), 'genesis');
    const ok = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/audit-anchors',
      headers: auth,
      payload: { tipHash, tipId: 'tip-1', externalUri: 's3://worm/tip-1' },
    });
    assert.equal(ok.statusCode, 200, ok.body);
    assert.ok((ok.json() as { id?: string }).id);
  });

  test('T-P7-AUD-03 requireLatest refuses tipHash ≠ live tip', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    const token = (login.json() as { token: string }).token;
    const auth = { authorization: `Bearer ${token}` };

    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await writeAudit({
        action: 'test.aud.require_latest',
        actorUserId: tenant.userId,
        metadata: { phase: 7 },
      });
    });
    const tip = await withTenant(tenant.tenantId, tenant.userId, async () =>
      latestAuditTipHash(tenant.tenantId),
    );
    assert.ok(tip);

    const mismatch = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/audit-anchors',
      headers: auth,
      payload: { tipHash: 'a'.repeat(64), tipId: 'tip-mismatch', requireLatest: true },
    });
    assert.equal(mismatch.statusCode, 400, mismatch.body);
    assert.equal((mismatch.json() as { code?: string }).code, 'tip_mismatch');

    const ok = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/audit-anchors',
      headers: auth,
      payload: { tipHash: tip, tipId: 'tip-live', requireLatest: true },
    });
    assert.equal(ok.statusCode, 200, ok.body);
  });

  test('T-P7-AUD-02 verifyAuditWithAnchor refuses invalid + mismatched tip', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await writeAudit({
        action: 'test.aud.anchor',
        actorUserId: tenant.userId,
        metadata: { phase: 7 },
      });
      const tip = await latestAuditTipHash(tenant.tenantId);
      assert.ok(tip && tip.length === 64);

      const invalid = await verifyAuditWithAnchor(tenant.tenantId, 'not-a-tip-hash');
      assert.equal(invalid.ok, false);
      assert.equal(invalid.anchorOk, false);
      assert.equal(invalid.anchorReason, 'invalid anchor');

      const mismatch = await verifyAuditWithAnchor(tenant.tenantId, 'a'.repeat(64));
      assert.equal(mismatch.ok, false);
      assert.equal(mismatch.anchorOk, false);
      assert.equal(mismatch.anchorReason, 'tail deleted');

      const matched = await verifyAuditWithAnchor(tenant.tenantId, tip!);
      assert.equal(matched.ok, true);
      assert.equal(matched.anchorOk, true);
      assert.equal(matched.anchorReason, undefined);
    });
  });
});
