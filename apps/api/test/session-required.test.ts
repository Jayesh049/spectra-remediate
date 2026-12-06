/**
 * Sid-less JWT must not authenticate product routes (Phase 7 harden).
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

describe('T-P7-SES-04 session_required (sid-less JWT)', () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;
  let prevLegacy: string | undefined;

  before(async () => {
    prevLegacy = process.env.SPECTRA_ALLOW_LEGACY_JWT;
    delete process.env.SPECTRA_ALLOW_LEGACY_JWT;
    await prepareDatabase();
    tenant = await createTenant('sidreq');
    app = await buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (prevLegacy === undefined) delete process.env.SPECTRA_ALLOW_LEGACY_JWT;
    else process.env.SPECTRA_ALLOW_LEGACY_JWT = prevLegacy;
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P7-SES-04 JWT without sid is 401 with session_required', async () => {
    const token = app.jwt.sign({
      id: tenant.userId,
      tenantId: tenant.tenantId,
      email: tenant.email,
      name: 'NoSid',
      role: 'owner',
    });
    const me = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(me.statusCode, 401, me.body);
    assert.equal((me.json() as { code?: string }).code, 'session_required');
  });
});
