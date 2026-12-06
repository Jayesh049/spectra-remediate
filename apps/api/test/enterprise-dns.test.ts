/**
 * Phase 7 B11: DNS TXT domain verification (honest double via SPECTRA_DNS_VERIFY_DOUBLE).
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

describe('T-P7-DNS enterprise domain verification', { concurrency: false }, () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;
  const prevDouble = process.env.SPECTRA_DNS_VERIFY_DOUBLE;

  before(async () => {
    process.env.SPECTRA_DNS_VERIFY_DOUBLE = '1';
    await prepareDatabase();
    tenant = await createTenant('dns');
    app = await buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
    if (prevDouble === undefined) delete process.env.SPECTRA_DNS_VERIFY_DOUBLE;
    else process.env.SPECTRA_DNS_VERIFY_DOUBLE = prevDouble;
  });

  test('T-P7-DNS-01 domain starts unverified; verify endpoint sets verified_at', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    const token = (login.json() as { token: string }).token;
    const domain = `verify-${tenant.slug}.test`;

    const added = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/domains',
      headers: { authorization: `Bearer ${token}` },
      payload: { domain },
    });
    assert.equal(added.statusCode, 200, added.body);
    const addedBody = added.json() as { pendingVerification?: boolean; txtToken: string };
    assert.equal(addedBody.pendingVerification, true);
    assert.ok(addedBody.txtToken);

    const verified = await app.inject({
      method: 'POST',
      url: `/platform/enterprise/domains/${encodeURIComponent(domain)}/verify`,
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(verified.statusCode, 200, verified.body);
    assert.ok((verified.json() as { verifiedAt?: string }).verifiedAt);
  });
});