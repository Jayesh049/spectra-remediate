/**
 * T-P7-SCIM-05 api_tokens die with SCIM deactivate; T-P7-SCIM-06 revoked SCIM bearer 401.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

describe('T-P7-SCIM-05/06', { concurrency: false }, () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('scim56');
    app = await buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  async function login() {
    const res = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json() as { token: string; user: { id: string } };
    return { token: body.token, userId: body.user.id };
  }

  test('T-P7-SCIM-05 SCIM deactivate revokes api_tokens created by that user', async () => {
    const { token, userId } = await login();
    const mintedApi = await app.inject({
      method: 'POST',
      url: '/auth/tokens',
      headers: { authorization: `Bearer ${token}` },
      payload: { name: 'scim-05', role: 'viewer' },
    });
    assert.equal(mintedApi.statusCode, 201, mintedApi.body);
    const apiSecret = (mintedApi.json() as { token: string }).token;

    const before = await app.inject({
      method: 'GET',
      url: '/platform/settings',
      headers: { authorization: `Bearer ${apiSecret}` },
    });
    assert.equal(before.statusCode, 200, before.body);

    const scim = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/scim-tokens',
      headers: { authorization: `Bearer ${token}` },
      payload: { label: 'scim-05' },
    });
    const rawToken = (scim.json() as { rawToken: string }).rawToken;
    const patch = await app.inject({
      method: 'PATCH',
      url: `/scim/v2/Users/${userId}`,
      headers: { authorization: `Bearer ${rawToken}` },
      payload: {
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'replace', path: 'active', value: false }],
      },
    });
    assert.equal(patch.statusCode, 200, patch.body);

    const after = await app.inject({
      method: 'GET',
      url: '/platform/settings',
      headers: { authorization: `Bearer ${apiSecret}` },
    });
    assert.equal(after.statusCode, 401, after.body);
  });

  test('T-P7-SCIM-06 revoked SCIM token fails lookup', async () => {
    const { token } = await login();
    const minted = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/scim-tokens',
      headers: { authorization: `Bearer ${token}` },
      payload: { label: 'scim-06' },
    });
    assert.equal(minted.statusCode, 200, minted.body);
    const { rawToken, id } = minted.json() as { rawToken: string; id: string };

    const ok = await app.inject({
      method: 'GET',
      url: '/scim/v2/Users',
      headers: { authorization: `Bearer ${rawToken}` },
    });
    assert.equal(ok.statusCode, 200, ok.body);

    const revoked = await app.inject({
      method: 'POST',
      url: `/platform/enterprise/scim-tokens/${id}/revoke`,
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(revoked.statusCode, 200, revoked.body);

    const dead = await app.inject({
      method: 'GET',
      url: '/scim/v2/Users',
      headers: { authorization: `Bearer ${rawToken}` },
    });
    assert.equal(dead.statusCode, 401, dead.body);
  });
});
