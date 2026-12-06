/**
 * Phase 7: JWT sid binding + SCIM/platform session kill (T-P7-SCIM-04).
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

describe('T-P7-SCIM-04 session-backed JWT', { concurrency: false }, () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('scim');
    app = await buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  async function login(): Promise<{ token: string; sid: string; userId: string }> {
    const res = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json() as { token: string; user: { id: string; sid?: string } };
    assert.ok(body.user.sid, 'login must bind a session sid into the JWT payload');
    return { token: body.token, sid: body.user.sid!, userId: body.user.id };
  }

  test('T-P7-SCIM-04 login JWT reaches /auth/me', async () => {
    const { token } = await login();
    const me = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(me.statusCode, 200, me.body);
  });

  test('T-P7-SCIM-04 platform session revoke makes the same JWT 401 on /auth/me', async () => {
    const { token, sid } = await login();
    const meOk = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(meOk.statusCode, 200, meOk.body);

    const enterprise = await app.inject({
      method: 'GET',
      url: '/platform/enterprise',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(enterprise.statusCode, 200, enterprise.body);
    const sessions = (enterprise.json() as { sessions: Array<{ id: string; sid: string }> }).sessions;
    const row = sessions.find((s) => s.sid === sid);
    assert.ok(row, 'login session must appear in platform enterprise list');

    const revoked = await app.inject({
      method: 'POST',
      url: `/platform/enterprise/sessions/${row.id}/revoke`,
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(revoked.statusCode, 200, revoked.body);

    const meDead = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(meDead.statusCode, 401, meDead.body);
  });

  test('T-P7-SCIM-04 SCIM PATCH active=false kills the JWT on next /auth/me', async () => {
    const { token, userId } = await login();
    const meOk = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(meOk.statusCode, 200, meOk.body);

    const minted = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/scim-tokens',
      headers: { authorization: `Bearer ${token}` },
      payload: { label: 't-p7-scim-04' },
    });
    assert.equal(minted.statusCode, 200, minted.body);
    const rawToken = (minted.json() as { rawToken: string }).rawToken;
    assert.ok(rawToken);

    const listed = await app.inject({
      method: 'GET',
      url: '/scim/v2/Users',
      headers: { authorization: `Bearer ${rawToken}` },
    });
    assert.equal(listed.statusCode, 200, listed.body);
    const resources = (listed.json() as { Resources: Array<{ id: string }> }).Resources;
    assert.ok(resources.some((u) => u.id === userId));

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
    assert.equal((patch.json() as { active: boolean }).active, false);

    const meDead = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(meDead.statusCode, 401, meDead.body);
  });

  test('T-P7-SCIM-04 sid-less JWT refused on product route (API tokens unaffected)', async () => {
    const legacy = app.jwt.sign({
      id: tenant.userId,
      tenantId: tenant.tenantId,
      email: tenant.email,
      name: 'Owner',
      role: 'owner' as const,
    });
    const blocked = await app.inject({
      method: 'GET',
      url: '/platform/settings',
      headers: { authorization: `Bearer ${legacy}` },
    });
    assert.equal(blocked.statusCode, 401, blocked.body);
    assert.equal((blocked.json() as { code?: string }).code, 'session_required');

    const { token: sessionToken } = await login();
    const minted = await app.inject({
      method: 'POST',
      url: '/auth/tokens',
      headers: { authorization: `Bearer ${sessionToken}` },
      payload: { name: 'sid-less-regression', role: 'viewer' },
    });
    assert.equal(minted.statusCode, 201, minted.body);
    const apiSecret = (minted.json() as { token: string }).token;
    const viaToken = await app.inject({
      method: 'GET',
      url: '/platform/settings',
      headers: { authorization: `Bearer ${apiSecret}` },
    });
    assert.equal(viaToken.statusCode, 200, viaToken.body);
  });

  test('T-P7-SCIM Entra Replace active False kills session', async () => {
    const { token, userId } = await login();
    const minted = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/scim-tokens',
      headers: { authorization: `Bearer ${token}` },
      payload: { label: 'entra-patch' },
    });
    const rawToken = (minted.json() as { rawToken: string }).rawToken;
    const patch = await app.inject({
      method: 'PATCH',
      url: `/scim/v2/Users/${userId}`,
      headers: { authorization: `Bearer ${rawToken}` },
      payload: {
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'Replace', path: 'active', value: 'False' }],
      },
    });
    assert.equal(patch.statusCode, 200, patch.body);
    const meDead = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(meDead.statusCode, 401, meDead.body);
  });
});
