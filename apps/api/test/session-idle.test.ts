/**
 * Phase 7 B11: idle + absolute session timeouts via lookup_active_session.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { exec, q1, withTenant } from '../src/db/pg';

describe('T-P7-SES session idle and absolute timeouts', { concurrency: false }, () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('idle');
    app = await buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  async function login(): Promise<string> {
    const res = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(res.statusCode, 200, res.body);
    return (res.json() as { token: string }).token;
  }

  test('T-P7-SES-01 idle timeout revokes JWT on next /auth/me', async () => {
    const loginRes = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    const token = (loginRes.json() as { token: string }).token;
    const sid = (loginRes.json() as { user: { sid?: string } }).user.sid;
    assert.ok(sid);

    const stale = new Date(Date.now() - 120_000).toISOString();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `UPDATE sessions SET idle_timeout_seconds = 1, last_activity_at = $3
           WHERE tenant_id = $1 AND sid = $2`,
        [tenant.tenantId, sid, stale],
      );
    });

    const meDead = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(meDead.statusCode, 401, meDead.body);
  });

  test('T-P7-SES-02 activity touch keeps session alive within idle window', async () => {
    const token = await login();
    const active = await withoutTenantLookup(tenant.tenantId, tenant.userId);
    assert.ok(active);

    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `UPDATE sessions SET idle_timeout_seconds = 3600, last_activity_at = $2 WHERE sid = $1`,
        [active.sid, new Date().toISOString()],
      );
    });

    const me = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(me.statusCode, 200, me.body);
  });

  test('T-P7-SES-03 absolute timeout revokes even with fresh activity', async () => {
    const loginRes = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    const token = (loginRes.json() as { token: string }).token;
    const sid = (loginRes.json() as { user: { sid?: string } }).user.sid;
    assert.ok(sid);

    const ancient = new Date(Date.now() - 120_000).toISOString();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `UPDATE sessions
            SET absolute_timeout_seconds = 1,
                created_at = $3,
                last_activity_at = $4,
                idle_timeout_seconds = 3600
          WHERE tenant_id = $1 AND sid = $2`,
        [tenant.tenantId, sid, ancient, new Date().toISOString()],
      );
    });

    const meDead = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(meDead.statusCode, 401, meDead.body);
  });
});

async function withoutTenantLookup(tenantId: string, userId: string) {
  return withTenant(tenantId, userId, async () =>
    q1<{ sid: string }>(
      `SELECT sid FROM sessions WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`,
      [tenantId, userId],
    ),
  );
}