/**
 * A route answers only after its transaction has committed (5 Oct 2026).
 *
 * Handlers that call reply.send() inside the per-request transaction used to answer before COMMIT,
 * so a caller that asked again straight away could be told that what it had just created did not
 * exist (an upload answered 201 and the next request got 404). These tests read the row back from a
 * separate connection the moment the answer arrives, many times over, and check that a handler that
 * answers and then fails reports the failure instead of the success it can no longer stand behind.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

describe('a route answers only after its work is committed', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let token = '';
  let m: { pg: typeof import('../src/db/pg'); audit: typeof import('../src/services/audit') };

  const auditEntries = (action: string) =>
    m.pg.withTenant(tenant.tenantId, tenant.userId, async () =>
      Number((await m.pg.q1<{ n: number }>(`SELECT count(*)::int AS n FROM audit_log WHERE action = $1`, [action]))?.n ?? 0)
    );

  before(async () => {
    await prepareDatabase();
    m = { pg: await import('../src/db/pg'), audit: await import('../src/services/audit') };
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });

    // Two routes that exist only in this test, registered after the tenant scope like every real
    // route, so they are wrapped the same way.
    app.post('/test/answer-inside', { preHandler: [app.authenticate] }, async (req, reply) => {
      const { action } = req.body as { action: string };
      await m.audit.writeAudit({ actorUserId: req.user.id, action });
      return reply.code(201).send({ action });
    });
    app.post('/test/answer-then-fail', { preHandler: [app.authenticate] }, async (req, reply) => {
      const { action } = req.body as { action: string };
      await m.audit.writeAudit({ actorUserId: req.user.id, action });
      reply.code(201).send({ action });
      throw new Error('the work failed after the answer was written');
    });

    tenant = await createTenant('answer-after-commit');
    const login = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: tenant.email, password: tenant.password } });
    assert.equal(login.statusCode, 200, login.body);
    token = JSON.parse(login.body).token;
  });

  after(async () => {
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('what a route reports as created is already visible to the next request, every time', async () => {
    for (let i = 0; i < 50; i += 1) {
      const action = `test.answer-inside.${i}`;
      const res = await app.inject({ method: 'POST', url: '/test/answer-inside', payload: { action }, headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.statusCode, 201, res.body);
      assert.equal(await auditEntries(action), 1, `attempt ${i}: the row was not committed when the answer arrived`);
    }
  });

  test('a route that answers and then fails reports the failure, and its work is rolled back', async () => {
    const action = 'test.answer-then-fail';
    const res = await app.inject({ method: 'POST', url: '/test/answer-then-fail', payload: { action }, headers: { authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 500, res.body);
    assert.equal(await auditEntries(action), 0, 'nothing from the failed request was kept');
  });

  test('an API token can be used the moment it is issued, every time', async () => {
    for (let i = 0; i < 20; i += 1) {
      const created = await app.inject({ method: 'POST', url: '/auth/tokens', headers: { authorization: `Bearer ${token}` }, payload: { name: `t${i}`, role: 'viewer' } });
      assert.equal(created.statusCode, 201, created.body);
      const secret = JSON.parse(created.body).token as string;
      const used = await app.inject({ method: 'GET', url: '/projects', headers: { authorization: `Bearer ${secret}` } });
      assert.equal(used.statusCode, 200, `attempt ${i}: ${used.body}`);
    }
  });
});
