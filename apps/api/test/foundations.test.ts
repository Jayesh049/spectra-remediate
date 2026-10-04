/**
 * Phase 0 edge cases that belong to the foundations rather than to one feature:
 * migrations run twice, sessions that have expired or been replayed, and a request that arrives
 * with no tenant at all.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

type Mods = {
  pg: typeof import('../src/db/pg');
  migrate: typeof import('../src/db/migrate');
};

let app: FastifyInstance;
let m: Mods;
let tenant: TestTenant;

before(async () => {
  await prepareDatabase();
  m = { pg: await import('../src/db/pg'), migrate: await import('../src/db/migrate') };
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });
  tenant = await createTenant('foundation');
});

after(async () => {
  await app?.close();
  if (tenant) await dropTenant(tenant.tenantId);
  await closeDatabase();
});

describe('T-P0-MIG migrations are safe to run again', () => {
  test('a second run applies nothing and leaves the schema alone', async () => {
    const before = await m.pg.withAdmin(async (client) =>
      (
        await client.query<{ relname: string }>(
          `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'spectra' AND c.relkind = 'r' ORDER BY c.relname`
        )
      ).rows.map((r) => r.relname)
    );

    const first = await m.migrate.migrate();
    assert.deepEqual(first.applied, [], 'nothing left to apply');
    assert.ok(first.skipped.length >= 4, 'the ledger remembers the earlier runs');

    const second = await m.migrate.migrate();
    assert.deepEqual(second.applied, []);
    assert.deepEqual(second.skipped, first.skipped);

    const after = await m.pg.withAdmin(async (client) =>
      (
        await client.query<{ relname: string }>(
          `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'spectra' AND c.relkind = 'r' ORDER BY c.relname`
        )
      ).rows.map((r) => r.relname)
    );
    assert.deepEqual(after, before, 'the same tables, in the same shape');
  });

  test('the ledger records each file once', async () => {
    const rows = await m.pg.withAdmin(async (client) =>
      (
        await client.query<{ name: string; count: string }>(
          'SELECT name, COUNT(*)::int AS count FROM public.spectra_migrations GROUP BY name ORDER BY name'
        )
      ).rows
    );
    assert.ok(rows.length >= 4);
    for (const row of rows) assert.equal(Number(row.count), 1, `${row.name} is recorded once`);
  });
});

describe('T-P0-SESS sessions', () => {
  async function signIn(): Promise<string> {
    const res = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(res.statusCode, 200, res.body);
    return JSON.parse(res.body).token as string;
  }

  test('an expired session is refused', async () => {
    // Issued and expired a minute ago: the same thing a session left open overnight looks like.
    const issued = Math.floor(Date.now() / 1000) - 120;
    const expired = app.jwt.sign({
      id: tenant.userId,
      tenantId: tenant.tenantId,
      email: tenant.email,
      name: 'Owner',
      role: 'owner',
      iat: issued,
      exp: issued + 60,
    } as never);
    const res = await app.inject({ method: 'GET', url: '/auth/me', headers: { authorization: `Bearer ${expired}` } });
    assert.equal(res.statusCode, 401);
  });

  test('the same session can be used again while it is valid, and says who it belongs to', async () => {
    const token = await signIn();
    for (let i = 0; i < 3; i++) {
      const res = await app.inject({ method: 'GET', url: '/auth/me', headers: { authorization: `Bearer ${token}` } });
      assert.equal(res.statusCode, 200);
      const body = JSON.parse(res.body);
      assert.equal(body.user.tenantId, tenant.tenantId);
      assert.equal(body.tenant.slug, tenant.slug);
      assert.ok(body.capabilities.includes('token.manage'), 'an owner may manage tokens');
    }
  });

  test('a request with no credentials never reaches the database', async () => {
    for (const url of ['/findings', '/projects', '/posture', '/audit']) {
      const res = await app.inject({ method: 'GET', url });
      assert.equal(res.statusCode, 401, url);
    }
  });

  test('a health check needs no tenant and no session', async () => {
    const res = await app.inject({ method: 'GET', url: '/health' });
    assert.equal(res.statusCode, 200);
    assert.deepEqual(JSON.parse(res.body), { ok: true, service: 'aisecurity-api' });
  });

  test('work outside a transaction is refused rather than run without a tenant', async () => {
    await assert.rejects(() => m.pg.q('SELECT 1'), /no database transaction in scope/);
  });
});
