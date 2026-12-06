/**
 * T-P0-AUD: the audit trail records every change and shows when it has been tampered with.
 *
 * The chain is checked the hard way: entries are written through the API, then the database owner
 * (a level of access the product itself never has) edits and deletes entries, and the verifier must
 * name exactly the entry that broke. The application role is also asked to change an entry, and
 * must be refused by the database rather than by the code.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

type Mods = {
  pg: typeof import('../src/db/pg');
  audit: typeof import('../src/services/audit');
};

let app: FastifyInstance;
let m: Mods;
let tenant: TestTenant;
let other: TestTenant;
let session = '';
let projectId = '';

async function signIn(t: TestTenant): Promise<string> {
  const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
  assert.equal(res.statusCode, 200, res.body);
  return JSON.parse(res.body).token as string;
}

async function actions(t: TestTenant): Promise<string[]> {
  const entries = await m.pg.withTenant(t.tenantId, t.userId, () => m.audit.listAudit(t.tenantId, 200));
  return entries.map((e) => e.action);
}


/**
 * Tamper with the trail inside a transaction that is rolled back, and report what the verifier saw
 * while the damage was in place. Nothing survives the call, so later tests still get a sound chain.
 * The owner is used because the product's own role is not allowed to change an entry at all.
 */
async function verifyAfter(sql: string, params: unknown[] = []): Promise<Array<{ id: string; reason: string }>> {
  return m.pg.withAdmin(async (client) => {
    await client.query('BEGIN');
    try {
      await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenant.tenantId]);
      await client.query(sql, params);
      const { rows } = await client.query<{ bad_id: string; reason: string }>(
        'SELECT bad_id, reason FROM spectra.audit_verify($1)',
        [tenant.tenantId]
      );
      return rows.map((r) => ({ id: String(r.bad_id), reason: r.reason }));
    } finally {
      await client.query('ROLLBACK');
    }
  });
}

async function entryIds(): Promise<string[]> {
  return m.pg.withAdmin(async (client) =>
    (
      await client.query<{ id: string }>('SELECT id FROM spectra.audit_log WHERE tenant_id = $1 ORDER BY id', [
        tenant.tenantId,
      ])
    ).rows.map((r) => r.id)
  );
}

before(async () => {
  await prepareDatabase();
  m = { pg: await import('../src/db/pg'), audit: await import('../src/services/audit') };
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });

  tenant = await createTenant('audit');
  other = await createTenant('audit-other');
  session = await signIn(tenant);

  projectId = `p-${tenant.slug}`;
  const now = new Date().toISOString();
  await m.pg.withTenant(tenant.tenantId, tenant.userId, async () => {
    await m.pg.exec(
      `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, created_at, updated_at)
       VALUES ($1, $2, 'audited app', 'upload', 'folder_bundle', 'node', 'react', $3, $3)`,
      [projectId, tenant.tenantId, now]
    );
  });
});

after(async () => {
  await app?.close();
  if (tenant) await dropTenant(tenant.tenantId);
  if (other) await dropTenant(other.tenantId);
  await closeDatabase();
});

describe('T-P0-AUD-01 every state change is recorded', () => {
  test('signing in, renaming a project and minting a token all leave an entry', async () => {
    const before = await actions(tenant);
    assert.ok(before.includes('auth.login'), 'the sign-in in setup was recorded');

    const renamed = await app.inject({
      method: 'PATCH',
      url: `/projects/${projectId}`,
      headers: { authorization: `Bearer ${session}` },
      payload: { name: 'renamed app' },
    });
    assert.equal(renamed.statusCode, 200, renamed.body);

    const created = await app.inject({
      method: 'POST',
      url: '/auth/tokens',
      headers: { authorization: `Bearer ${session}` },
      payload: { name: 'audited', role: 'developer' },
    });
    assert.equal(created.statusCode, 201, created.body);
    const tokenId = JSON.parse(created.body).id as string;

    const revoked = await app.inject({
      method: 'DELETE',
      url: `/auth/tokens/${tokenId}`,
      headers: { authorization: `Bearer ${session}` },
    });
    assert.equal(revoked.statusCode, 200);

    const after = await actions(tenant);
    for (const action of ['project.updated', 'token.created', 'token.revoked']) {
      assert.ok(after.includes(action), `${action} was recorded`);
    }
  });

  test('an entry carries who, what, when and which resource', async () => {
    const entries = await m.pg.withTenant(tenant.tenantId, tenant.userId, () => m.audit.listAudit(tenant.tenantId, 200));
    const entry = entries.find((e) => e.action === 'project.updated')!;
    assert.ok(entry, 'the rename is in the trail');
    assert.equal(entry.tenantId, tenant.tenantId);
    assert.equal(entry.actorUserId, tenant.userId);
    assert.equal(entry.resourceType, 'project');
    assert.equal(entry.resourceId, projectId);
    assert.equal(entry.actorType, 'user');
    assert.ok(!Number.isNaN(Date.parse(entry.createdAt)), 'the time parses');
    assert.deepEqual(entry.metadata, { name: 'renamed app' });
  });

  test('a failed sign-in writes nothing, and says nothing about the account', async () => {
    const before = (await actions(tenant)).length;
    const res = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: 'wrong-password' },
    });
    assert.equal(res.statusCode, 401);
    assert.equal(JSON.parse(res.body).error, 'Invalid credentials');
    assert.equal((await actions(tenant)).length, before, 'no entry for a refused sign-in');
  });

  test('the trail of one tenant is invisible to another', async () => {
    const mine = await actions(tenant);
    const theirs = await actions(other);
    assert.ok(mine.includes('project.updated') && mine.includes('token.created'));
    for (const action of ['project.updated', 'token.created', 'token.revoked']) {
      assert.ok(!theirs.includes(action), `the other tenant does not see ${action}`);
    }

    const leaked = await m.pg.withTenant(other.tenantId, other.userId, async () =>
      m.pg.q('SELECT id FROM audit_log WHERE tenant_id = $1', [tenant.tenantId])
    );
    assert.equal(leaked.length, 0, 'another tenant sees none of these entries');
  });

  test('an entry cannot be written for another tenant', async () => {
    await assert.rejects(
      () =>
        m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
          m.audit.writeAudit({ tenantId: other.tenantId, action: 'planted.entry', actorUserId: tenant.userId })
        ),
      /row-level security/i
    );
  });
});

describe('T-P0-AUD-02 the chain proves the trail was not edited', () => {
  test('an untouched trail verifies', async () => {
    const result = await m.pg.withTenant(tenant.tenantId, tenant.userId, () => m.audit.verifyAudit(tenant.tenantId));
    assert.deepEqual(result, { ok: true, problems: [] });
  });

  test('each entry carries the hash of the one before it', async () => {
    const rows = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.pg.q<{ id: string; prev_hash: Buffer | null; row_hash: Buffer }>(
        'SELECT id, prev_hash, row_hash FROM audit_log WHERE tenant_id = $1 ORDER BY id',
        [tenant.tenantId]
      )
    );
    assert.ok(rows.length >= 4, 'there are entries to check');
    assert.equal(rows[0].prev_hash, null, 'the first entry starts the chain');
    for (let i = 1; i < rows.length; i++) {
      assert.deepEqual(rows[i].prev_hash, rows[i - 1].row_hash, `entry ${rows[i].id} points at the one before it`);
    }
  });

  test('the application role cannot change or delete an entry', async () => {
    await assert.rejects(
      () =>
        m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
          m.pg.exec('UPDATE audit_log SET action = $1 WHERE tenant_id = $2', ['rewritten', tenant.tenantId])
        ),
      /permission denied/i
    );
    await assert.rejects(
      () =>
        m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
          m.pg.exec('DELETE FROM audit_log WHERE tenant_id = $1', [tenant.tenantId])
        ),
      /permission denied/i
    );
  });

  test('T-P0-AUD-03 editing an entry is detected, and the changed entry is named', async () => {
    const ids = await entryIds();
    const target = ids[1];
    const problems = await verifyAfter('UPDATE spectra.audit_log SET action = $1 WHERE id = $2', ['quietly.changed', target]);
    assert.deepEqual(problems, [{ id: target, reason: 'content changed' }], 'exactly the edited entry is named');

    const untouched = await m.pg.withTenant(tenant.tenantId, tenant.userId, () => m.audit.verifyAudit(tenant.tenantId));
    assert.deepEqual(untouched, { ok: true, problems: [] }, 'the real trail is intact');
  });

  test('T-P0-AUD-03 changing the detail of an entry is detected too', async () => {
    const ids = await entryIds();
    const target = ids[2];
    const problems = await verifyAfter('UPDATE spectra.audit_log SET details = $1::jsonb WHERE id = $2', [
      JSON.stringify({ name: 'something else' }),
      target,
    ]);
    assert.deepEqual(problems, [{ id: target, reason: 'content changed' }]);
  });

  test('T-P0-AUD-04 moving an entry to another tenant is detected', async () => {
    const ids = await entryIds();
    const target = ids[1];
    const problems = await verifyAfter('UPDATE spectra.audit_log SET tenant_id = $1 WHERE id = $2', [
      other.tenantId,
      target,
    ]);
    assert.ok(problems.length > 0, 'the trail no longer adds up once an entry is moved out of it');
  });

  test('T-P0-AUD-05 deleting an entry from the middle is detected at the entry that followed it', async () => {
    const ids = await entryIds();
    assert.ok(ids.length >= 3, 'a middle entry exists');
    const problems = await verifyAfter('DELETE FROM spectra.audit_log WHERE id = $1', [ids[1]]);
    assert.deepEqual(
      problems,
      [{ id: ids[2], reason: 'broken link' }],
      'the gap shows at the entry that followed the missing one'
    );
  });

  test('T-P0-AUD-06 an anchored tip hash refuses when the newest entry is removed', async () => {
    const anchored = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.audit.latestAuditTipHash(tenant.tenantId)
    );
    assert.ok(anchored, 'there is a tip to anchor');
    const ids = await entryIds();
    const tailId = ids.at(-1)!;

    await m.pg.withAdmin(async (client) => {
      await client.query('BEGIN');
      try {
        await client.query('DELETE FROM spectra.audit_log WHERE id = $1', [tailId]);
        const { rows: tipRows } = await client.query<{ row_hash: string }>(
          `SELECT encode(row_hash, 'hex') AS row_hash
             FROM spectra.audit_log
            WHERE tenant_id = $1
            ORDER BY id DESC
            LIMIT 1`,
          [tenant.tenantId]
        );
        const current = tipRows[0]?.row_hash?.toLowerCase() ?? null;
        const { rows: broken } = await client.query('SELECT bad_id, reason FROM spectra.audit_verify($1)', [
          tenant.tenantId,
        ]);
        assert.equal(broken.length, 0, 'the chain alone does not flag tail deletion');

        const refused = m.audit.refuseAnchoredTipMismatch(anchored!, current);
        assert.equal(refused.ok, false);
        if (!refused.ok) assert.equal(refused.reason, 'tail deleted');
      } finally {
        await client.query('ROLLBACK');
      }
    });

    const restored = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.audit.verifyAuditWithAnchor(tenant.tenantId, anchored!)
    );
    assert.equal(restored.ok, true);
    assert.equal(restored.anchorOk, true);
    assert.deepEqual(restored.problems, []);
  });

  test('one tenant cannot break another tenant\'s chain, and chains are checked per tenant', async () => {
    // Interleave writes from both tenants, then verify each on its own.
    for (let i = 0; i < 3; i++) {
      await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
        m.audit.writeAudit({ action: 'test.interleaved', actorUserId: tenant.userId, metadata: { i } })
      );
      await m.pg.withTenant(other.tenantId, other.userId, () =>
        m.audit.writeAudit({ action: 'test.interleaved', actorUserId: other.userId, metadata: { i } })
      );
    }

    const mine = await m.pg.withTenant(tenant.tenantId, tenant.userId, () => m.audit.verifyAudit(tenant.tenantId));
    const theirs = await m.pg.withTenant(other.tenantId, other.userId, () => m.audit.verifyAudit(other.tenantId));
    assert.deepEqual(mine, { ok: true, problems: [] });
    assert.deepEqual(theirs, { ok: true, problems: [] });
  });

  // Until 1 Dec 2026 this passed or failed by timing: an entry's id was drawn before the chain lock,
  // so writers could take ids in one order and links in the other. Three rounds of 24 writers made it
  // fail every time then; one round of 8 failed now and again, in CI and under load.
  test('entries written at the same moment still form one chain', async () => {
    for (let round = 0; round < 3; round++) {
      const writes = Array.from({ length: 24 }, (_, i) =>
        m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
          m.audit.writeAudit({ action: 'test.concurrent', actorUserId: tenant.userId, metadata: { round, i } })
        )
      );
      await Promise.all(writes);

      const result = await m.pg.withTenant(tenant.tenantId, tenant.userId, () => m.audit.verifyAudit(tenant.tenantId));
      assert.deepEqual(result, { ok: true, problems: [] }, `no two entries claimed the same predecessor (round ${round + 1})`);
    }

    const rows = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.pg.q<{ c: string }>('SELECT COUNT(*)::int AS c FROM audit_log WHERE action = $1 AND tenant_id = $2', [
        'test.concurrent',
        tenant.tenantId,
      ])
    );
    assert.equal(Number(rows[0].c), 72, 'every entry was written');
  });
});
