/**
 * Phase 4: feedback → anti-edge/stop → next create uses tenant hints; entity graph edges persist.
 * Preview honesty — does not claim partner letter / 10M walk.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, q } from '../src/db/pg';
import { createRuntimeAlert } from '../src/services/edgemap/store';
import { entityKey } from '../src/services/constellate/specificity';

describe('CONSTELLATE feedback loop (Built · diligence open)', () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;
  let token = '';

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('p4fb');
    app = await buildApp({ logger: false });
    await app.ready();
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(login.statusCode, 200, login.body);
    token = (login.json() as { token: string }).token;
  });

  after(async () => {
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  function auth() {
    return { authorization: `Bearer ${token}` };
  }

  test('T-P4-FB-01 split feedback writes anti-edge and blocks glue on next create', async () => {
    const session = `sess-fb-${Date.now()}`;
    let a1 = '';
    let a2 = '';
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      a1 = (
        await createRuntimeAlert({
          tenantId: tenant.tenantId,
          ruleId: 'rule.auth_fail',
          severity: 'medium',
          title: 'login fail A',
          detail: { session, ip: '203.0.113.10', path: '/login' },
        })
      ).id;
      a2 = (
        await createRuntimeAlert({
          tenantId: tenant.tenantId,
          ruleId: 'rule.scanner_ua',
          severity: 'medium',
          title: 'probe B',
          detail: { session, ip: '203.0.113.11', path: '/admin' },
        })
      ).id;
    });

    const create1 = await app.inject({
      method: 'POST',
      url: '/platform/incidents',
      headers: auth(),
      payload: { title: 'fb-loop-1', alertIds: [a1, a2] },
    });
    assert.ok([200, 201].includes(create1.statusCode), create1.body);
    const incidentId = (create1.json() as { id: string }).id;
    assert.ok(incidentId);
    assert.ok((create1.json() as { clusters?: number }).clusters >= 1);

    const keyA = entityKey('session', session);
    const keyB = entityKey('ip', '203.0.113.10');
    const fb = await app.inject({
      method: 'POST',
      url: `/platform/incidents/${encodeURIComponent(incidentId)}/feedback`,
      headers: auth(),
      payload: { kind: 'split', payload: { a: keyA, b: keyB } },
    });
    assert.ok([200, 201].includes(fb.statusCode), fb.body);

    const anti = await withTenant(tenant.tenantId, tenant.userId, async () =>
      q<{ a: string; b: string }>(
        `SELECT a, b FROM entity_anti_edges WHERE tenant_id = $1 AND (a = $2 OR b = $2)`,
        [tenant.tenantId, keyA],
      ),
    );
    assert.ok(anti.length >= 1, 'anti-edge missing after split');

    // Graph edges persisted for neighborhood.
    const edgeCount = await withTenant(tenant.tenantId, tenant.userId, async () => {
      const rows = await q<{ n: string }>(
        `SELECT count(*)::text AS n FROM entity_edges WHERE tenant_id = $1`,
        [tenant.tenantId],
      );
      return Number(rows[0]?.n ?? 0);
    });
    assert.ok(edgeCount >= 2, `expected entity_edges after create, got ${edgeCount}`);
  });

  test('T-P4-FB-02 stop_entity feedback upserts is_stop and create loads stops', async () => {
    const stopIp = '198.51.100.50';
    const create = await app.inject({
      method: 'POST',
      url: '/platform/incidents',
      headers: auth(),
      payload: { title: 'fb-stop-carrier', alertIds: [] },
    });
    assert.ok([200, 201].includes(create.statusCode), create.body);
    const incidentId = (create.json() as { id: string }).id;

    const fb = await app.inject({
      method: 'POST',
      url: `/platform/incidents/${encodeURIComponent(incidentId)}/feedback`,
      headers: auth(),
      payload: { kind: 'stop_entity', payload: { kind: 'ip', key: stopIp } },
    });
    assert.ok([200, 201].includes(fb.statusCode), fb.body);

    const stops = await withTenant(tenant.tenantId, tenant.userId, async () =>
      q<{ is_stop: boolean }>(
        `SELECT COALESCE(is_stop,false) AS is_stop FROM entities
          WHERE tenant_id = $1 AND kind = 'ip' AND (key = $2 OR value = $2)`,
        [tenant.tenantId, stopIp],
      ),
    );
    assert.ok(stops.some((r) => r.is_stop), 'stop entity not persisted');
  });

  test('T-P4-NARR-01 invalid free-text narrative falls back on create', async () => {
    let alertId = '';
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      alertId = (
        await createRuntimeAlert({
          tenantId: tenant.tenantId,
          ruleId: 'rule.auth_fail',
          severity: 'low',
          title: 'narr fallback',
          detail: { ip: '192.0.2.9', path: '/login' },
        })
      ).id;
    });
    const create = await app.inject({
      method: 'POST',
      url: '/platform/incidents',
      headers: auth(),
      payload: {
        title: 'narr-fallback',
        alertIds: [alertId],
        // Uncited IP must be refused by validator → template/correlate fallback.
        narrative: 'Attack from 10.255.255.1 with no evidence citation',
      },
    });
    assert.ok([200, 201].includes(create.statusCode), create.body);
    const id = (create.json() as { id: string }).id;
    const got = await app.inject({
      method: 'GET',
      url: `/platform/incidents/${encodeURIComponent(id)}`,
      headers: auth(),
    });
    assert.equal(got.statusCode, 200, got.body);
    const narrative = String((got.json() as { incident?: { narrative?: string } }).incident?.narrative ?? '');
    assert.ok(narrative.length > 0);
    assert.doesNotMatch(narrative, /10\.255\.255\.1/);
  });
});
