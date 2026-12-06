/**
 * CONSTELLATE store/API proofs: linked_by, split→anti-edge, reopen, PG walk.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { randomBytes, randomUUID } from 'node:crypto';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, exec, q1 } from '../src/db/pg';
import { createRuntimeAlert } from '../src/services/edgemap/store';
import {
  attachAlertToBestIncident,
  createIncidentFromAlerts,
  listAntiEdges,
  loadConstellateAlerts,
  updateIncidentStatus,
  upsertEntity,
  addEdge,
  walkEntityNeighborhood,
} from '../src/services/constellate/store';
import { shouldReopenClosedIncident, loadConstellateConfig } from '../src/services/constellate/config';
import { ENTITY_GRAPH_WALK_SQL } from '../src/services/constellate/walkSql';

describe('CONSTELLATE store / reopen / anti-edge', () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;
  let token = '';

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('const-store');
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

  test('T-A6-CONST-04c/d reopen horizon pure decision', () => {
    const horizon = loadConstellateConfig().reopenHorizonS;
    assert.ok(horizon >= 86_400);
    const now = Date.now();
    assert.equal(shouldReopenClosedIncident(now - 3_600_000, now, horizon), true);
    assert.equal(shouldReopenClosedIncident(now - (horizon + 10) * 1000, now, horizon), false);
  });

  test('create writes linked_by why-grouped for shared session', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const a1 = await createRuntimeAlert({
        tenantId: tenant.tenantId,
        ruleId: 'rule.scanner_ua',
        severity: 'medium',
        title: 'scan',
        detail: { ip: '203.0.113.10', session: 'sess-shared', path: '/login' },
      });
      const a2 = await createRuntimeAlert({
        tenantId: tenant.tenantId,
        ruleId: 'rule.auth_fail',
        severity: 'high',
        title: 'auth',
        detail: { ip: '203.0.113.11', session: 'sess-shared', path: '/login' },
      });
      const alerts = await loadConstellateAlerts(tenant.tenantId, [a1.id, a2.id]);
      assert.ok(alerts.every((a) => a.entities.some((e) => e.kind === 'session')));
      const created = await createIncidentFromAlerts({
        tenantId: tenant.tenantId,
        title: 'linked-by proof',
        alerts,
      });
      const row = await q1<{ linked_by: string | null }>(
        `SELECT linked_by FROM incident_alerts WHERE tenant_id = $1 AND incident_id = $2 LIMIT 1`,
        [tenant.tenantId, created.id],
      );
      assert.ok(row?.linked_by, 'expected linked_by');
      assert.match(String(row!.linked_by), /sess-shared/);
    });
  });

  test('T-A6-CONST-split-store POST split writes entity_anti_edges', async () => {
    const incident = await app.inject({
      method: 'POST',
      url: '/platform/incidents',
      headers: auth(),
      payload: { title: 'split-proof', alertIds: [] },
    });
    assert.equal(incident.statusCode, 200, incident.body);
    const incidentId = (incident.json() as { id: string }).id;

    const fb = await app.inject({
      method: 'POST',
      url: `/platform/incidents/${incidentId}/feedback`,
      headers: auth(),
      payload: { kind: 'split', payload: { a: 'ip:1.1.1.1', b: 'ip:2.2.2.2' } },
    });
    assert.equal(fb.statusCode, 200, fb.body);

    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const edges = await listAntiEdges(tenant.tenantId);
      assert.ok(edges.some((e) => e.a === 'ip:1.1.1.1' && e.b === 'ip:2.2.2.2'));
    });
  });

  test('T-A6-CONST-04c attach reopens closed incident within horizon', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const a1 = await createRuntimeAlert({
        tenantId: tenant.tenantId,
        ruleId: 'rule.scanner_ua',
        severity: 'medium',
        title: 'seed',
        detail: { session: 'reopen-sess', path: '/a' },
      });
      const alerts = await loadConstellateAlerts(tenant.tenantId, [a1.id]);
      const created = await createIncidentFromAlerts({
        tenantId: tenant.tenantId,
        title: 'reopen seed',
        alerts,
      });
      await updateIncidentStatus({
        tenantId: tenant.tenantId,
        id: created.id,
        status: 'closed',
      });

      const a2 = await createRuntimeAlert({
        tenantId: tenant.tenantId,
        ruleId: 'rule.auth_fail',
        severity: 'high',
        title: 'late',
        detail: { session: 'reopen-sess', path: '/b' },
      });
      const late = (await loadConstellateAlerts(tenant.tenantId, [a2.id]))[0];
      const result = await attachAlertToBestIncident({
        tenantId: tenant.tenantId,
        alert: late,
      });
      assert.equal(result.incidentId, created.id);
      assert.equal(result.reopened, true);
      const inc = await q1<{ status: string }>(
        `SELECT status FROM incidents WHERE tenant_id = $1 AND id = $2`,
        [tenant.tenantId, created.id],
      );
      assert.equal(inc?.status, 'open');
    });
  });

  test('T-P4-GR SQL walk CTE depth/stop (WP-4.2)', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const a = await upsertEntity({ tenantId: tenant.tenantId, kind: 'ip', key: `a-${randomBytes(2).toString('hex')}` });
      const b = await upsertEntity({ tenantId: tenant.tenantId, kind: 'ip', key: `b-${randomBytes(2).toString('hex')}` });
      const c = await upsertEntity({ tenantId: tenant.tenantId, kind: 'ip', key: `c-${randomBytes(2).toString('hex')}` });
      const nat = await upsertEntity({
        tenantId: tenant.tenantId,
        kind: 'ip',
        key: `nat-${randomBytes(2).toString('hex')}`,
        stop: true,
      });
      const z = await upsertEntity({ tenantId: tenant.tenantId, kind: 'ip', key: `z-${randomBytes(2).toString('hex')}` });
      for (const [src, dst] of [
        [a, b],
        [b, a],
        [b, c],
        [c, b],
        [a, nat],
        [nat, a],
        [nat, z],
        [z, nat],
      ] as const) {
        await addEdge({ tenantId: tenant.tenantId, src, dst, weight: 1 });
      }

      assert.match(ENTITY_GRAPH_WALK_SQL, /WITH RECURSIVE walk/);
      const hits = await walkEntityNeighborhood({
        tenantId: tenant.tenantId,
        startEntityId: a,
        maxDepth: 2,
        fanout: 10,
        preferSql: true,
      });
      const map = Object.fromEntries(hits.map((h) => [h.entityId, h.depth]));
      assert.equal(map[a], 0);
      assert.equal(map[b], 1);
      assert.ok(map[z] == null, 'stop entity must not be crossed');
    });
  });

  test('POST /platform/incidents/attach route', async () => {
    const alertId = randomUUID();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `INSERT INTO runtime_alerts
           (id, tenant_id, project_id, endpoint_id, rule_id, severity, title, detail, suppressed, created_at)
         VALUES ($1,$2,NULL,NULL,'rule.scanner_ua','low','attach-route',$3::jsonb,false,$4)`,
        [alertId, tenant.tenantId, JSON.stringify({ session: 'attach-route-s' }), new Date().toISOString()],
      );
      await exec(
        `INSERT INTO alert_entities (id, tenant_id, alert_id, kind, value) VALUES ($1,$2,$3,'session','attach-route-s')`,
        [randomUUID(), tenant.tenantId, alertId],
      );
    });
    const res = await app.inject({
      method: 'POST',
      url: '/platform/incidents/attach',
      headers: auth(),
      payload: { alertId, titleIfNew: 'attach-route-incident' },
    });
    assert.equal(res.statusCode, 200, res.body);
    assert.ok((res.json() as { incidentId: string }).incidentId);
  });
});
