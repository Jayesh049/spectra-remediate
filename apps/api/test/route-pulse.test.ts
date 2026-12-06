/**
 * T-A5-PULSE style: baselines from stripped telemetry + spike helper.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, exec } from '../src/db/pg';
import { InMemoryTelemetryStore } from '../src/services/traffic/telemetryStore';
import {
  buildPulseBaselines,
  pulseSpike,
  upsertPulseBaselines,
  listPulseBaselines,
} from '../src/services/edgemap/pulse';

describe('ROUTE-PULSE baselines', () => {
  let tenant: TestTenant;
  let projectId = '';

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('pulse');
    projectId = `p-pulse-${randomBytes(3).toString('hex')}`;
    const now = new Date().toISOString();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, original_artifact_key, created_at, updated_at)
         VALUES ($1, $2, 'pulse', 'upload', 'folder_bundle', 'node', 'react', $3, $4, $4)`,
        [projectId, tenant.tenantId, `${tenant.tenantId}/${projectId}/z.zip`, now],
      );
    });
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-A5-PULSE-01 buildPulseBaselines aggregates stripped events', () => {
    const agg = buildPulseBaselines([
      { method: 'GET', path: '/a', status: 200, ts: 1 },
      { method: 'GET', path: '/a', status: 404, ts: 2 },
      { method: 'POST', path: '/a', status: 500, ts: 3 },
    ]);
    assert.equal(agg.get('GET /a')?.requests, 2);
    assert.equal(agg.get('GET /a')?.errors4xx, 1);
    assert.equal(agg.get('POST /a')?.errors5xx, 1);
  });

  test('T-A5-PULSE-02 pulseSpike respects floor and factor', () => {
    assert.equal(pulseSpike({ requests: 10 }, 15), false); // below floor
    assert.equal(pulseSpike({ requests: 10 }, 60), true); // 6× with floor 20
    assert.equal(pulseSpike({ requests: 100 }, 200, { factor: 5, floor: 20 }), false);
  });

  test('T-A5-PULSE-03 upsertPulseBaselines persists to route_pulse_baselines', async () => {
    const store = new InMemoryTelemetryStore();
    for (let i = 0; i < 30; i++) {
      store.insert(tenant.tenantId, [
        { method: 'GET', path: '/api/items', status: 200, ts: Date.now() + i, projectId },
      ]);
    }
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { written } = await upsertPulseBaselines({
        tenantId: tenant.tenantId,
        projectId,
        store,
      });
      assert.ok(written >= 1);
      const rows = await listPulseBaselines(tenant.tenantId, projectId);
      assert.ok(rows.some((r: { route_key: string }) => r.route_key === 'GET /api/items'));
    });
  });

  test('T-A5-PULSE-04 empty telemetry writes zero baselines', async () => {
    const store = new InMemoryTelemetryStore();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { written } = await upsertPulseBaselines({
        tenantId: tenant.tenantId,
        projectId: `${projectId}-empty`,
        store,
      });
      assert.equal(written, 0);
    });
  });

  test('T-A5-PULSE-05 spike never fires below absolute floor', () => {
    assert.equal(pulseSpike({ requests: 1000 }, 19, { factor: 1.01, floor: 20 }), false);
  });

  test('T-A5-PULSE-06 path keys are method-scoped', () => {
    const agg = buildPulseBaselines([
      { method: 'get', path: '/x', status: 200, ts: 1 },
      { method: 'GET', path: '/x', status: 200, ts: 2 },
      { method: 'POST', path: '/x', status: 200, ts: 3 },
    ]);
    assert.equal(agg.get('GET /x')?.requests, 2);
    assert.equal(agg.get('POST /x')?.requests, 1);
  });

  test('T-A5-PULSE-07 spike fires at factor×baseline above floor', () => {
    assert.equal(pulseSpike({ requests: 10 }, 50, { factor: 5, floor: 20 }), true);
    assert.equal(pulseSpike({ requests: 10 }, 49, { factor: 5, floor: 20 }), false);
  });

  test('T-A5-PULSE-08 4xx/5xx counted separately from requests', () => {
    const agg = buildPulseBaselines([
      { method: 'GET', path: '/a', status: 200, ts: 1 },
      { method: 'GET', path: '/a', status: 404, ts: 2 },
      { method: 'GET', path: '/a', status: 500, ts: 3 },
    ]);
    const row = agg.get('GET /a');
    assert.equal(row?.requests, 3);
    assert.equal(row?.errors4xx, 1);
    assert.equal(row?.errors5xx, 1);
  });

  test('T-A5-PULSE-09 bodies never appear on StrippedTelemetryEvent aggregates', () => {
    const events = [
      { method: 'POST', path: '/login', status: 200, ts: 1 },
    ] as const;
    for (const e of events) {
      assert.ok(!('body' in e));
      assert.ok(!('headers' in e));
      assert.ok(!('authorization' in e));
    }
    assert.ok(buildPulseBaselines(events).has('POST /login'));
  });

  test('T-A5-PULSE-10 zero baseline still spikes when current ≥ floor×factor', () => {
    assert.equal(pulseSpike({ requests: 0 }, 100, { factor: 5, floor: 20 }), true);
  });
});
