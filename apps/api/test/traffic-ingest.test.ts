/**
 * Phase 3 Bar B: HTTP telemetry ingest — privacy strip, auth, TelemetryStore (not Postgres).
 */
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { after, before, describe, test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import {
  InMemoryTelemetryStore,
  getTelemetryStore,
  setTelemetryStore,
} from '../src/services/traffic/telemetryStore';
import {
  normalizePathTemplate,
  stripEvent,
  isSecretQueryParam,
} from '../src/services/traffic/ingest';

describe('Phase 3 traffic ingest', () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;
  let token = '';
  let store: InMemoryTelemetryStore;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('ingest');
    store = new InMemoryTelemetryStore();
    setTelemetryStore(store);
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
    setTelemetryStore(null);
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('normalizePathTemplate maps numeric ids to :id', () => {
    assert.equal(normalizePathTemplate('/users/123/orders/456'), '/users/:id/orders/:id');
    assert.equal(normalizePathTemplate('/users/123?token=secret'), '/users/:id');
  });

  test('stripEvent drops body, Authorization, Cookie — keeps method/path/status/ua/ip/ts', () => {
    const stripped = stripEvent({
      method: 'POST',
      path: '/api/users/42',
      status: 201,
      ua: 'curl/8.0',
      ip: '203.0.113.9',
      headers: {
        Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig',
        Cookie: 'session=abc123',
        'User-Agent': 'should-not-win-over-ua',
      },
      body: '{"password":"hunter2","ssn":"123-45-6789"}',
      query: { token: 'fixture_secret_token', page: '1' },
    });
    assert.ok(stripped);
    assert.equal(stripped!.method, 'POST');
    assert.equal(stripped!.path, '/api/users/:id');
    assert.equal(stripped!.status, 201);
    assert.equal(stripped!.ua, 'curl/8.0');
    assert.equal(stripped!.ip, '203.0.113.9');
    const json = JSON.stringify(stripped);
    assert.ok(!/Authorization/i.test(json));
    assert.ok(!/Cookie/i.test(json));
    assert.ok(!/Bearer/i.test(json));
    assert.ok(!/hunter2/.test(json));
    assert.ok(!/password/.test(json));
    assert.ok(!/"body"/i.test(json));
    assert.ok(isSecretQueryParam('token', 'fixture_secret_token'));
  });

  test('T-P3-PRV-01: body/Authorization never stored; auth 401; summary shows accepted', async () => {
    store.clear();

    const bad = await app.inject({
      method: 'POST',
      url: '/ingest/v1/events',
      headers: { authorization: 'Bearer sk_ingest_not_a_real_key' },
      payload: {
        events: [{ method: 'GET', path: '/health', status: 200 }],
      },
    });
    assert.equal(bad.statusCode, 401, bad.body);

    const missing = await app.inject({
      method: 'POST',
      url: '/ingest/v1/events',
      payload: { events: [{ method: 'GET', path: '/health', status: 200 }] },
    });
    assert.equal(missing.statusCode, 401, missing.body);

    const minted = await app.inject({
      method: 'POST',
      url: '/platform/ingest-keys',
      headers: { authorization: `Bearer ${token}` },
      payload: { label: 't-p3-prv-01' },
    });
    assert.equal(minted.statusCode, 200, minted.body);
    const rawKey = (minted.json() as { rawKey: string }).rawKey;
    assert.ok(rawKey.startsWith('sk_ingest_'));

    const projectId = `p-ingest-${randomBytes(4).toString('hex')}`;
    const ingest = await app.inject({
      method: 'POST',
      url: '/ingest/v1/events',
      headers: {
        authorization: `Bearer ${rawKey}`,
        'content-type': 'application/json',
      },
      payload: {
        projectId,
        events: [
          {
            method: 'POST',
            path: '/checkout/99',
            status: 200,
            ua: 'spectra-agent/1',
            ip: '198.51.100.7',
            headers: {
              Authorization: 'Bearer super-secret-jwt',
              Cookie: 'sid=raw-session-value',
            },
            body: '{"card":"4111111111111111","cvv":"123"}',
          },
          {
            method: 'GET',
            path: '/users/7',
            status: 404,
            ua: 'spectra-agent/1',
            ip: '198.51.100.7',
          },
        ],
      },
    });
    assert.equal(ingest.statusCode, 200, ingest.body);
    const body = ingest.json() as {
      accepted: number;
      stripped: Array<Record<string, unknown>>;
      alertsRaised: number;
    };
    assert.equal(body.accepted, 2);
    assert.equal(body.stripped.length, 2);
    assert.equal(body.stripped[0].path, '/checkout/:id');
    assert.equal(body.stripped[1].path, '/users/:id');

    const echoed = JSON.stringify(body.stripped);
    assert.ok(!/Authorization/i.test(echoed), 'Authorization must not appear in stripped events');
    assert.ok(!/Cookie/i.test(echoed), 'Cookie must not appear in stripped events');
    assert.ok(!/super-secret-jwt/.test(echoed));
    assert.ok(!/4111111111111111/.test(echoed));
    assert.ok(!/"body"/i.test(echoed));
    assert.ok(!/card/.test(echoed));

    // Store must only hold stripped shapes.
    const stored = getTelemetryStore().summary(tenant.tenantId, projectId);
    assert.equal(stored.accepted, 2);
    assert.ok(stored.probedPaths.includes('/checkout/:id'));
    assert.ok(stored.probedPaths.includes('/users/:id'));
    const storedJson = JSON.stringify(stored.recent);
    assert.ok(!/Authorization/i.test(storedJson));
    assert.ok(!/4111111111111111/.test(storedJson));
    assert.ok(!/"body"/i.test(storedJson));

    const summary = await app.inject({
      method: 'GET',
      url: `/platform/traffic/summary?projectId=${encodeURIComponent(projectId)}`,
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(summary.statusCode, 200, summary.body);
    const sum = summary.json() as { accepted: number; probedPaths: string[]; recent: unknown[] };
    assert.equal(sum.accepted, 2);
    assert.ok(sum.probedPaths.includes('/checkout/:id'));
    assert.ok(sum.recent.length >= 1);
    assert.ok(!/Authorization/i.test(JSON.stringify(sum)));

    // X-Ingest-Key header also works.
    const viaHeader = await app.inject({
      method: 'POST',
      url: '/ingest/v1/events',
      headers: { 'x-ingest-key': rawKey },
      payload: {
        projectId,
        events: [{ method: 'GET', path: '/health', status: 200, ua: 'ping' }],
      },
    });
    assert.equal(viaHeader.statusCode, 200, viaHeader.body);
    assert.equal((viaHeader.json() as { accepted: number }).accepted, 1);

    // Gzip Content-Encoding under ingest_limits caps.
    const gzPayload = zlib.gzipSync(
      Buffer.from(
        JSON.stringify({
          projectId,
          events: [{ method: 'GET', path: '/gzip-ok', status: 200, ua: 'gz' }],
        }),
      ),
    );
    const gzOk = await app.inject({
      method: 'POST',
      url: '/ingest/v1/events',
      headers: {
        'x-ingest-key': rawKey,
        'content-type': 'application/json',
        'content-encoding': 'gzip',
      },
      payload: gzPayload,
    });
    assert.equal(gzOk.statusCode, 200, gzOk.body);
    assert.equal((gzOk.json() as { accepted: number }).accepted, 1);
  });
});
