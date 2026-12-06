import { skipUnderBrowserHarness } from './helpers/inject-api-env.mjs';
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const enabled = !skipUnderBrowserHarness && process.env.SPECTRA_PHASE4_E2E === '1';
const repoRoot = path.resolve(import.meta.dirname, '..');
const apiRoot = path.join(repoRoot, 'apps', 'api');

describe('Phase 4: incidents graph', { skip: !enabled, concurrency: false }, () => {
  let app;
  let tenant;
  let prepareDatabase;
  let createTenant;
  let dropTenant;
  let closeDatabase;
  let withTenant;
  let createRuntimeAlert;

  before(async () => {
    const db = await import(pathToFileURL(path.join(apiRoot, 'test', 'helpers', 'db.ts')).href);
    const build = await import(pathToFileURL(path.join(apiRoot, 'src', 'app.ts')).href);
    const pg = await import(pathToFileURL(path.join(apiRoot, 'src', 'db', 'pg.ts')).href);
    const edgemap = await import(
      pathToFileURL(path.join(apiRoot, 'src', 'services', 'edgemap', 'store.ts')).href
    );
    prepareDatabase = db.prepareDatabase;
    createTenant = db.createTenant;
    dropTenant = db.dropTenant;
    closeDatabase = db.closeDatabase;
    withTenant = pg.withTenant;
    createRuntimeAlert = edgemap.createRuntimeAlert;
    await prepareDatabase();
    tenant = await createTenant('e2e-p4');
    app = await build.buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (app) await app.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (closeDatabase) await closeDatabase();
  });

  test('login → seed alerts → create without narrative → feedback split → built', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(login.statusCode, 200, login.body);
    const token = login.json().token;
    const auth = { authorization: `Bearer ${token}` };

    const session = `e2e-sess-${Date.now()}`;
    let a1;
    let a2;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      a1 = (
        await createRuntimeAlert({
          tenantId: tenant.tenantId,
          ruleId: 'rule.auth_fail',
          severity: 'medium',
          title: 'e2e auth fail',
          detail: { session, ip: '203.0.113.40', path: '/login' },
        })
      ).id;
      a2 = (
        await createRuntimeAlert({
          tenantId: tenant.tenantId,
          ruleId: 'rule.scanner_ua',
          severity: 'medium',
          title: 'e2e probe',
          detail: { session, ip: '203.0.113.41', path: '/admin', ua: 'sqlmap/1.0' },
        })
      ).id;
    });

    const list = await app.inject({ method: 'GET', url: '/platform/incidents', headers: auth });
    assert.equal(list.statusCode, 200, list.body);
    assert.equal(list.json().phaseStatus, 'built');
    assert.ok(list.json().partnerGates?.gates?.every((g) => g.partnerExitClaim === false));

    // Omit narrative so CONSTELLATE / evidence-checked fallback authors it.
    const create = await app.inject({
      method: 'POST',
      url: '/platform/incidents',
      headers: auth,
      payload: {
        title: 'e2e-p4-incident',
        alertIds: [a1, a2],
      },
    });
    assert.ok([200, 201].includes(create.statusCode), create.body);
    const body = create.json();
    const incidentId = body.id;
    assert.ok(incidentId, create.body);
    assert.ok(typeof body.chainScore === 'number', 'chainScore missing');
    assert.ok((body.clusters ?? 0) >= 1, 'expected correlate clusters');

    const got = await app.inject({
      method: 'GET',
      url: `/platform/incidents/${encodeURIComponent(incidentId)}`,
      headers: auth,
    });
    assert.equal(got.statusCode, 200, got.body);
    const incident = got.json().incident;
    assert.ok(String(incident?.narrative ?? '').length > 0, 'narrative empty');
    assert.ok(Array.isArray(got.json().alerts) && got.json().alerts.length >= 2);
    assert.ok(
      (got.json().alerts ?? []).some((a) => String(a.linked_by ?? '').includes(session)),
      'expected linked_by why-grouped with shared session',
    );

    const split = await app.inject({
      method: 'POST',
      url: `/platform/incidents/${encodeURIComponent(incidentId)}/feedback`,
      headers: auth,
      payload: {
        kind: 'split',
        payload: { a: `session:${session}`, b: 'ip:203.0.113.40' },
      },
    });
    assert.ok([200, 201].includes(split.statusCode), split.body);

    const entities = await app.inject({ method: 'GET', url: '/platform/entities', headers: auth });
    assert.equal(entities.statusCode, 200, entities.body);
    assert.equal(entities.json().phaseStatus, 'built');
    const entityRows = entities.json().entities ?? [];
    assert.ok(entityRows.length >= 1, 'entities not persisted');
    const startId = entityRows[0].id;
    const neigh = await app.inject({
      method: 'GET',
      url: `/platform/entities/${encodeURIComponent(startId)}/neighborhood`,
      headers: auth,
    });
    assert.equal(neigh.statusCode, 200, neigh.body);
    assert.ok(Array.isArray(neigh.json().neighborhood));

    const settings = await app.inject({ method: 'GET', url: '/platform/settings', headers: auth });
    assert.equal(settings.statusCode, 200);
    const phases = settings.json().phases ?? [];
    assert.ok(phases.some((p) => p.id === 4 && p.status === 'built'));
  });
});

describe('Phase 4 skipped', { skip: enabled }, () => {
  test('set SPECTRA_PHASE4_E2E=1 after CONSTELLATE scenarios land', () => {
    assert.ok(true);
  });
});
