import { skipUnderBrowserHarness } from './helpers/inject-api-env.mjs';
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const enabled = !skipUnderBrowserHarness && process.env.SPECTRA_PHASE3_E2E === '1';
const repoRoot = path.resolve(import.meta.dirname, '..');
const apiRoot = path.join(repoRoot, 'apps', 'api');

describe('Phase 3: telemetry privacy + pulse', { skip: !enabled, concurrency: false }, () => {
  let app;
  let tenant;
  let prepareDatabase;
  let createTenant;
  let dropTenant;
  let closeDatabase;

  before(async () => {
    const db = await import(pathToFileURL(path.join(apiRoot, 'test', 'helpers', 'db.ts')).href);
    const build = await import(pathToFileURL(path.join(apiRoot, 'src', 'app.ts')).href);
    prepareDatabase = db.prepareDatabase;
    createTenant = db.createTenant;
    dropTenant = db.dropTenant;
    closeDatabase = db.closeDatabase;
    await prepareDatabase();
    tenant = await createTenant('e2e-p3');
    app = await build.buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (app) await app.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (closeDatabase) await closeDatabase();
  });

  test('edgemap + ingest key + pulse settings reachable', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    const token = login.json().token;
    const auth = { authorization: `Bearer ${token}` };

    const edgemap = await app.inject({ method: 'GET', url: '/platform/edgemap', headers: auth });
    assert.ok([200, 404].includes(edgemap.statusCode), edgemap.body);

    const key = await app.inject({
      method: 'POST',
      url: '/platform/ingest-keys',
      headers: auth,
      payload: { label: 'e2e-p3' },
    });
    assert.equal(key.statusCode, 200, key.body);
    assert.ok(String(key.json().rawKey ?? '').startsWith('sk_ingest_'));

    const settings = await app.inject({ method: 'GET', url: '/platform/settings', headers: auth });
    assert.equal(settings.statusCode, 200);
    const phases = settings.json().phases ?? [];
    assert.ok(phases.some((p) => p.id === 3 && p.status === 'built'));
  });
});

describe('Phase 3 skipped', { skip: enabled }, () => {
  test('set SPECTRA_PHASE3_E2E=1 to exercise runtime surfaces', () => {
    assert.ok(true);
  });
});
