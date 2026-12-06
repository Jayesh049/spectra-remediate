/**
 * Phase 2D inject API walk (no Chrome). SPECTRA_PHASE2D_E2E=1 or SPECTRA_PHASE2D_INJECT=1.
 */
import { skipUnderBrowserHarness } from './helpers/inject-api-env.mjs';
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const enabled =
  !skipUnderBrowserHarness &&
  (process.env.SPECTRA_PHASE2D_E2E === '1' || process.env.SPECTRA_PHASE2D_INJECT === '1');
const repoRoot = path.resolve(import.meta.dirname, '..');
const apiRoot = path.join(repoRoot, 'apps', 'api');

describe('Phase 2D: inject ops/billing/settings', { skip: !enabled, concurrency: false }, () => {
  let app;
  let tenant;
  let dropTenant;
  let closeDatabase;

  before(async () => {
    const db = await import(pathToFileURL(path.join(apiRoot, 'test', 'helpers', 'db.ts')).href);
    const build = await import(pathToFileURL(path.join(apiRoot, 'src', 'app.ts')).href);
    dropTenant = db.dropTenant;
    closeDatabase = db.closeDatabase;
    await db.prepareDatabase();
    tenant = await db.createTenant('e2e-p2d');
    app = await build.buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (app) await app.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (closeDatabase) await closeDatabase();
  });

  test('settings + billing + ownership surfaces reachable', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(login.statusCode, 200, login.body);
    const token = login.json().token;
    const auth = { authorization: `Bearer ${token}` };

    const settings = await app.inject({ method: 'GET', url: '/platform/settings', headers: auth });
    assert.equal(settings.statusCode, 200, settings.body);
    const phases = settings.json().phases ?? [];
    assert.ok(phases.some((p) => p.id === 2 && p.status === 'built'));

    const billing = await app.inject({ method: 'GET', url: '/platform/billing', headers: auth });
    assert.ok([200, 404].includes(billing.statusCode), billing.body);

    const sla = await app.inject({ method: 'GET', url: '/platform/sla', headers: auth });
    assert.equal(sla.statusCode, 200, sla.body);

    const aiPolicy = await app.inject({
      method: 'GET',
      url: '/platform/ai-policy',
      headers: auth,
    });
    assert.equal(aiPolicy.statusCode, 200, aiPolicy.body);
  });
});

describe('Phase 2D inject skipped', { skip: enabled }, () => {
  test('set SPECTRA_PHASE2D_INJECT=1 for inject walk', () => {
    assert.ok(true);
  });
});
