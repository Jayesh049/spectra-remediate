import { skipUnderBrowserHarness } from './helpers/inject-api-env.mjs';
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { seedPhase2DFinding } from './helpers/phase2d-seed.mjs';

const enabled =
  !skipUnderBrowserHarness &&
  (process.env.SPECTRA_PHASE2D_E2E === '1' || process.env.SPECTRA_OPS_BILLING_E2E === '1');
const repoRoot = path.resolve(import.meta.dirname, '..');
const apiRoot = path.join(repoRoot, 'apps', 'api');

describe('Phase 2D: ops and billing (inject API)', { skip: !enabled, concurrency: false }, () => {
  let app;
  let tenant;
  let findingId;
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
    tenant = await createTenant('e2e-p2d-ops');
    ({ findingId } = await seedPhase2DFinding(tenant, apiRoot));
    app = await build.buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (app) await app.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (closeDatabase) await closeDatabase();
  });

  test('SLA policy + sweep + ownership assign + billing account', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    const auth = { authorization: `Bearer ${login.json().token}` };

    const slaPut = await app.inject({
      method: 'PUT',
      url: '/platform/sla',
      headers: auth,
      payload: { actDays: 7, attendDays: 30 },
    });
    assert.equal(slaPut.statusCode, 200);

    const own = await app.inject({
      method: 'PUT',
      url: `/platform/ownership/${findingId}`,
      headers: auth,
      payload: { ownerHandle: '@sec-oncall', source: 'manual' },
    });
    assert.equal(own.statusCode, 200, own.body);

    const got = await app.inject({
      method: 'GET',
      url: `/platform/ownership/${findingId}`,
      headers: auth,
    });
    assert.equal(got.statusCode, 200);
    assert.equal(got.json().ownership?.owner_handle, '@sec-oncall');

    const sweep = await app.inject({
      method: 'POST',
      url: '/platform/sla/sweep',
      headers: auth,
    });
    assert.equal(sweep.statusCode, 200);
    assert.ok(typeof sweep.json().sweep?.checked === 'number');

    const billing = await app.inject({ method: 'GET', url: '/platform/billing', headers: auth });
    assert.equal(billing.statusCode, 200);
    assert.ok(billing.json().account?.plan);

    const settings = await app.inject({ method: 'GET', url: '/platform/settings', headers: auth });
    assert.equal(settings.statusCode, 200);
    const phases = settings.json().phases ?? [];
    assert.ok(phases.some((p) => p.id === 2 && p.status === 'built'));
  });
});

describe('Phase 2D: ops/billing skipped', { skip: enabled }, () => {
  test('set SPECTRA_PHASE2D_E2E=1 (or SPECTRA_OPS_BILLING_E2E=1) to exercise SLA/ownership/billing', () => {
    assert.ok(true);
  });
});