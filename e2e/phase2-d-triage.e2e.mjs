import { skipUnderBrowserHarness } from './helpers/inject-api-env.mjs';
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { seedPhase2DFinding } from './helpers/phase2d-seed.mjs';

const enabled =
  !skipUnderBrowserHarness &&
  (process.env.SPECTRA_PHASE2D_E2E === '1' || process.env.SPECTRA_TRIAGE_E2E === '1');
const repoRoot = path.resolve(import.meta.dirname, '..');
const apiRoot = path.join(repoRoot, 'apps', 'api');

describe('Phase 2D: triage assistant (inject API)', { skip: !enabled, concurrency: false }, () => {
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
    tenant = await createTenant('e2e-p2d-tri');
    ({ findingId } = await seedPhase2DFinding(tenant, apiRoot));
    app = await build.buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (app) await app.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (closeDatabase) await closeDatabase();
  });

  test('advice-only triage POST stores suggestion; GET returns verdict', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    const auth = { authorization: `Bearer ${login.json().token}` };

    const post = await app.inject({
      method: 'POST',
      url: `/security/findings/${findingId}/triage`,
      headers: auth,
    });
    assert.equal(post.statusCode, 201, post.body);
    const suggestion = post.json().suggestion;
    assert.ok(suggestion?.id);
    assert.ok(['likely_true_positive', 'likely_false_positive', 'needs_human'].includes(suggestion.verdict));

    const get = await app.inject({
      method: 'GET',
      url: `/security/findings/${findingId}/triage`,
      headers: auth,
    });
    assert.equal(get.statusCode, 200);
    assert.equal(get.json().suggestion?.id, suggestion.id);

    const detail = await app.inject({
      method: 'GET',
      url: `/security/findings/${findingId}`,
      headers: auth,
    });
    assert.equal(detail.statusCode, 200);
    assert.equal(detail.json().finding?.id, findingId);
    assert.equal(detail.json().finding?.status, 'open');
  });
});

describe('Phase 2D: triage skipped', { skip: enabled }, () => {
  test('set SPECTRA_PHASE2D_E2E=1 (or SPECTRA_TRIAGE_E2E=1) to exercise triage routes', () => {
    assert.ok(true);
  });
});