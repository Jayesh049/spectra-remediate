import { skipUnderBrowserHarness } from './helpers/inject-api-env.mjs';
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const enabled = !skipUnderBrowserHarness && process.env.SPECTRA_PHASE6_E2E === '1';
const repoRoot = path.resolve(import.meta.dirname, '..');
const apiRoot = path.join(repoRoot, 'apps', 'api');

describe('Phase 6: response schema + dry-run + kill', { skip: !enabled, concurrency: false }, () => {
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
    tenant = await createTenant('e2e-p6');
    app = await build.buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (app) await app.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (closeDatabase) await closeDatabase();
  });

  test('schema + kill + partnerGates + ledger export + preview honesty', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    const token = login.json().token;
    const auth = { authorization: `Bearer ${token}` };

    const bad = await app.inject({
      method: 'POST',
      url: '/platform/response/playbooks',
      headers: auth,
      payload: {
        name: 'bad-block',
        body: { steps: [{ action: 'block_ip', target: '1.2.3.4' }] },
      },
    });
    assert.equal(bad.statusCode, 400, bad.body);

    const ok = await app.inject({
      method: 'POST',
      url: '/platform/response/playbooks',
      headers: auth,
      payload: {
        name: 'good-block',
        body: {
          steps: [{ adapter: 'fake_waf', action: 'block_ip', target: '203.0.113.60', ttlSeconds: 600 }],
        },
      },
    });
    assert.equal(ok.statusCode, 200, ok.body);
    const playbookId = ok.json().id;

    const dry = await app.inject({
      method: 'POST',
      url: '/platform/response/executions',
      headers: auth,
      payload: { playbookId, mode: 'dry_run' },
    });
    assert.equal(dry.statusCode, 200, dry.body);
    const planId = dry.json().id ?? dry.json().executionId ?? playbookId;

    await app.inject({
      method: 'PUT',
      url: '/platform/response/kill-switch',
      headers: auth,
      payload: { enabled: true },
    });
    const live = await app.inject({
      method: 'POST',
      url: '/platform/response/executions',
      headers: auth,
      payload: { playbookId, mode: 'live' },
    });
    assert.equal(live.statusCode, 400, live.body);

    await app.inject({
      method: 'PUT',
      url: '/platform/response/kill-switch',
      headers: auth,
      payload: { enabled: false },
    });

    const gameDay = await app.inject({ method: 'GET', url: '/platform/response/game-day', headers: auth });
    assert.equal(gameDay.statusCode, 200, gameDay.body);
    const gd = gameDay.json();
    assert.equal(gd.phaseStatus, 'built');
    assert.equal(typeof gd.summary?.unapprovedApplies, 'number');
    assert.equal(gd.partnerGates?.id, 'T-P6-PARTNER-STUB');
    assert.equal(gd.partnerGates?.phaseStatus, 'built');
    assert.ok((gd.partnerGates?.gates ?? []).some((g) => g.id === 'T-P6-DR-01'));
    assert.ok((gd.partnerGates?.gates ?? []).some((g) => g.id === 'T-P6-GD-01'));
    assert.ok((gd.partnerGates?.gates ?? []).every((g) => g.partnerExitClaim === false));

    // Apply-shaped game-day POST without rollbackOk must not fabricate rollback success.
    const gdPost = await app.inject({
      method: 'POST',
      url: '/platform/response/game-day',
      headers: auth,
      payload: { scenarioId: 'e2e-apply-shaped', mode: 'dry_run', unapprovedApplies: 0 },
    });
    assert.equal(gdPost.statusCode, 200, gdPost.body);
    assert.equal(gdPost.json().entry?.rollbackOk, false);

    const vote = await app.inject({
      method: 'POST',
      url: '/platform/response/dry-run-ledger',
      headers: auth,
      payload: { planId: String(planId), vote: 'agree', reason: 'e2e preview honesty' },
    });
    assert.equal(vote.statusCode, 200, vote.body);
    assert.equal(vote.json().summary?.partnerExitClaim, false);

    const expJson = await app.inject({
      method: 'GET',
      url: '/platform/response/dry-run-ledger/export',
      headers: auth,
    });
    assert.equal(expJson.statusCode, 200, expJson.body);
    assert.equal(expJson.json().partnerExitClaim, false);

    const expCsv = await app.inject({
      method: 'GET',
      url: '/platform/response/dry-run-ledger/export?format=csv',
      headers: auth,
    });
    assert.equal(expCsv.statusCode, 200, expCsv.body);
    assert.match(String(expCsv.body), /planId,vote|id,planId/);

    const pages = await app.inject({ method: 'GET', url: '/platform/response/pages', headers: auth });
    assert.equal(pages.statusCode, 200, pages.body);
    assert.ok(Array.isArray(pages.json().pages));

    const settings = await app.inject({ method: 'GET', url: '/platform/settings', headers: auth });
    assert.equal(settings.statusCode, 200);
    assert.ok((settings.json().phases ?? []).some((p) => p.id === 6 && p.status === 'built'));
  });
});

describe('Phase 6 skipped', { skip: enabled }, () => {
  test('set SPECTRA_PHASE6_E2E=1 to exercise response schema/kill walk', () => {
    assert.ok(true);
  });
});
