import { skipUnderBrowserHarness } from './helpers/inject-api-env.mjs';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { after, before, describe, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const enabled = !skipUnderBrowserHarness && process.env.SPECTRA_PHASE8_E2E === '1';
const repoRoot = path.resolve(import.meta.dirname, '..');
const apiRoot = path.join(repoRoot, 'apps', 'api');

describe('Phase 8: exit readiness', { skip: !enabled, concurrency: false }, () => {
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
    tenant = await createTenant('e2e-p8');
    app = await build.buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (app) await app.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (closeDatabase) await closeDatabase();
  });

  test('GET /platform/exit: isolation ok, finance probe ok, no MRR in body', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(login.statusCode, 200);
    const token = login.json().token;

    const exit = await app.inject({
      method: 'GET',
      url: '/platform/exit',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(exit.statusCode, 200, exit.body);
    const body = exit.json();
    assert.equal(body.isolation.ok, true);
    assert.equal(body.financeAccess.ok, true);
    assert.equal(body.phaseStatus, 'built');
    assert.ok(body.diligenceHooks?.length >= 1);

    const raw = JSON.stringify(body);
    // Refuse finance *fields* / keys — honesty notes may mention MRR/ARR by name.
    assert.ok(!/"mrr_minor"\s*:/i.test(raw));
    assert.ok(!/"arr"\s*:/i.test(raw));
    assert.ok(!/"arr_minor"\s*:/i.test(raw));
    assert.ok(!/"mrr"\s*:/i.test(raw));
    const planned = (body.checklist ?? []).filter((c) => c.owner === 'founder');
    assert.ok(planned.length >= 2);
    assert.ok(planned.every((c) => c.status === 'planned'));
    assert.equal(body.mockDiligence?.status, 'planned');
    assert.ok(Array.isArray(body.mockDiligence?.checks));
    assert.ok(body.mockDiligence.checks.every((c) => c.status === 'planned'));
    assert.equal(body.mockDiligence?.gameDayMirror?.source, 'eng-game-day-log');
    assert.equal(typeof body.mockDiligence?.gameDayMirror?.exercises, 'number');
    assert.match(body.mockDiligence?.gameDayMirror?.note ?? '', /partner/i);

    assert.equal(body.partnerGates?.id, 'T-P8-PARTNER-STUB');
    assert.equal(body.partnerGates?.phaseStatus, 'built');
    assert.ok(body.partnerGates?.gates?.every((g) => g.partnerExitClaim === false));
    assert.ok(body.partnerGates?.gates?.every((g) => g.status === 'waived'));
    for (const gateId of ['T-P8-DIL-PACK', 'T-P8-KEY-02', 'T-P8-GD-LETTER', 'T-P8-BOOKS-LIVE']) {
      assert.ok(body.partnerGates?.gates?.some((g) => g.id === gateId), gateId);
    }

    const gatesRes = await app.inject({
      method: 'GET',
      url: '/platform/phase-gates',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(gatesRes.statusCode, 200, gatesRes.body);
    const gatesBody = gatesRes.json();
    const stub8 = gatesBody.partnerGateStubs?.['8'] ?? gatesBody.partnerGateStubs?.[8];
    assert.equal(stub8?.id, 'T-P8-PARTNER-STUB');
    assert.equal(stub8?.phaseStatus, 'built');
    assert.ok(stub8?.gates?.every((g) => g.partnerExitClaim === false));

    assert.ok(body.gameDay && typeof body.gameDay === 'object');
    assert.equal(typeof body.gameDay.exercises, 'number');
    assert.equal(typeof body.gameDay.unapprovedApplies, 'number');
    assert.equal(typeof body.gameDay.pass, 'boolean');
    const gameDayJson = JSON.stringify(body.gameDay);
    assert.ok(!/"mrr_minor"\s*:/i.test(gameDayJson));
    assert.ok(!/"arr_minor"\s*:/i.test(gameDayJson));
  });

  test('diligence CLI hook exits 0 when probes pass', () => {
    const script = path.join(repoRoot, 'scripts', 'exit_isolation_probe.mjs');
    const r = spawnSync('node', [script], {
      cwd: repoRoot,
      encoding: 'utf8',
      shell: process.platform === 'win32',
    });
    assert.equal(r.status, 0, r.stderr || r.stdout);
  });
});

describe('Phase 8 skipped', { skip: enabled }, () => {
  test('set SPECTRA_PHASE8_E2E=1 after metrics/legal isolation is exercised', () => {
    assert.ok(true);
  });
});