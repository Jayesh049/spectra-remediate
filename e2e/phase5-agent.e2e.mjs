import { skipUnderBrowserHarness } from './helpers/inject-api-env.mjs';
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const enabled = !skipUnderBrowserHarness && process.env.SPECTRA_PHASE5_E2E === '1';
const repoRoot = path.resolve(import.meta.dirname, '..');
const apiRoot = path.join(repoRoot, 'apps', 'api');

describe('Phase 5: agent + ToolRegistry + SEAL park', { skip: !enabled, concurrency: false }, () => {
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
    tenant = await createTenant('e2e-p5');
    app = await build.buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (app) await app.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (closeDatabase) await closeDatabase();
  });

  test('catalog + READ invoke + ACT parks without FakeWaf apply', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(login.statusCode, 200);
    const token = login.json().token;
    const auth = { authorization: `Bearer ${token}` };

    const tools = await app.inject({ method: 'GET', url: '/platform/agent/tools', headers: auth });
    assert.equal(tools.statusCode, 200);
    assert.ok((tools.json().tools ?? []).some((t) => t.name === 'block_ip' && t.tier === 'ACT'));
    assert.equal(tools.json().phaseStatus, 'built');
    assert.ok(
      tools.json().partnerGates?.partnerExitClaim === false ||
        (tools.json().partnerGates?.gates ?? []).every((g) => g.partnerExitClaim === false),
    );

    const limits = tools.json().limits;
    assert.equal(limits?.maxSteps, 12);
    assert.equal(limits?.maxCostUsd, 0.5);
    assert.equal(limits?.maxRepeats, 2);

    const run = await app.inject({
      method: 'POST',
      url: '/platform/agent/runs',
      headers: auth,
      payload: {},
    });
    assert.equal(run.statusCode, 200);
    const runId = run.json().id;

    const detail = await app.inject({
      method: 'GET',
      url: `/platform/agent/runs/${runId}`,
      headers: auth,
    });
    assert.equal(detail.statusCode, 200, detail.body);
    assert.equal(Number(detail.json().run.max_steps), 12);
    assert.ok(Number(detail.json().run.max_cost_usd) >= 0.5);

    const read = await app.inject({
      method: 'POST',
      url: `/platform/agent/runs/${runId}/tools`,
      headers: auth,
      payload: { toolName: 'list_findings', args: { limit: 5 } },
    });
    assert.equal(read.statusCode, 200, read.body);

    const afterRead = await app.inject({
      method: 'GET',
      url: `/platform/agent/runs/${runId}`,
      headers: auth,
    });
    assert.equal(afterRead.statusCode, 200);
    assert.ok(Number(afterRead.json().run.step_count) >= 1);
    assert.ok(Number(afterRead.json().run.cost_usd) > 0);

    const act = await app.inject({
      method: 'POST',
      url: `/platform/agent/runs/${runId}/tools`,
      headers: auth,
      payload: {
        toolName: 'block_ip',
        args: { ip: '203.0.113.55', evidence: '203.0.113.55 sighting' },
      },
    });
    assert.equal(act.statusCode, 200, act.body);
    assert.ok(act.json().approvalId);
    assert.equal(act.json().resultStatus, 'awaiting_approval');

    const self = await app.inject({
      method: 'POST',
      url: `/platform/approvals/${act.json().approvalId}/decide`,
      headers: auth,
      payload: { decision: 'approved' },
    });
    assert.equal(self.statusCode, 403, self.body);

    // Scripted investigate (LOOP) — no ACT auto-apply.
    const run2 = await app.inject({
      method: 'POST',
      url: '/platform/agent/runs',
      headers: auth,
      payload: {},
    });
    assert.equal(run2.statusCode, 200, run2.body);
    const runId2 = run2.json().id;
    const inv = await app.inject({
      method: 'POST',
      url: `/platform/agent/runs/${runId2}/investigate`,
      headers: auth,
      payload: {
        mode: 'scripted',
        steps: [
          { toolName: 'list_findings', args: { limit: 3 } },
          {
            toolName: 'finish_investigation',
            args: { narrative: 'e2e scripted investigate (Built honesty; partnerExitClaim false).' },
          },
        ],
      },
    });
    assert.equal(inv.statusCode, 200, inv.body);
    assert.ok((inv.json().outcomes?.length ?? 0) >= 1);

    const settings = await app.inject({ method: 'GET', url: '/platform/settings', headers: auth });
    assert.equal(settings.statusCode, 200);
    assert.ok((settings.json().phases ?? []).some((p) => p.id === 5 && p.status === 'built'));
  });
});

describe('Phase 5 skipped', { skip: enabled }, () => {
  test('set SPECTRA_PHASE5_E2E=1 to exercise agent ToolRegistry walk', () => {
    assert.ok(true);
  });
});
