import { skipUnderBrowserHarness } from './helpers/inject-api-env.mjs';
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { seedPhase2DFinding } from './helpers/phase2d-seed.mjs';

const enabled =
  !skipUnderBrowserHarness &&
  (process.env.SPECTRA_SANDBOX_DRIVER ?? 'fake') === 'fake' &&
  (process.env.SPECTRA_PHASE2D_E2E === '1' || process.env.SPECTRA_FIXES_E2E === '1');
const repoRoot = path.resolve(import.meta.dirname, '..');
const apiRoot = path.join(repoRoot, 'apps', 'api');

describe('Phase 2D: verified fixes (inject API)', { skip: !enabled, concurrency: false }, () => {
  let app;
  let tenant;
  let findingId;
  let prepareDatabase;
  let createTenant;
  let dropTenant;
  let closeDatabase;

  before(async () => {
    process.env.SPECTRA_SANDBOX_DRIVER = 'fake';
    const db = await import(pathToFileURL(path.join(apiRoot, 'test', 'helpers', 'db.ts')).href);
    const build = await import(pathToFileURL(path.join(apiRoot, 'src', 'app.ts')).href);
    const billing = await import(pathToFileURL(path.join(apiRoot, 'src', 'services', 'billing', 'accounts.ts')).href);
    prepareDatabase = db.prepareDatabase;
    createTenant = db.createTenant;
    dropTenant = db.dropTenant;
    closeDatabase = db.closeDatabase;
    await prepareDatabase();
    tenant = await createTenant('e2e-p2d-fix');
    const pg = await import(pathToFileURL(path.join(apiRoot, 'src', 'db', 'pg.ts')).href);
    await pg.withTenant(tenant.tenantId, tenant.userId, async () => {
      await billing.ensureBillingAccount({ tenantId: tenant.tenantId });
      await billing.setBillingPlan(tenant.tenantId, 'team');
    });
    ({ findingId } = await seedPhase2DFinding(tenant, apiRoot));
    app = await build.buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (app) await app.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (closeDatabase) await closeDatabase();
  });

  test('fix-attempt enqueue + FakeSandbox worker path → verified', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(login.statusCode, 200);
    const auth = { authorization: `Bearer ${login.json().token}` };

    const enq = await app.inject({
      method: 'POST',
      url: `/security/findings/${findingId}/fix-attempts`,
      headers: auth,
      payload: { idempotencyKey: 'e2e-p2d-fix-1' },
    });
    assert.equal(enq.statusCode, 201, enq.body);
    const attemptId = enq.json().attempt.id;

    const runFix = await import(pathToFileURL(path.join(apiRoot, 'src', 'services', 'fixes', 'runFixAttempt.ts')).href);
    const { FakeSandboxDriver } = await import(
      pathToFileURL(path.join(apiRoot, 'src', 'verification', 'sandboxDriver.ts')).href
    );
    const { FakeTwinRunner } = await import(pathToFileURL(path.join(apiRoot, 'src', 'verification', 'twinRun.ts')).href);
    const pg = await import(pathToFileURL(path.join(apiRoot, 'src', 'db', 'pg.ts')).href);
    const twin = new FakeTwinRunner();
    twin.forceResult = {
      benignPass: true,
      attackNeutralized: true,
      report: {
        benign: { total: 1, passed: 1, failures: [] },
        attack: { total: 1, neutralized: 1, failures: [] },
      },
    };
    const finished = await pg.withTenant(tenant.tenantId, tenant.userId, () =>
      runFix.runFixAttempt({
        tenantId: tenant.tenantId,
        fixAttemptId: attemptId,
        sandbox: new FakeSandboxDriver(),
        twinRunner: twin,
      }),
    );
    assert.equal(finished.attempt.state, 'verified');

    const list = await app.inject({
      method: 'GET',
      url: `/security/findings/${findingId}/fix-attempts`,
      headers: auth,
    });
    assert.equal(list.statusCode, 200);
    assert.ok(list.json().attempts.some((a) => a.id === attemptId && a.state === 'verified'));
  });
});

describe('Phase 2D: fixes skipped', { skip: enabled }, () => {
  test('set SPECTRA_PHASE2D_E2E=1 with SPECTRA_SANDBOX_DRIVER=fake to exercise fix-attempt API', () => {
    assert.ok(true);
  });
});