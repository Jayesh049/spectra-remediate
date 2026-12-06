/**
 * TWIN-RUN harness catalogue (P4 / WP-A4.1–A4.4) — T-A4-TWIN-01…08 with FakeSandbox.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';
import { compareTests, type TestOutcome } from '../src/verification/dotnetBuildVerify';
import { FakeSandboxDriver, OciSandboxDriver } from '../src/verification/sandboxDriver';
import { markApplied, FixAttemptError, enqueueFixAttempt } from '../src/services/fixes/fixAttempts';
import { runFixAttempt } from '../src/services/fixes/runFixAttempt';
import {
  decideTwinOutcome,
  FakeTwinRunner,
  formatTwinCountsMarkdown,
  getTwinRunReport,
  replayTwinOutcomeFromFlags,
  runTwinRun,
  type TwinCase,
} from '../src/verification/twinRun';

const SAMPLE_FIX: { benign: TwinCase[]; attack: TwinCase[] } = {
  benign: [
    { name: 'echo-api', before: { status: 200, body: 'ok' }, after: { status: 200, body: 'ok' } },
    { name: 'list-length', before: { count: 3 }, after: { count: 3 } },
  ],
  attack: [
    {
      name: 'sqli-sink',
      before: { sink: { sql: "SELECT * FROM users WHERE id = '1 OR 1=1'" } },
      after: { sink: { parameterized: true, sql: 'SELECT * FROM users WHERE id = $1' } },
    },
  ],
};

describe('alg-twin-run (T-A4-TWIN)', () => {
  let tenant: TestTenant;
  let projectId = '';
  const findingBase = `f-twin-${randomBytes(4).toString('hex')}`;

  before(async () => {
    process.env.SPECTRA_SANDBOX_DRIVER = 'fake';
    await prepareDatabase();
    tenant = await createTenant('twinalg');
    projectId = `p-twin-${randomBytes(4).toString('hex')}`;
    const now = new Date().toISOString();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { exec } = await import('../src/db/pg');
      await exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, original_artifact_key, created_at, updated_at)
         VALUES ($1, $2, 'twin harness', 'upload', 'folder_bundle', 'node', 'react', $3, $4, $4)`,
        [projectId, tenant.tenantId, `${tenant.tenantId}/${projectId}/original.zip`, now],
      );
    });
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-A4-TWIN-01 harness compares isolated before/after twin scopes', () => {
    const input = {
      beforeFiles: { 'src/handler.ts': 'vulnerable' },
      afterFiles: { 'src/handler.ts': 'patched' },
      benignCases: SAMPLE_FIX.benign,
      attackCases: SAMPLE_FIX.attack,
    };
    const result = runTwinRun(input);
    assert.equal(result.benignPass, true);
    assert.equal(result.attackNeutralized, true);
    assert.deepEqual(result.report.benign.failures, []);
    assert.deepEqual(result.report.attack.failures, []);
  });

  test('T-A4-TWIN-02 benign behaviour drift is listed below 100% equivalence', () => {
    const drift = runTwinRun({
      benignCases: [
        { name: 'regression', before: { out: 'same' }, after: { out: 'changed' } },
        { name: 'ok', before: { n: 1 }, after: { n: 1 } },
      ],
      attackCases: SAMPLE_FIX.attack,
    });
    assert.equal(drift.benignPass, false);
    assert.deepEqual(drift.report.benign.failures, ['regression']);
    assert.equal(drift.report.benign.passed, 1);
    assert.equal(decideTwinOutcome({ buildOk: true, twin: drift }), 'builds_but_unverified');
  });

  test('T-A4-TWIN-03 unneutralized attack payload fails at the sink', () => {
    const leaky = runTwinRun({
      benignCases: SAMPLE_FIX.benign,
      attackCases: [
        {
          name: 'still-vuln',
          before: { sink: { sql: 'OR 1=1' } },
          after: { sink: { sql: 'OR 1=1' } },
        },
      ],
    });
    assert.equal(leaky.attackNeutralized, false);
    assert.deepEqual(leaky.report.attack.failures, ['still-vuln']);
  });

  test('T-A4-TWIN-04 broken fix never reaches applied / PR', async () => {
    const findingId = `${findingBase}-broken`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { attempt } = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId,
        idempotencyKey: `twin4-${findingId}`,
      });
      const sandbox = new FakeSandboxDriver();
      sandbox.failVerify = true;
      const result = await runFixAttempt({
        tenantId: tenant.tenantId,
        fixAttemptId: attempt.id,
        sandbox,
        twinRunner: new FakeTwinRunner(),
      });
      assert.equal(result.attempt.state, 'failed');
      assert.equal(result.attempt.prUrl, null);
      await assert.rejects(
        () => markApplied({ tenantId: tenant.tenantId, id: attempt.id, prUrl: 'https://example.com/pr/1' }),
        (err: unknown) => err instanceof FixAttemptError && err.code === 'not_verified',
      );
    });
  });

  test('T-A4-TWIN-05 FakeSandbox never invokes OCI; verify flags document network-none', () => {
    const fake = new FakeSandboxDriver();
    assert.equal(fake.kind, 'fake');
    const oci = new OciSandboxDriver();
    assert.ok(oci.verifyFlags().includes('--network=none'));
    assert.ok(oci.verifyFlags().includes('--cap-drop=ALL'));
    assert.ok(oci.prepareFlags().includes('--network=spectra-pkg-cache'));
  });

  test('T-A4-TWIN-06 evidence pack replay matches stored verdict', async () => {
    const findingId = `${findingBase}-replay`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { attempt } = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId,
        idempotencyKey: `twin6-${findingId}`,
      });
      const twinRunner = new FakeTwinRunner();
      const live = runTwinRun({
        benignCases: SAMPLE_FIX.benign,
        attackCases: SAMPLE_FIX.attack,
      });
      twinRunner.forceResult = live;

      const result = await runFixAttempt({
        tenantId: tenant.tenantId,
        fixAttemptId: attempt.id,
        sandbox: new FakeSandboxDriver(),
        twinRunner,
      });
      assert.equal(result.attempt.state, 'verified');

      const stored = await getTwinRunReport(tenant.tenantId, attempt.id);
      assert.ok(stored);
      const replayed = replayTwinOutcomeFromFlags({
        buildOk: true,
        benignPass: stored.benignPass,
        attackNeutralized: stored.attackNeutralized,
        report: stored.report,
      });
      assert.equal(replayed, 'verified');

      const rerun = runTwinRun({
        benignCases: SAMPLE_FIX.benign,
        attackCases: SAMPLE_FIX.attack,
      });
      assert.equal(rerun.benignPass, stored.benignPass);
      assert.equal(rerun.attackNeutralized, stored.attackNeutralized);
    });
  });

  test('T-A4-TWIN-07 .NET lab twins: security pair improves without functional regression', () => {
    const twinName = 'Lab.Tests.SqlInjectionTests.EF_FromSqlRaw_boolean_pair(twin: Vulnerable)';
    const before: TestOutcome[] = [
      { name: 'Lab.Tests.FunctionalTests.Search_returns_matching_product(twin: Vulnerable)', outcome: 'Passed' },
      { name: twinName, outcome: 'Failed' },
    ];
    const after: TestOutcome[] = [
      { name: 'Lab.Tests.FunctionalTests.Search_returns_matching_product(twin: Vulnerable)', outcome: 'Passed' },
      { name: twinName, outcome: 'Passed' },
    ];
    const comparison = compareTests(before, after);
    assert.equal(comparison.regressions.length, 0);
    assert.deepEqual(comparison.improvements, [twinName]);
  });

  test('T-A4-TWIN-08 SECURITY_CHANGES / PR markdown carries twin counts', () => {
    const report = runTwinRun({
      benignCases: SAMPLE_FIX.benign,
      attackCases: SAMPLE_FIX.attack,
    }).report;
    const md = formatTwinCountsMarkdown(report);
    assert.match(md, /Benign: 2\/2 passed/);
    assert.match(md, /Attack: 1\/1 neutralized/);
    assert.match(md, /^## TWIN-RUN evidence/m);
  });
});