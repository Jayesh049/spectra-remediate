/**
 * Fix attempt + TWIN-RUN (Phase 2 Slice D, WP-2.6/2.7) — T-P2-FIX style gates.
 *
 * Broken / unverified attempts never reach applied. Happy FakeSandbox + twin both true → verified.
 * Hostile twin → builds_but_unverified (never applied).
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, exec } from '../src/db/pg';
import {
  enqueueFixAttempt,
  getFixAttempt,
  listFixAttempts,
  markApplied,
  FixAttemptError,
} from '../src/services/fixes/fixAttempts';
import { runFixAttempt } from '../src/services/fixes/runFixAttempt';
import { FakeSandboxDriver } from '../src/verification/sandboxDriver';
import {
  decideTwinOutcome,
  FakeTwinRunner,
  getTwinRunReport,
  runTwinRun,
} from '../src/verification/twinRun';

describe('fix-attempt + twin-run (T-P2-FIX)', () => {
  let tenant: TestTenant;
  let projectId = '';
  let findingId = '';

  before(async () => {
    process.env.SPECTRA_SANDBOX_DRIVER = 'fake';
    await prepareDatabase();
    tenant = await createTenant('fixat');
    projectId = `p-fix-${randomBytes(4).toString('hex')}`;
    findingId = `f-fix-${randomBytes(4).toString('hex')}`;
    const now = new Date().toISOString();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, original_artifact_key, created_at, updated_at)
         VALUES ($1, $2, 'fix attempt test', 'upload', 'folder_bundle', 'node', 'react', $3, $4, $4)`,
        [projectId, tenant.tenantId, `${tenant.tenantId}/${projectId}/original.zip`, now],
      );
    });
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P2-FIX-01 / T-A4-TWIN-01 decideTwinOutcome: verified only when both twin flags true', () => {
    assert.equal(
      decideTwinOutcome({
        buildOk: true,
        twin: {
          benignPass: true,
          attackNeutralized: true,
          report: { benign: { total: 1, passed: 1, failures: [] }, attack: { total: 1, neutralized: 1, failures: [] } },
        },
      }),
      'verified',
    );
    assert.equal(
      decideTwinOutcome({
        buildOk: true,
        twin: {
          benignPass: true,
          attackNeutralized: false,
          report: { benign: { total: 1, passed: 1, failures: [] }, attack: { total: 1, neutralized: 0, failures: ['x'] } },
        },
      }),
      'builds_but_unverified',
    );
    assert.equal(
      decideTwinOutcome({
        buildOk: false,
        twin: {
          benignPass: true,
          attackNeutralized: true,
          report: { benign: { total: 0, passed: 0, failures: [] }, attack: { total: 0, neutralized: 0, failures: [] } },
        },
      }),
      'failed',
    );
  });

  test('T-P2-FIX-02 / T-A4-TWIN-02 runTwinRun compares benign equality and attack neutralization', () => {
    const ok = runTwinRun({
      benignCases: [{ name: 'b1', before: { out: 1 }, after: { out: 1 } }],
      attackCases: [
        {
          name: 'a1',
          before: { sink: { sql: 'OR 1=1' } },
          after: { sink: { parameterized: true } },
        },
      ],
    });
    assert.equal(ok.benignPass, true);
    assert.equal(ok.attackNeutralized, true);

    const hostile = runTwinRun({
      benignCases: [{ name: 'b1', before: { out: 1 }, after: { out: 1 } }],
      attackCases: [
        {
          name: 'a1',
          before: { sink: { sql: 'OR 1=1' } },
          after: { sink: { sql: 'OR 1=1' } },
        },
      ],
    });
    assert.equal(hostile.benignPass, true);
    assert.equal(hostile.attackNeutralized, false);
  });

  test('T-P2-FIX-03 / T-A4-TWIN-03 happy path: FakeSandbox → twin both true → verified, never applied by worker', async () => {
    const fid = `${findingId}-happy`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { attempt, jobId, replayed } = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId: fid,
        idempotencyKey: `happy-${fid}`,
      });
      assert.equal(replayed, false);
      assert.ok(jobId);
      assert.equal(attempt.state, 'queued');
      assert.equal(attempt.attemptNo, 1);

      const sandbox = new FakeSandboxDriver();
      const twin = new FakeTwinRunner();
      twin.forceResult = {
        benignPass: true,
        attackNeutralized: true,
        report: {
          benign: { total: 1, passed: 1, failures: [] },
          attack: { total: 1, neutralized: 1, failures: [] },
        },
      };

      const result = await runFixAttempt({
        tenantId: tenant.tenantId,
        fixAttemptId: attempt.id,
        sandbox,
        twinRunner: twin,
      });

      assert.equal(result.attempt.state, 'verified');
      assert.equal(result.attempt.classification, 'verified');
      assert.equal(result.attempt.prUrl, null);
      assert.ok(result.twinReportId);
      assert.deepEqual(
        sandbox.calls.map((c) => c.stage),
        ['prepare', 'verify'],
      );

      const report = await getTwinRunReport(tenant.tenantId, attempt.id);
      assert.ok(report);
      assert.equal(report.benignPass, true);
      assert.equal(report.attackNeutralized, true);

      const applied = await markApplied({
        tenantId: tenant.tenantId,
        id: attempt.id,
        prUrl: 'https://github.com/example/repo/pull/1',
      });
      assert.equal(applied.state, 'applied');
      assert.equal(applied.prUrl, 'https://github.com/example/repo/pull/1');
    });
  });

  test('T-P2-FIX-04 / T-A4-TWIN-04 hostile twin → builds_but_unverified; markApplied refused', async () => {
    const fid = `${findingId}-hostile`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { attempt } = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId: fid,
        idempotencyKey: `hostile-${fid}`,
      });

      const twin = new FakeTwinRunner();
      twin.forceResult = {
        benignPass: true,
        attackNeutralized: false,
        report: {
          benign: { total: 1, passed: 1, failures: [] },
          attack: { total: 1, neutralized: 0, failures: ['sqli'] },
        },
      };

      const result = await runFixAttempt({
        tenantId: tenant.tenantId,
        fixAttemptId: attempt.id,
        sandbox: new FakeSandboxDriver(),
        twinRunner: twin,
      });

      assert.equal(result.attempt.state, 'builds_but_unverified');
      assert.equal(result.attempt.prUrl, null);

      await assert.rejects(
        () =>
          markApplied({
            tenantId: tenant.tenantId,
            id: attempt.id,
            prUrl: 'https://github.com/example/repo/pull/evil',
          }),
        (err: unknown) => err instanceof FixAttemptError && err.code === 'not_verified',
      );

      const still = await getFixAttempt(tenant.tenantId, attempt.id);
      assert.equal(still?.state, 'builds_but_unverified');
      assert.equal(still?.prUrl, null);
    });
  });

  test('T-P2-FIX-05 / T-A4-TWIN-05 broken sandbox verify → failed; never applied', async () => {
    const fid = `${findingId}-broken`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { attempt } = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId: fid,
        idempotencyKey: `broken-${fid}`,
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
      assert.equal(result.twinReportId, null);

      await assert.rejects(
        () =>
          markApplied({
            tenantId: tenant.tenantId,
            id: attempt.id,
            prUrl: 'https://github.com/example/repo/pull/broken',
          }),
        (err: unknown) => err instanceof FixAttemptError && err.code === 'not_verified',
      );
    });
  });

  test('T-P2-FIX-06 / T-A4-TWIN-06 guard rejection → rejected_guards', async () => {
    const fid = `${findingId}-guards`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { attempt } = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId: fid,
        idempotencyKey: `guards-${fid}`,
      });

      const result = await runFixAttempt({
        tenantId: tenant.tenantId,
        fixAttemptId: attempt.id,
        rejectGuards: true,
      });
      assert.equal(result.attempt.state, 'rejected_guards');
    });
  });

  test('T-P2-FIX-07 / T-A4-TWIN-07 list + idempotent enqueue replay', async () => {
    const fid = `${findingId}-idem`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const key = `idem-${fid}`;
      const first = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId: fid,
        idempotencyKey: key,
      });
      const second = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId: fid,
        idempotencyKey: key,
      });
      assert.equal(second.replayed, true);
      assert.equal(second.attempt.id, first.attempt.id);

      const listed = await listFixAttempts(tenant.tenantId, fid);
      assert.equal(listed.length, 1);
      assert.equal(listed[0].id, first.attempt.id);
    });
  });
});
