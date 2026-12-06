/**
 * Hostile build-sandbox proofs (Phase 2 Slice D) — T-P2-SBX-01…06.
 *
 * FakeSandboxDriver only: no Docker/OCI exec. OciSandboxDriver flags are documented contracts.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, exec } from '../src/db/pg';
import {
  enqueueFixAttempt,
  getFixAttempt,
  markApplied,
  FixAttemptError,
  assertCanApply,
} from '../src/services/fixes/fixAttempts';
import { runFixAttempt } from '../src/services/fixes/runFixAttempt';
import { FakeSandboxDriver, OciSandboxDriver, newAttemptId } from '../src/verification/sandboxDriver';
import { FakeTwinRunner } from '../src/verification/twinRun';

describe('T-P2-SBX hostile sandbox (FakeSandboxDriver)', () => {
  let tenant: TestTenant;
  let projectId = '';
  let findingBase = '';

  before(async () => {
    process.env.SPECTRA_SANDBOX_DRIVER = 'fake';
    await prepareDatabase();
    tenant = await createTenant('sbxhost');
    projectId = `p-sbx-${randomBytes(4).toString('hex')}`;
    findingBase = `f-sbx-${randomBytes(4).toString('hex')}`;
    const now = new Date().toISOString();
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, original_artifact_key, created_at, updated_at)
         VALUES ($1, $2, 'sbx hostile', 'upload', 'folder_bundle', 'node', 'react', $3, $4, $4)`,
        [projectId, tenant.tenantId, `${tenant.tenantId}/${projectId}/original.zip`, now],
      );
    });
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P2-SBX-01 prepare fails → runFixAttempt ends failed', async () => {
    const findingId = `${findingBase}-01`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { attempt } = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId,
        idempotencyKey: `sbx01-${findingId}`,
      });

      const sandbox = new FakeSandboxDriver();
      sandbox.failPrepare = true;

      const result = await runFixAttempt({
        tenantId: tenant.tenantId,
        fixAttemptId: attempt.id,
        sandbox,
        twinRunner: new FakeTwinRunner(),
      });

      assert.equal(result.attempt.state, 'failed');
      assert.equal(result.twinReportId, null);
      assert.deepEqual(
        sandbox.calls.map((c) => c.stage),
        ['prepare'],
      );
      assert.equal(result.attempt.prUrl, null);
    });
  });

  test('T-P2-SBX-02 verify fails → failed, never applied', async () => {
    const findingId = `${findingBase}-02`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { attempt } = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId,
        idempotencyKey: `sbx02-${findingId}`,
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
      assert.deepEqual(
        sandbox.calls.map((c) => c.stage),
        ['prepare', 'verify'],
      );

      await assert.rejects(
        () =>
          markApplied({
            tenantId: tenant.tenantId,
            id: attempt.id,
            prUrl: 'https://github.com/example/repo/pull/sbx02',
          }),
        (err: unknown) => err instanceof FixAttemptError && err.code === 'not_verified',
      );

      const still = await getFixAttempt(tenant.tenantId, attempt.id);
      assert.equal(still?.state, 'failed');
      assert.equal(still?.prUrl, null);
    });
  });

  test('T-P2-SBX-03 network-none flags documented on OciSandboxDriver.verifyFlags', async () => {
    const driver = new OciSandboxDriver();
    const flags = driver.verifyFlags();
    assert.ok(flags.includes('--network=none'), 'verify must isolate with --network=none');
    assert.ok(flags.includes('--read-only'));
    assert.ok(flags.includes('--cap-drop=ALL'));
    assert.ok(flags.some((f) => f.includes('noexec')), 'tmpfs must be noexec on verify');
    await assert.rejects(() =>
      driver.prepare({
        tenantId: 't',
        projectId: 'p',
        attemptId: newAttemptId(),
        workDir: '/tmp/x',
      }),
    );
  });

  test('T-P2-SBX-04 prepare uses spectra-pkg-cache network flag', () => {
    const driver = new OciSandboxDriver();
    const flags = driver.prepareFlags();
    assert.ok(
      flags.some((f) => f.includes('spectra-pkg-cache')),
      'prepare must use internal spectra-pkg-cache network, not open registry',
    );
    assert.ok(!flags.includes('--network=none'), 'prepare may reach pkg cache; verify is network-none');
  });

  test('T-P2-SBX-05 markApplied refused when state is failed/builds_but_unverified', async () => {
    assert.throws(() => assertCanApply('failed'), (err: unknown) => {
      return err instanceof FixAttemptError && err.code === 'not_verified';
    });
    assert.throws(() => assertCanApply('builds_but_unverified'), (err: unknown) => {
      return err instanceof FixAttemptError && err.code === 'not_verified';
    });
    assert.doesNotThrow(() => assertCanApply('verified'));

    const findingId = `${findingBase}-05`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { attempt } = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId,
        idempotencyKey: `sbx05-${findingId}`,
      });

      const sandbox = new FakeSandboxDriver();
      sandbox.failPrepare = true;
      await runFixAttempt({
        tenantId: tenant.tenantId,
        fixAttemptId: attempt.id,
        sandbox,
        twinRunner: new FakeTwinRunner(),
      });

      await assert.rejects(
        () =>
          markApplied({
            tenantId: tenant.tenantId,
            id: attempt.id,
            prUrl: 'https://github.com/example/repo/pull/sbx05',
          }),
        (err: unknown) => err instanceof FixAttemptError && err.code === 'not_verified',
      );
    });
  });

  test('T-P2-SBX-06 twin hostile → builds_but_unverified', async () => {
    const findingId = `${findingBase}-06`;
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const { attempt } = await enqueueFixAttempt({
        tenantId: tenant.tenantId,
        projectId,
        findingId,
        idempotencyKey: `sbx06-${findingId}`,
      });

      const twin = new FakeTwinRunner();
      twin.forceResult = {
        benignPass: true,
        attackNeutralized: false,
        report: {
          benign: { total: 1, passed: 1, failures: [] },
          attack: { total: 1, neutralized: 0, failures: ['hostile-payload'] },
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
            prUrl: 'https://github.com/example/repo/pull/sbx06',
          }),
        (err: unknown) => err instanceof FixAttemptError && err.code === 'not_verified',
      );
    });
  });
});
