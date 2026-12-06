/**
 * SandboxDriver unit contract. Hostile T-P2-SBX-01…06 live in sandbox-hostile.test.ts.
 * OciSandboxDriver never executes Docker here — flags only.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  FakeSandboxDriver,
  OciSandboxDriver,
  createSandboxDriver,
  newAttemptId,
} from '../src/verification/sandboxDriver';

describe('SandboxDriver', () => {
  test('FakeSandboxDriver prepare then verify records both stages', async () => {
    const driver = new FakeSandboxDriver();
    const req = {
      tenantId: 't1',
      projectId: 'p1',
      attemptId: newAttemptId(),
      workDir: '/tmp/x',
    };
    const prepared = await driver.prepare(req);
    const verified = await driver.verify(req);
    assert.equal(prepared.status, 'passed');
    assert.equal(verified.status, 'passed');
    assert.deepEqual(
      driver.calls.map((c) => c.stage),
      ['prepare', 'verify'],
    );
  });

  test('FakeSandboxDriver can fail a stage without touching Docker', async () => {
    const driver = new FakeSandboxDriver();
    driver.failVerify = true;
    const req = { tenantId: 't1', projectId: 'p1', attemptId: newAttemptId(), workDir: '/tmp/x' };
    assert.equal((await driver.prepare(req)).status, 'passed');
    assert.equal((await driver.verify(req)).status, 'failed');
  });

  test('OciSandboxDriver documents network-none verify flags (T-P2-SBX-03)', () => {
    const driver = new OciSandboxDriver();
    assert.ok(driver.verifyFlags().includes('--network=none'));
    assert.ok(driver.verifyFlags().includes('--read-only'));
    assert.ok(driver.prepareFlags().some((f) => f.includes('spectra-pkg-cache')));
  });

  test('OciSandboxDriver prepare documents spectra-pkg-cache (T-P2-SBX-04)', () => {
    const driver = new OciSandboxDriver();
    assert.ok(driver.prepareFlags().includes('--network=spectra-pkg-cache'));
  });

  test('createSandboxDriver defaults to fake', () => {
    assert.equal(createSandboxDriver({}).kind, 'fake');
    assert.equal(createSandboxDriver({ SPECTRA_SANDBOX_DRIVER: 'oci' }).kind, 'oci');
  });
});
