/**
 * T-P8-LIC stays public (licence policy). T-P8-IP reconcile script is diligence-only.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { diligenceScriptHooks } from '../src/services/exit/metricsGate';

const repoRoot = fileURLToPath(new URL('../../..', import.meta.url));
const licenceScript = fileURLToPath(
  new URL('../../../apps/ml-python/scripts/licence_policy.py', import.meta.url),
);
const ipScript = fileURLToPath(new URL('../../../scripts/ip_reconcile.py', import.meta.url));

describe('T-P8-LIC and T-P8-IP stubs', () => {
  test('T-P8-LIC-01…03 self-test SPDX allow/deny/malformed', () => {
    const py = spawnSync('python', [licenceScript, '--self-test', '--json'], {
      encoding: 'utf8',
      cwd: repoRoot,
      env: process.env,
    });
    assert.equal(py.status, 0, `licence_policy failed: ${py.stderr || py.stdout}`);
    const body = JSON.parse(py.stdout) as { pass?: boolean; failures?: unknown[]; note?: string };
    assert.equal(body.pass, true);
    assert.equal((body.failures ?? []).length, 0);
  });

  test('T-P8-LIC-02 GPL-only expression denied', () => {
    const py = spawnSync('python', [licenceScript, '--expr', 'GPL-3.0', '--json'], {
      encoding: 'utf8',
      cwd: repoRoot,
      env: process.env,
    });
    assert.notEqual(py.status, 0);
    const body = JSON.parse(py.stdout) as { allow?: boolean; decision?: string };
    assert.equal(body.allow, false);
    assert.equal(body.decision, 'deny');
  });

  test('public tree does not ship ip_reconcile.py; diligence hooks omit it', () => {
    assert.equal(fs.existsSync(ipScript), false);
    const hooks = diligenceScriptHooks();
    assert.ok(hooks.some((h) => h.id === 'licence-policy' && h.status === 'hook'));
    assert.equal(
      hooks.some((h) => h.id === 'ip-reconcile' || h.id === 'dataroom-index' || h.id === 'bus-factor'),
      false,
    );
  });
});
