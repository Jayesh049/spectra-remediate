/**
 * T-P2-REA-20 — false_not_reachable == 0 and accuracy ≥ 0.95 on labelled pairs.
 * Shells to benchmarks/reach/run.py (56 synthetic dual-labelled cases today).
 * Human dual-review of 50+ real pairs remains a product exit narrative, not this CI gate.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '../../..');
const runPy = path.join(repoRoot, 'benchmarks', 'reach', 'run.py');
const outJson = path.join(repoRoot, 'benchmarks', 'reach', 'out', 'reach-results.json');

function pythonBin(): string {
  if (process.env.SPECTRA_PYTHON) return process.env.SPECTRA_PYTHON;
  const venv = path.join(
    repoRoot,
    'apps',
    'ml-python',
    '.venv',
    process.platform === 'win32' ? 'Scripts' : 'bin',
    process.platform === 'win32' ? 'python.exe' : 'python',
  );
  return fs.existsSync(venv) ? venv : 'python';
}

describe('T-P2-REA-20 reach gates', () => {
  test('T-P2-REA-20 false_not_reachable=0 and accuracy≥0.95', () => {
    const r = spawnSync(pythonBin(), [runPy], {
      cwd: repoRoot,
      encoding: 'utf8',
      env: { ...process.env, PYTHONIOENCODING: 'utf-8' },
    });
    assert.equal(r.status, 0, `reach bench failed: ${r.stderr || r.stdout}`);
    assert.ok(fs.existsSync(outJson), 'reach-results.json missing');
    const result = JSON.parse(fs.readFileSync(outJson, 'utf8')) as {
      cases: number;
      false_not_reachable: number;
      accuracy: number;
      gates: { false_not_reachable_zero: boolean; accuracy_at_least_0_95: boolean };
    };
    assert.ok(result.cases >= 50, `need ≥50 labelled pairs, got ${result.cases}`);
    assert.equal(result.false_not_reachable, 0);
    assert.ok(result.accuracy >= 0.95);
    assert.equal(result.gates.false_not_reachable_zero, true);
    assert.equal(result.gates.accuracy_at_least_0_95, true);
  });
});
