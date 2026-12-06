/**
 * T-P4-COMP-partner harness — template + scorer exist; exitClaim stays false without partner file.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

describe('T-P4 partner compression harness', () => {
  test('T-P4-COMP-partner template exists', () => {
    const p = path.join(repoRoot, 'evals/compression/partner-template.json');
    assert.ok(fs.existsSync(p));
    const j = JSON.parse(fs.readFileSync(p, 'utf8'));
    assert.equal(j.threshold, 10);
    assert.equal(j.measuredCounts.alerts, null);
  });

  test('T-P4-COMP-partner scorer incomplete → exitClaim false', () => {
    const r = spawnSync(process.execPath, ['evals/compression/score-partner.mjs'], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    assert.equal(r.status, 0, r.stderr || r.stdout);
    assert.match(r.stdout, /"exitClaim": false/);
  });
});
