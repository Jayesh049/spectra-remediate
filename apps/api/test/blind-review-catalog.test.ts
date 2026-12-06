/**
 * T-P2-BLIND-PKT — blind-review packets exist for all 20 catalog slots.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

describe('T-P2 blind-review packets', () => {
  test('T-P2-BLIND-PKT-01 catalog points at on-disk packets', () => {
    const catalog = JSON.parse(
      fs.readFileSync(path.join(repoRoot, 'evals/blind-review/fix-catalog.json'), 'utf8'),
    );
    assert.ok(Array.isArray(catalog.slots));
    assert.equal(catalog.slots.length, 20);
    for (const slot of catalog.slots) {
      assert.ok(slot.packet, `slot ${slot.slot} packet`);
      const dir = path.join(repoRoot, 'evals/blind-review', slot.packet);
      assert.ok(fs.existsSync(dir), dir);
      for (const name of ['diff.patch', 'SECURITY_CHANGES.md', 'pr-body.md', 'twin-summary.json']) {
        assert.ok(fs.existsSync(path.join(dir, name)), `${slot.fixId}/${name}`);
      }
    }
  });

  test('T-P2-BLIND-PKT-02 validate-catalog exits 0', () => {
    const r = spawnSync(process.execPath, ['evals/blind-review/validate-catalog.mjs'], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    assert.equal(r.status, 0, r.stderr || r.stdout);
  });

  test('T-P2-BLIND-IMP-01 import dry-run skips incomplete worksheets', () => {
    spawnSync(process.execPath, ['evals/blind-review/export-worksheets.mjs'], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    const r = spawnSync(process.execPath, ['evals/blind-review/import-judgments.mjs', '--dry-run'], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    assert.equal(r.status, 0, r.stderr || r.stdout);
    const report = JSON.parse((r.stdout || '').trim());
    assert.equal(report.exitClaim, false);
    assert.equal(report.imported, 0);
    assert.equal(report.skippedIncomplete, 20);
  });
});
