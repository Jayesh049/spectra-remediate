/**
 * T-P2-DUAL-PKT — dual-reach packets exist without engExpected leak.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

describe('T-P2 dual-reach packets', () => {
  test('T-P2-DUAL-PKT-01 catalog packets have no engExpected', () => {
    const catalog = JSON.parse(
      fs.readFileSync(path.join(repoRoot, 'evals/dual-reach/case-catalog.json'), 'utf8'),
    );
    assert.equal(catalog.slots.length, 20);
    for (const slot of catalog.slots) {
      const meta = JSON.parse(
        fs.readFileSync(
          path.join(repoRoot, 'evals/dual-reach', slot.packet, 'case-meta.json'),
          'utf8',
        ),
      );
      assert.equal(meta.caseId, slot.caseId);
      assert.equal(meta.expected, undefined);
      assert.equal(meta.engExpected, undefined);
      assert.ok(fs.existsSync(path.join(repoRoot, 'evals/dual-reach', slot.packet, 'project')));
    }
  });

  test('T-P2-DUAL-PKT-02 validate-packets exits 0', () => {
    const r = spawnSync(process.execPath, ['evals/dual-reach/validate-packets.mjs'], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    assert.equal(r.status, 0, r.stderr || r.stdout);
  });

  test('T-P2-DUAL-IMP-01 import dry-run skips incomplete worksheets', () => {
    const exp = spawnSync(process.execPath, ['evals/dual-reach/export-worksheets.mjs'], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    assert.equal(exp.status, 0, exp.stderr || exp.stdout);
    assert.ok(fs.existsSync(path.join(repoRoot, 'evals/dual-reach/out/worksheets/INDEX.md')));
    const slotMeta = JSON.parse(
      fs.readFileSync(
        path.join(repoRoot, 'evals/dual-reach/out/worksheets/slot-01-REA-01/case-meta.json'),
        'utf8',
      ),
    );
    assert.equal(slotMeta.engExpected, undefined);
    assert.equal(slotMeta.expected, undefined);
    const r = spawnSync(process.execPath, ['evals/dual-reach/import-judgments.mjs', '--dry-run'], {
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
