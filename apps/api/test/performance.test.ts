/**
 * T-P1-PERF: a repository the size of a real one finishes in time.
 *
 * The source documents set the gate at a hundred thousand lines in under ten minutes for a full
 * scan, and under three minutes for a pull request. The numbers here are measured on whatever
 * machine runs the tests, so the assertion is deliberately loose: it catches a scanner that has
 * become quadratic, not a slow laptop.
 */
import assert from 'node:assert/strict';
import { before, describe, test } from 'node:test';

type Mods = { pipeline: typeof import('../src/services/scan/pipeline') };
let m: Mods;

/** A synthetic repository: ordinary code, a few real problems, one enormous minified bundle. */
function buildRepository(files: number, linesPerFile: number): Record<string, string> {
  const repository: Record<string, string> = {};

  for (let i = 0; i < files; i++) {
    const lines: string[] = [
      "const express = require('express');",
      'const app = express();',
      '',
      `// module ${i}`,
    ];
    for (let l = 0; l < linesPerFile; l++) {
      if (l % 50 === 0) {
        lines.push(`app.get('/item-${i}-${l}', (req, res) => {`);
        lines.push(`  const id = Number(req.query.id);`);
        lines.push(`  db.query('SELECT * FROM items WHERE id = $1', [id], (err, rows) => res.json(rows));`);
        lines.push('});');
        continue;
      }
      lines.push(`function helper_${i}_${l}(value) { return value * ${l}; }`);
    }
    // One real problem in every twentieth file, so the scan has something to find.
    if (i % 20 === 0) {
      lines.push(`app.get('/search-${i}', (req, res) => {`);
      lines.push(`  db.query('SELECT * FROM items WHERE name = ' + req.query.name, (err, rows) => res.json(rows));`);
      lines.push('});');
    }
    repository[`src/module-${i}.js`] = lines.join('\n');
  }

  repository['package.json'] = '{"name":"big","version":"1.0.0"}';
  repository['dist/bundle.min.js'] = `const a='${'x'.repeat(3 * 1024 * 1024)}';`;
  return repository;
}

before(async () => {
  m = { pipeline: await import('../src/services/scan/pipeline') };
});

describe('T-P1-PERF how long a scan takes', () => {
  test('T-P1-PERF-01 a hundred thousand lines are scanned well inside the deadline', () => {
    const files = buildRepository(400, 250);
    const lines = Object.values(files).reduce((sum, content) => sum + content.split('\n').length, 0);
    assert.ok(lines >= 100_000, `${lines} lines`);

    const started = Date.now();
    const result = m.pipeline.analyseFiles({
      tenantId: 't',
      projectId: 'p',
      commitSha: 'a'.repeat(40),
      trigger: 'manual',
      files,
    });
    const elapsed = Date.now() - started;

    // The gate is ten minutes. Anything near that here means something has gone quadratic.
    assert.ok(elapsed < 120_000, `${lines} lines took ${elapsed} ms`);
    assert.ok(result.findings.length >= 20, `${result.findings.length} findings`);
    // Build output is recognised before any analyser sees it, and the coverage report says why.
    assert.equal(result.coverage.skipped.vendored, 1, 'the minified bundle was left out');
    assert.deepEqual(result.coverage.examples.vendored, ['dist/bundle.min.js']);

    console.log(`  ${lines} lines in ${elapsed} ms (${Math.round(lines / Math.max(1, elapsed / 1000))} lines per second)`);
  });

  test('T-P1-PERF-02 a pull request sized change is quick', () => {
    const files = buildRepository(20, 100);
    const started = Date.now();
    const result = m.pipeline.analyseFiles({
      tenantId: 't',
      projectId: 'p',
      commitSha: 'b'.repeat(40),
      trigger: 'pull_request',
      files,
    });
    const elapsed = Date.now() - started;

    assert.ok(elapsed < 20_000, `a pull request took ${elapsed} ms`);
    assert.ok(result.findings.length >= 1);
    console.log(`  pull request sized change in ${elapsed} ms`);
  });

  test('an empty repository, and one with no code we read, both finish and say so', () => {
    const empty = m.pipeline.analyseFiles({
      tenantId: 't',
      projectId: 'p',
      commitSha: 'c'.repeat(40),
      trigger: 'manual',
      files: {},
    });
    assert.deepEqual(empty.findings, []);

    const noCode = m.pipeline.analyseFiles({
      tenantId: 't',
      projectId: 'p',
      commitSha: 'd'.repeat(40),
      trigger: 'manual',
      files: { 'README.md': '# hello', 'docs/guide.md': 'nothing here' },
    });
    assert.deepEqual(noCode.findings, []);
    assert.equal(noCode.stats.analysedFiles, 0);

    const nothing = m.pipeline.emptyRepositoryFinding();
    assert.equal(nothing[0].severity, 'info');
    assert.match(nothing[0].message, /says nothing about the code/);
  });
});
