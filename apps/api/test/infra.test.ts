/**
 * Coverage wave 4 starter: infrastructure misconfiguration fixtures.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { INFRA_RULES, infraOf, scanInfra } from '../src/services/scan/infra';
import { scanFile } from '../src/services/scan/sast';

const FIXTURES = path.join(__dirname, 'fixtures', 'infra');

function expectationsOf(source: string): Array<{ line: number; ruleId: string; mustFire: boolean }> {
  const lines = source.split(/\r?\n/);
  const out: Array<{ line: number; ruleId: string; mustFire: boolean }> = [];
  const commentLine = /^\s*(?:#|\/\/|<!--)/;
  for (let i = 0; i < lines.length; i++) {
    const match = /(?:#|\/\/|<!--)\s*(ruleid|ok):\s*([\w.-]+)/.exec(lines[i]);
    if (!match) continue;
    let target = i + 1;
    while (target < lines.length && (!lines[target].trim() || commentLine.test(lines[target]))) target += 1;
    out.push({ line: target + 1, ruleId: match[2], mustFire: match[1] === 'ruleid' });
  }
  return out;
}

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else out.push(full);
  }
  return out.sort();
}

describe('T-P1-INFRA wave 4 starter', () => {
  test('infra rules carry catalogue metadata', () => {
    assert.ok(INFRA_RULES.length >= 15);
    for (const rule of INFRA_RULES) {
      assert.ok(rule.id.startsWith('aise.infra.'));
      assert.ok(rule.cwe.length > 0);
      assert.ok(rule.owasp.length > 0);
      assert.ok(rule.remediation.length > 20);
    }
  });

  test('path detection covers Dockerfile, compose, GHA, terraform, k8s folders', () => {
    assert.equal(infraOf('Dockerfile'), 'dockerfile');
    assert.equal(infraOf('docker-compose.yml'), 'compose');
    assert.equal(infraOf('.github/workflows/ci.yml'), 'gha');
    assert.equal(infraOf('infra/public.tf'), 'terraform');
    assert.equal(infraOf('k8s/pod.yaml'), 'kubernetes');
    assert.equal(infraOf('appsettings.Development.json'), 'appsettings');
    assert.equal(infraOf('web.config'), 'webconfig');
    assert.equal(infraOf('nginx.conf'), 'nginx');
    assert.equal(infraOf('deploy/nginx/app.conf'), 'nginx');
    assert.equal(infraOf('iis/applicationHost.snippet.config'), 'iis');
    assert.equal(infraOf('applicationHost.config'), 'iis');
  });

  for (const file of fs.existsSync(FIXTURES) ? walk(FIXTURES) : []) {
    const relative = path.relative(FIXTURES, file).replace(/\\/g, '/');
    test(`fixture ${relative}`, () => {
      const source = fs.readFileSync(file, 'utf8');
      const relPath = `infra/${relative}`;
      const findings = scanFile(relPath, source);
      const viaScanInfra = scanInfra(relPath, source);
      assert.deepEqual(
        findings.map((f) => `${f.location.startLine}:${f.ruleId}`).sort(),
        viaScanInfra.map((f) => `${f.location.startLine}:${f.ruleId}`).sort(),
      );

      const expectations = expectationsOf(source);
      assert.ok(expectations.length > 0, 'fixture has annotations');

      const byLine = new Map<string, number>();
      for (const finding of findings) {
        const key = `${finding.location.startLine}:${finding.ruleId}`;
        byLine.set(key, (byLine.get(key) ?? 0) + 1);
      }

      const problems: string[] = [];
      for (const e of expectations) {
        const count = byLine.get(`${e.line}:${e.ruleId}`) ?? 0;
        if (e.mustFire && count !== 1) problems.push(`line ${e.line}: expected one ${e.ruleId}, got ${count}`);
        if (!e.mustFire && count !== 0) problems.push(`line ${e.line}: expected no ${e.ruleId}, got ${count}`);
      }
      const annotated = new Set(expectations.map((e) => `${e.line}:${e.ruleId}`));
      for (const finding of findings) {
        const key = `${finding.location.startLine}:${finding.ruleId}`;
        if (!annotated.has(key)) problems.push(`line ${finding.location.startLine}: unexpected ${finding.ruleId}`);
      }
      assert.deepEqual(problems, [], problems.join('\n'));
    });
  }
});
