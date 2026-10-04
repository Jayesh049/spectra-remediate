/**
 * T-P1-RUL: every rule is proved by fixtures.
 *
 * A fixture file marks the line before each case: `ruleid: <id>` means the next line must produce
 * exactly that finding, `ok: <id>` means it must produce none. The safe cases carry the weight:
 * a rule that fires on everything is worse than no rule, because people stop reading the output.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { before, describe, test } from 'node:test';

type Mods = {
  sast: typeof import('../src/services/scan/sast');
  catalog: typeof import('../src/services/scan/rules/catalog');
  types: typeof import('../src/services/scan/rules/types');
};

let m: Mods;
const FIXTURES = path.join(__dirname, 'fixtures', 'rules');

interface Expectation {
  line: number;
  ruleId: string;
  mustFire: boolean;
}

/** Read `ruleid:` and `ok:` annotations. Each applies to the first code line after it. */
function expectationsOf(source: string): Expectation[] {
  const lines = source.split('\n');
  const out: Expectation[] = [];

  for (let i = 0; i < lines.length; i++) {
    const match = /(?:#|\/\/)\s*(ruleid|ok):\s*([\w.-]+)/.exec(lines[i]);
    if (!match) continue;
    let target = i + 1;
    while (target < lines.length && (!lines[target].trim() || /^\s*(?:#|\/\/)/.test(lines[target]))) target += 1;
    out.push({ line: target + 1, ruleId: match[2], mustFire: match[1] === 'ruleid' });
  }
  return out;
}

function fixtureFiles(): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else out.push(full);
    }
  };
  walk(FIXTURES);
  return out.sort();
}

before(async () => {
  m = {
    sast: await import('../src/services/scan/sast'),
    catalog: await import('../src/services/scan/rules/catalog'),
    types: await import('../src/services/scan/rules/types'),
  };
});

describe('T-P1-RUL the rule pack', () => {
  test('T-P1-RUL-03 every rule carries the metadata a finding needs', () => {
    const problems = m.types.checkRuleMetadata(m.catalog.ALL_RULES);
    assert.deepEqual(problems, [], problems.map((p) => `${p.ruleId}: ${p.problem}`).join('\n'));
    assert.ok(m.catalog.ALL_RULES.length >= 10, `${m.catalog.ALL_RULES.length} rules`);
  });

  test('every rule has fixtures, and every fixture names a real rule', () => {
    const annotated = new Set<string>();
    for (const file of fixtureFiles()) {
      for (const e of expectationsOf(fs.readFileSync(file, 'utf8'))) annotated.add(e.ruleId);
    }
    const known = new Set(m.catalog.ALL_RULES.map((r) => r.id));

    for (const id of known) assert.ok(annotated.has(id), `${id} has no fixture`);
    for (const id of annotated) assert.ok(known.has(id), `a fixture names ${id}, which is not a rule`);
  });

  for (const file of fs.existsSync(FIXTURES) ? fixtureFilesSync() : []) {
    const relative = path.relative(FIXTURES, file).replace(/\\/g, '/');

    test(`T-P1-RUL-01 ${relative}`, () => {
      const source = fs.readFileSync(file, 'utf8');
      const findings = m.sast.scanFile(relative, source);
      const expectations = expectationsOf(source);
      assert.ok(expectations.length > 0, 'the fixture has annotations');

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

      // Anything reported on a line with no annotation is noise the fixture did not ask for.
      const annotatedLines = new Set(expectations.map((e) => `${e.line}:${e.ruleId}`));
      for (const finding of findings) {
        const key = `${finding.location.startLine}:${finding.ruleId}`;
        if (!annotatedLines.has(key)) problems.push(`line ${finding.location.startLine}: unexpected ${finding.ruleId}`);
      }

      assert.deepEqual(problems, [], problems.join('\n'));
    });
  }

  test('T-P1-RUL-02 flipping an annotation makes the run fail', () => {
    const file = path.join(FIXTURES, 'python', 'sqli.py');
    const source = fs.readFileSync(file, 'utf8');
    const mutated = source.replace('# ok: aise.python.sqli.tainted-sql-string', '# ruleid: aise.python.sqli.tainted-sql-string');
    assert.notEqual(mutated, source, 'the fixture has a safe case to flip');

    const findings = m.sast.scanFile('python/sqli.py', mutated);
    const expectations = expectationsOf(mutated);
    const counts = new Map<string, number>();
    for (const f of findings) {
      const key = `${f.location.startLine}:${f.ruleId}`;
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }

    const missed = expectations.filter((e) => e.mustFire && (counts.get(`${e.line}:${e.ruleId}`) ?? 0) !== 1);
    assert.ok(missed.length > 0, 'a mutated annotation is caught rather than quietly passing');
  });

  test('findings carry what a reviewer needs', () => {
    const source = fs.readFileSync(path.join(FIXTURES, 'python', 'sqli.py'), 'utf8');
    const finding = m.sast.scanFile('python/sqli.py', source)[0];

    assert.equal(finding.kind, 'sast');
    assert.equal(finding.ruleId, 'aise.python.sqli.tainted-sql-string');
    assert.deepEqual(finding.cwe, [89]);
    assert.ok(finding.owasp[0].startsWith('A'));
    assert.ok(finding.remediation.length > 20);
    assert.ok(finding.snippet.includes('execute'));
    assert.ok(finding.trace.length >= 2, 'a trace from the source to the sink');
    assert.match(finding.trace[0].label, /source/);
    assert.match(finding.trace[finding.trace.length - 1].label, /sink/);
  });

  test('an algorithm read from a .properties file is judged by the value configured there', () => {
    const java = [
      'public class Crypto {',
      '  public javax.crypto.Cipher cipher(java.util.Properties props) throws Exception {',
      '    String algorithm = props.getProperty("cryptoAlg", "DES/ECB/PKCS5Padding");',
      '    return javax.crypto.Cipher.getInstance(algorithm);',
      '  }',
      '}',
    ].join('\n');
    const weak = (files: Record<string, string>) =>
      m.sast.scanFiles(files).findings.filter((f) => f.ruleId === 'aise.generic.crypto.weak-cipher').length;

    // No properties: the default written in the code is what runs.
    assert.equal(weak({ 'src/Crypto.java': java }), 1);
    // The configured value wins over the default, in both directions.
    assert.equal(weak({ 'src/Crypto.java': java, 'src/main/resources/app.properties': 'cryptoAlg=AES/GCM/NoPadding\n' }), 0);
    assert.equal(weak({ 'src/Crypto.java': java.replace('DES/ECB/PKCS5Padding', 'AES/GCM/NoPadding'), 'app.properties': '# weak\ncryptoAlg = DESede/ECB/PKCS5Padding\n' }), 1);
  });

  test('a file the rules do not cover is skipped, and a huge file is left alone', () => {
    assert.deepEqual(m.sast.scanFile('README.md', 'nothing to see'), []);

    const huge = `const a = '${'x'.repeat(2 * 1024 * 1024)}';\n`;
    const result = m.sast.scanFiles({ 'bundle.min.js': huge }, { ...defaultLimits(), maxAnalysisFileBytes: 1024 * 1024 });
    assert.equal(result.stats.skipped, 1);
    assert.equal(result.findings.length, 0);
  });
});

function defaultLimits() {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  return require('../src/services/scan/limits').DEFAULT_LIMITS;
}

function fixtureFilesSync(): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else out.push(full);
    }
  };
  walk(FIXTURES);
  return out.sort();
}
