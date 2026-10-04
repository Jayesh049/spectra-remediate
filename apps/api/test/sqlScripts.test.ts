/**
 * SQL scripts (coverage wave 1, 28 Sep 2026): stored procedures that run SQL built from their own
 * parameters, in T-SQL, MySQL and PostgreSQL. Same annotations as the rule fixtures, written as
 * SQL comments: `-- ruleid: <id>` means the next code line must produce that finding, `-- ok: <id>`
 * means it must not.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { before, describe, test } from 'node:test';

type Mods = {
  sql: typeof import('../src/services/scan/sqlScripts');
  sast: typeof import('../src/services/scan/sast');
  inventory: typeof import('../src/services/scan/inventory');
  types: typeof import('../src/services/scan/rules/types');
};

let m: Mods;
const FIXTURES = path.join(__dirname, 'fixtures', 'sql');

function expectationsOf(source: string) {
  const lines = source.split(/\r?\n/);
  const out: Array<{ line: number; ruleId: string; mustFire: boolean }> = [];
  for (let i = 0; i < lines.length; i++) {
    const match = /--\s*(ruleid|ok):\s*([\w.-]+)/.exec(lines[i]);
    if (!match) continue;
    let target = i + 1;
    while (target < lines.length && (!lines[target].trim() || /^\s*--/.test(lines[target]))) target += 1;
    out.push({ line: target + 1, ruleId: match[2], mustFire: match[1] === 'ruleid' });
  }
  return out;
}

before(async () => {
  m = {
    sql: await import('../src/services/scan/sqlScripts'),
    sast: await import('../src/services/scan/sast'),
    inventory: await import('../src/services/scan/inventory'),
    types: await import('../src/services/scan/rules/types'),
  };
});

describe('SQL scripts', () => {
  for (const name of fs.readdirSync(FIXTURES).filter((f) => f.endsWith('.sql')).sort()) {
    test(`fixture ${name}`, () => {
      const source = fs.readFileSync(path.join(FIXTURES, name), 'utf8');
      const findings = m.sql.scanSqlScript(name, source);
      const expectations = expectationsOf(source);
      assert.ok(expectations.length > 0);

      const problems: string[] = [];
      for (const e of expectations) {
        const count = findings.filter((f) => f.location.startLine === e.line && f.ruleId === e.ruleId).length;
        if (e.mustFire && count !== 1) problems.push(`line ${e.line}: expected one ${e.ruleId}, got ${count}`);
        if (!e.mustFire && count !== 0) problems.push(`line ${e.line}: expected no ${e.ruleId}, got ${count}`);
      }
      const annotated = new Set(expectations.map((e) => `${e.line}:${e.ruleId}`));
      for (const f of findings) {
        if (!annotated.has(`${f.location.startLine}:${f.ruleId}`)) problems.push(`line ${f.location.startLine}: unexpected ${f.ruleId}`);
      }
      assert.deepEqual(problems, [], problems.join('\n'));
    });
  }

  test('a finding names the parameter it came from and where', () => {
    const source = fs.readFileSync(path.join(FIXTURES, 'procedures_tsql.sql'), 'utf8');
    const [first] = m.sql.scanSqlScript('procedures_tsql.sql', source);
    assert.equal(first.cwe[0], 89);
    assert.equal(first.trace.length, 2);
    assert.match(first.trace[0].label, /source: parameter @name of dbo\.SearchCustomers/);
    assert.match(first.trace[1].label, /sink: EXEC/);
  });

  test('the rule carries the metadata every rule needs, apart from a scanner language', () => {
    const problems = m.types.checkRuleMetadata([m.sql.SQL_RULE]).filter((p) => p.problem !== 'no language');
    assert.deepEqual(problems, []);
  });

  test('a .sql file is analysed code in the coverage report, and runs in a full scan', () => {
    assert.deepEqual(m.inventory.classifyPath('db/procs.sql'), { kind: 'code', language: 'SQL', analysed: true });
    const source = fs.readFileSync(path.join(FIXTURES, 'procedures_mysql.sql'), 'utf8');
    const result = m.sast.scanFiles({ 'db/procedures_mysql.sql': source });
    assert.equal(result.findings.filter((f) => f.ruleId === 'aise.sql.sqli.dynamic-sql').length, 1);
  });
});
