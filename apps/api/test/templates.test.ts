/**
 * T-P1B-TPL: server-side templates, where they write a value out without escaping it.
 *
 * Same annotations as the rule fixtures: `ruleid: <id>` means the next line must produce exactly that
 * finding, `ok: <id>` means none. Template comments carry them (`<%# %>`, `//-`, `{{!-- --}}`, `@* *@`).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { before, describe, test } from 'node:test';

let templates: typeof import('../src/services/scan/templates');
let types: typeof import('../src/services/scan/rules/types');
let inventory: typeof import('../src/services/scan/inventory');

const FIXTURES = path.join(__dirname, 'fixtures', 'templates');

function fixtures(): string[] {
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

function expectationsOf(source: string): Array<{ line: number; ruleId: string; mustFire: boolean }> {
  const lines = source.split('\n');
  const out: Array<{ line: number; ruleId: string; mustFire: boolean }> = [];
  for (let i = 0; i < lines.length; i++) {
    const match = /(?:#|\/\/-?|\{\{--|<%#)\s*(ruleid|ok):\s*([\w.-]+)/.exec(lines[i]);
    if (!match) continue;
    out.push({ line: i + 2, ruleId: match[2], mustFire: match[1] === 'ruleid' });
  }
  return out;
}

before(async () => {
  templates = await import('../src/services/scan/templates');
  types = await import('../src/services/scan/rules/types');
  inventory = await import('../src/services/scan/inventory');
});

describe('T-P1B-TPL templates', () => {
  test('the template rules carry the metadata a finding needs', () => {
    assert.deepEqual(types.checkRuleMetadata(templates.TEMPLATE_RULES), []);
  });

  for (const file of fixtures()) {
    const relative = path.relative(FIXTURES, file).replace(/\\/g, '/');
    test(`fixture ${relative}`, () => {
      const source = fs.readFileSync(file, 'utf8');
      const findings = templates.scanTemplate(relative, source);
      const expectations = expectationsOf(source);
      assert.ok(expectations.length > 0, 'the fixture has annotations');
      const problems: string[] = [];
      for (const e of expectations) {
        const count = findings.filter((f) => f.location.startLine === e.line && f.ruleId === e.ruleId).length;
        if (e.mustFire && count !== 1) problems.push(`line ${e.line}: expected one ${e.ruleId}, got ${count}`);
        if (!e.mustFire && count !== 0) problems.push(`line ${e.line}: expected no ${e.ruleId}, got ${count}`);
      }
      const annotated = new Set(expectations.map((e) => `${e.line}:${e.ruleId}`));
      for (const f of findings) if (!annotated.has(`${f.location.startLine}:${f.ruleId}`)) problems.push(`line ${f.location.startLine}: unexpected ${f.ruleId}`);
      assert.deepEqual(problems, [], problems.join('\n'));
    });
  }

  test('templates count as analysed in the coverage report, under their own name', () => {
    for (const [file, name] of [
      ['views/a.ejs', 'EJS'],
      ['views/a.pug', 'Pug'],
      ['views/a.hbs', 'Handlebars'],
      ['Views/Home/Index.cshtml', 'Razor'],
      ['Pages/Bio.razor', 'Razor'],
      ['views/a.blade.php', 'Blade'],
      ['views/a.html.erb', 'ERB'],
    ]) {
      assert.deepEqual(inventory.classifyPath(file), { kind: 'code', language: name, analysed: true }, file);
    }
  });
});
