import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import {
  IntervalSet,
  LineIndex,
  ScopeLocator,
  ScopedFixEngine,
  composeFile,
  createDefaultRegistry,
  declares,
  lexMasks,
  mergeOverlapping,
  rankStrategies,
  runGuards,
  type FixContext,
  type Language,
  type ProposeOptions,
  type VulnClass,
} from '../src/scoped';

const repo = path.resolve(__dirname, '../../..');
const sample = (rel: string) => fs.readFileSync(path.join(repo, 'samples', rel), 'utf8');
const registry = createDefaultRegistry();
const engine = new ScopedFixEngine(registry);

function ctxFor(
  content: string,
  file: string,
  language: Language,
  vulnClass: VulnClass,
  needle: RegExp,
  deps: string[] = [],
  occurrence = 0
): FixContext {
  const re = new RegExp(needle.source, 'g');
  let m: RegExpExecArray | null = null;
  for (let i = 0; (m = re.exec(content)); i++) if (i === occurrence) break;
  assert.ok(m, `needle ${needle} not found`);
  const match = { start: m.index, end: m.index + m[0].length };
  return {
    filePath: file,
    language,
    content,
    scope: new ScopeLocator(content, language).locate(match),
    vulnClass,
    match,
    project: { npmDependencies: new Set(deps) },
  };
}

function fix(ctx: FixContext, opts?: ProposeOptions) {
  const result = engine.propose(ctx, opts);
  if (result.kind !== 'fix') assert.fail(`expected a fix, got no_safe_fix: ${result.reason}`);
  const composed = composeFile({
    language: ctx.language,
    original: ctx.content,
    proposals: [{ findingId: 'f', scope: ctx.scope, proposal: result.proposal }],
  });
  if (!composed.ok) assert.fail(composed.reason);
  return { proposal: result.proposal, fixed: composed.fixed, composed };
}

function refused(ctx: FixContext, opts?: ProposeOptions): string {
  const result = engine.propose(ctx, opts);
  if (result.kind !== 'no_safe_fix') assert.fail(`expected no_safe_fix, got ${result.proposal.strategyId}`);
  return result.reason;
}

describe('LineIndex', () => {
  test('maps offsets to lines and excludes CR from line text', () => {
    const idx = new LineIndex('a\r\nbc\r\n');
    assert.equal(idx.lineCount, 3);
    assert.equal(idx.lineOf(0), 1);
    assert.equal(idx.lineOf(3), 2);
    assert.equal(idx.lineText(1), 'a');
    assert.equal(idx.lineText(2), 'bc');
    assert.equal(idx.endOf(1), 1);
  });
});

describe('lexer', () => {
  test('masks comments and template text but not code inside ${} holes', () => {
    const src = 'const a = `x ${ b /* c */ } y`; // d';
    const masks = lexMasks(src, 'js');
    const kindAt = (needle: string) => masks.find((m) => src.indexOf(needle) >= m.start && src.indexOf(needle) < m.end)?.kind ?? 'code';
    assert.equal(kindAt('x '), 'string');
    assert.equal(kindAt('b '), 'code');
    assert.equal(kindAt('/* c */'), 'comment');
    assert.equal(kindAt('// d'), 'comment');
  });
});

describe('intervals', () => {
  test('IntervalSet membership over merged ranges', () => {
    const set = new IntervalSet([[5, 7], [1, 2], [6, 9]]);
    assert.equal(set.contains(1), true);
    assert.equal(set.contains(3), false);
    assert.equal(set.contains(9), true);
    assert.equal(set.contains(10), false);
  });

  test('mergeOverlapping folds overlapping spans but not touching ones', () => {
    const merged = mergeOverlapping(
      [{ start: 10, end: 20 }, { start: 0, end: 5 }, { start: 15, end: 30 }, { start: 30, end: 31 }],
      (a, b) => ({ start: Math.min(a.start, b.start), end: Math.max(a.end, b.end) })
    );
    assert.deepEqual(merged, [{ start: 0, end: 5 }, { start: 10, end: 30 }, { start: 30, end: 31 }]);
  });
});

describe('ScopeLocator', () => {
  const server = sample('vulnerable-mern/server.js');

  test('a single-line statement', () => {
    const ctx = ctxFor(server, 'server.js', 'js', 'nosql-operator-injection', /find\(req\.query\)/);
    assert.deepEqual([ctx.scope.startLine, ctx.scope.endLine], [9, 9]);
    assert.match(server.slice(ctx.scope.start, ctx.scope.end), /^const users = await .*\.toArray\(\);$/);
  });

  test('a multi-line statement containing the match', () => {
    const ctx = ctxFor(server, 'server.js', 'js', 'nosql-where-injection', /\$where\s*:/);
    assert.deepEqual([ctx.scope.startLine, ctx.scope.endLine], [16, 18]);
  });

  test('knows when a match sits inside a comment', () => {
    const jsx = sample('vulnerable-mern/src/Comment.jsx');
    const loc = new ScopeLocator(jsx, 'jsx');
    assert.equal(loc.isInComment(jsx.indexOf('dangerouslySetInnerHTML')), true);
    assert.equal(loc.isInComment(jsx.indexOf('dangerouslySetInnerHTML', jsx.indexOf('<div'))), false);
  });
});

describe('declares', () => {
  test('recognises declarations and imports, not prefixes', () => {
    assert.equal(declares('function sanitizeMongoFilter(input) {}', 'sanitizeMongoFilter'), true);
    assert.equal(declares("import { Component, SecurityContext } from '@angular/core';", 'SecurityContext'), true);
    assert.equal(declares('function sanitizeMongoFilterX() {}', 'sanitizeMongoFilter'), false);
    assert.equal(declares('const $x = 1;', '$x'), true);
  });
});

describe('NoSQL strategies', () => {
  const server = sample('vulnerable-mern/server.js');
  const operatorCtx = () => ctxFor(server, 'server.js', 'js', 'nosql-operator-injection', /find\(req\.query\)/);

  test('default: wrap in sanitizeMongoFilter, helper added once after the require block', () => {
    const { fixed, composed } = fix(operatorCtx());
    assert.match(fixed, /find\(sanitizeMongoFilter\(req\.query\)\)\.toArray\(\)/);
    assert.equal(fixed.match(/function sanitizeMongoFilter/g)?.length, 1);
    assert.ok(composed.helperBlock);
    assert.ok(fixed.indexOf('function sanitizeMongoFilter') > fixed.indexOf("require('mongoose')"));
    assert.ok(fixed.indexOf('function sanitizeMongoFilter') < fixed.indexOf('const app = express()'));
  });

  test('the sanitize helper keeps benign filters and strips operator injection', () => {
    const { proposal } = fix(operatorCtx());
    const sanitize = new Function(`${proposal.helpers[0].code}; return sanitizeMongoFilter;`)();
    assert.deepEqual(sanitize({ name: 'alice', tags: ['a', 'b'], age: 3 }), { name: 'alice', tags: ['a', 'b'], age: 3 });
    assert.deepEqual(sanitize({ password: { $ne: '' }, $where: '1', name: 'x', list: [{ $gt: 1 }] }), { name: 'x' });
    assert.deepEqual(sanitize(undefined), {});
  });

  test('the inline variant adds no helper and behaves the same', () => {
    const { proposal } = fix(operatorCtx(), { exclude: new Set(['mongo-sanitize-filter']) });
    assert.equal(proposal.strategyId, 'mongo-inline-strip');
    assert.equal(proposal.helpers.length, 0);
    const filter = new Function('req', `return ${proposal.edits[0].text};`);
    assert.deepEqual(filter({ query: { name: 'alice' } }), { name: 'alice' });
    assert.deepEqual(filter({ query: { password: { $ne: '' }, name: 'x' } }), { name: 'x' });
  });

  test('the reject variant throws a 400-tagged error on operators only', () => {
    const { proposal } = fix(operatorCtx(), { exclude: new Set(['mongo-sanitize-filter', 'mongo-inline-strip']) });
    assert.equal(proposal.strategyId, 'mongo-reject-operators');
    const reject = new Function(`${proposal.helpers[0].code}; return rejectMongoOperators;`)();
    assert.deepEqual(reject({ name: 'alice' }), { name: 'alice' });
    assert.throws(() => reject({ age: { $gt: 1 } }), (e: any) => e.statusCode === 400);
  });

  test('legacy defect: $where becomes an equality filter, never find(q)', () => {
    const { fixed } = fix(ctxFor(server, 'server.js', 'js', 'nosql-where-injection', /\$where\s*:/));
    assert.match(fixed, /name: String\(req\.query\.name\),/);
    assert.doesNotMatch(fixed, /\.find\(q\)/);
    assert.doesNotMatch(fixed, /\$where/);
    assert.match(fixed, /const q = \{ name: '' \+ req\.query\.name \};/, "the safe '' + coercion on line 15 must be untouched");
  });

  test('a non-equality $where is refused rather than guessed', () => {
    const src = "db.find({ $where: `this.a > ${req.query.a}` });\n";
    assert.match(refused(ctxFor(src, 'a.js', 'js', 'nosql-where-injection', /\$where/)), /not a simple/);
  });
});

describe('SQL strategies', () => {
  const src = (driverImport: string) =>
    `${driverImport}\napp.get('/u', async (req, res) => {\n  const r = await db.query(\`SELECT * FROM users WHERE id = '\${req.query.id}' AND org = \${req.query.org}\`);\n  res.json(r);\n});\n`;

  test('pg: numbered placeholders, quotes around values dropped', () => {
    const code = src("const { Pool } = require('pg');");
    const { fixed } = fix(ctxFor(code, 'u.js', 'js', 'sql-string-building', /query\(/, ['pg']));
    assert.match(fixed, /db\.query\("SELECT \* FROM users WHERE id = \$1 AND org = \$2", \[req\.query\.id, req\.query\.org\]\)/);
  });

  test('mysql2: positional placeholders', () => {
    const code = src("const mysql = require('mysql2');");
    const { fixed } = fix(ctxFor(code, 'u.js', 'js', 'sql-string-building', /query\(/, ['mysql2']));
    assert.match(fixed, /db\.query\("SELECT \* FROM users WHERE id = \? AND org = \?", \[req\.query\.id, req\.query\.org\]\)/);
  });

  test('unknown driver or a value inside a LIKE pattern is refused', () => {
    assert.match(refused(ctxFor(src(''), 'u.js', 'js', 'sql-string-building', /query\(/)), /Postgres|MySQL/);
    const like = "app.get('/s', (req) => db.query(`SELECT * FROM t WHERE name LIKE '%${req.query.q}%'`));\n";
    assert.match(refused(ctxFor(like, 's.js', 'js', 'sql-string-building', /query\(/, ['pg'])), /LIKE/);
  });
});

describe('EF Core strategies', () => {
  const cs = sample('vulnerable-dotnet/VulnerableQueries.cs');
  const ctx = () => ctxFor(cs, 'VulnerableQueries.cs', 'cs', 'ef-raw-sql', /FromSqlRaw\s*\(/);

  test('legacy defect: interpolated API with the SQL quotes removed', () => {
    const { fixed } = fix(ctx());
    assert.match(fixed, /FromSqlInterpolated\(\$"SELECT \* FROM Users WHERE Name = \{name\}"\)\.ToList\(\)/);
    assert.doesNotMatch(fixed, /'\{name/);
  });

  test('alternative keeps FromSqlRaw with {0} parameters', () => {
    const { fixed } = fix(ctx(), { exclude: new Set(['ef-interpolated']) });
    assert.match(fixed, /FromSqlRaw\("SELECT \* FROM Users WHERE Name = \{0\}", name\)\.ToList\(\)/);
  });

  test('legacy defect: no strategy ever replaces the query with Where(x => true)', () => {
    assert.equal(registry.all().some((s) => s.id === 'ef-linq'), false);
    for (const id of ['ef-interpolated', 'ef-raw-placeholder']) {
      const others = new Set(registry.all().map((s) => s.id).filter((x) => x !== id));
      assert.doesNotMatch(fix(ctx(), { exclude: others }).fixed, /Where\(x => true\)/);
    }
  });
});

describe('XSS strategies', () => {
  test('React: every sink becomes a text child, element and props kept, CRLF preserved', () => {
    const jsx = sample('vulnerable-mern/src/Comment.jsx');
    const div = fix(ctxFor(jsx, 'Comment.jsx', 'jsx', 'react-html-sink', /dangerouslySetInnerHTML/, [], 1));
    assert.match(div.fixed, /return <div>\{String\(html \?\? ''\)\}<\/div>;/);
    const section = fix(ctxFor(jsx, 'Comment.jsx', 'jsx', 'react-html-sink', /dangerouslySetInnerHTML/, [], 2));
    assert.match(section.fixed, /return <section>\{String\(bio \?\? ''\)\}<\/section>;/);
    if (jsx.includes('\r\n')) assert.doesNotMatch(section.fixed, /(?<!\r)\n/);
  });

  test('React: other attributes survive and complex expressions are parenthesised', () => {
    const src = 'export const A = ({ a, b }) => <div className="c" dangerouslySetInnerHTML={{ __html: a || b }} id="x" />;\n';
    const { fixed } = fix(ctxFor(src, 'A.jsx', 'jsx', 'react-html-sink', /dangerouslySetInnerHTML/));
    assert.match(fixed, /<div className="c" id="x">\{String\(\(a \|\| b\) \?\? ''\)\}<\/div>/);
  });

  test('React: an element with children is refused', () => {
    const src = 'export const B = ({ h }) => <p dangerouslySetInnerHTML={{ __html: h }}>child</p>;\n';
    assert.match(refused(ctxFor(src, 'B.jsx', 'jsx', 'react-html-sink', /dangerouslySetInnerHTML/)), /children/);
  });

  test('React: DOMPurify is only offered when the project depends on it', () => {
    const src = "import React from 'react';\nexport const C = ({ h }) => <div dangerouslySetInnerHTML={{ __html: h }} />;\n";
    const ctx = ctxFor(src, 'C.jsx', 'jsx', 'react-html-sink', /dangerouslySetInnerHTML/, ['dompurify']);
    const { fixed } = fix(ctx, { preference: { keepHtml: true } });
    assert.match(fixed, /__html: DOMPurify\.sanitize\(String\(h \?\? ''\)\)/);
    assert.match(fixed, /import React from 'react';\nimport DOMPurify from 'dompurify';/);
    assert.deepEqual(engine.candidateIds(ctxFor(src, 'C.jsx', 'jsx', 'react-html-sink', /dangerouslySetInnerHTML/)), ['jsx-text-child']);
  });

  test('DOM: innerHTML = becomes textContent; += is refused', () => {
    const src = 'function show(el, msg) {\n  el.innerHTML = msg;\n}\n';
    assert.match(fix(ctxFor(src, 'd.js', 'js', 'dom-html-sink', /\.innerHTML\s*=/)).fixed, /el\.textContent = msg;/);
    const append = 'function add(el, msg) {\n  el.innerHTML += msg;\n}\n';
    assert.match(refused(ctxFor(append, 'd.js', 'js', 'dom-html-sink', /\.innerHTML\s*\+=/)), /appends/);
  });

  test('legacy defect: Angular fix sanitizes and never prepends markup to a .ts file', () => {
    const ts = sample('vulnerable-mean/src/unsafe.component.ts');
    const { fixed } = fix(ctxFor(ts, 'unsafe.component.ts', 'ts', 'angular-trust-bypass', /bypassSecurityTrustHtml\s*\(/));
    assert.match(fixed, /this\.sanitizer\.sanitize\(SecurityContext\.HTML, this\.userHtml\(\)\)/);
    assert.match(fixed, /import \{ SecurityContext \} from '@angular\/core';/);
    assert.doesNotMatch(fixed, /<!--/);
  });

  test('Angular: no duplicate import when SecurityContext is already imported', () => {
    const src = "import { Component, SecurityContext } from '@angular/core';\nexport class C {\n  html: any;\n  constructor(private s: any) {\n    this.html = this.s.bypassSecurityTrustHtml(x);\n  }\n}\n";
    const { fixed } = fix(ctxFor(src, 'c.ts', 'ts', 'angular-trust-bypass', /bypassSecurityTrustHtml\s*\(/));
    assert.equal(fixed.match(/SecurityContext \}/g)?.length, 1);
  });

  test('Angular: a SafeHtml-typed target is refused to protect the public interface', () => {
    const src = "import { SafeHtml } from '@angular/platform-browser';\nexport class C {\n  html!: SafeHtml;\n  constructor(private s: any) {\n    this.html = this.s.bypassSecurityTrustHtml(x);\n  }\n}\n";
    assert.match(refused(ctxFor(src, 'c.ts', 'ts', 'angular-trust-bypass', /bypassSecurityTrustHtml\s*\(/)), /SafeHtml/);
  });

  test('Razor: Html.Raw becomes an encoded expression', () => {
    const src = '<div class="bio">@Html.Raw(Model.Bio)</div>\n';
    assert.match(fix(ctxFor(src, 'Bio.cshtml', 'cshtml', 'razor-raw-html', /@Html\.Raw\s*\(/)).fixed, /<div class="bio">@\(Model\.Bio\)<\/div>/);
  });
});

describe('guards', () => {
  const server = sample('vulnerable-mern/server.js');
  const scope = ctxFor(server, 'server.js', 'js', 'nosql-operator-injection', /find\(req\.query\)/).scope;
  const check = (fixed: string, filePath = 'server.js', language: Language = 'js', original = server, scopes = [scope]) =>
    runGuards({ filePath, language, original, fixed, scopes, helperBlock: null });

  test('scope guard rejects any change outside the flagged statement', () => {
    const verdict = check(server.replace('app.listen(5050)', 'app.listen(5051)'));
    assert.equal(verdict.ok, false);
    assert.equal(verdict.guard, 'scope');
  });

  test('parse guard rejects a fix that breaks syntax', () => {
    const verdict = check(server.replace('find(req.query)', 'find(sanitizeMongoFilter(req.query)'));
    assert.equal(verdict.ok, false);
    assert.equal(verdict.guard, 'parse');
  });

  test('exports guard rejects a changed public signature', () => {
    const jsx = sample('vulnerable-mern/src/Comment.jsx');
    const s = ctxFor(jsx, 'Comment.jsx', 'jsx', 'react-html-sink', /export function Comment/).scope;
    const verdict = check(jsx.replace('export function Comment({ html })', 'export function Comment({ html }, extra)'), 'Comment.jsx', 'jsx', jsx, [s]);
    assert.equal(verdict.ok, false);
    assert.equal(verdict.guard, 'exports');
  });

  test('an in-scope fix passes every guard', () => {
    assert.equal(check(server.replace('find(req.query)', 'find(sanitize(req.query))')).ok, true);
  });
});

describe('composer', () => {
  test('two findings in one file compose; the helper keeps one blank line either side', () => {
    const src = "const express = require('express');\nconst app = express();\napp.get('/a', (req, res) => { db.find(req.query); });\napp.get('/b', (req, res) => { db.findOne(req.body); });\n";
    const a = ctxFor(src, 's.js', 'js', 'nosql-operator-injection', /find\(req\.query\)/);
    const b = ctxFor(src, 's.js', 'js', 'nosql-operator-injection', /findOne\(req\.body\)/);
    const pa = engine.propose(a);
    const pb = engine.propose(b);
    assert.ok(pa.kind === 'fix' && pb.kind === 'fix');
    const composed = composeFile({
      language: 'js',
      original: src,
      proposals: [
        { findingId: 'a', scope: a.scope, proposal: pa.proposal },
        { findingId: 'b', scope: b.scope, proposal: pb.proposal },
      ],
    });
    if (!composed.ok) assert.fail(composed.reason);
    assert.equal(composed.fixed.match(/function sanitizeMongoFilter/g)?.length, 1);
    assert.match(composed.fixed, /require\('express'\);\n\nfunction sanitizeMongoFilter/);
    assert.match(composed.fixed, /\n}\n\nconst app = express\(\);/);
    assert.match(composed.fixed, /db\.find\(sanitizeMongoFilter\(req\.query\)\)/);
    assert.match(composed.fixed, /db\.findOne\(sanitizeMongoFilter\(req\.body\)\)/);
  });

  test('a CRLF file stays CRLF after a helper is inserted', () => {
    const src = "const x = require('y');\r\napp.get('/a', (req, res) => { db.find(req.query); });\r\n";
    const { fixed } = fix(ctxFor(src, 'c.js', 'js', 'nosql-operator-injection', /find\(req\.query\)/));
    assert.doesNotMatch(fixed, /(?<!\r)\n/);
  });

  test('edits outside their own scope are refused', () => {
    const src = "db.find(req.query);\nother();\n";
    const ctx = ctxFor(src, 'o.js', 'js', 'nosql-operator-injection', /find\(req\.query\)/);
    const out = composeFile({
      language: 'js',
      original: src,
      proposals: [{
        findingId: 'x',
        scope: ctx.scope,
        proposal: { strategyId: 's', strategyTitle: 's', edits: [{ start: src.indexOf('other'), end: src.indexOf('other') + 5, text: 'x' }], helpers: [], summary: '', whySafer: '' },
      }],
    });
    assert.equal(out.ok, false);
  });
});

describe('feedback ranking', () => {
  const ids = (pref: Parameters<typeof rankStrategies>[1]) =>
    rankStrategies(registry.all().filter((s) => s.vulnClasses.includes('nosql-operator-injection')), pref).map((s) => s.id);

  test('default order is least behavior change first', () => {
    assert.deepEqual(ids({}), ['mongo-sanitize-filter', 'mongo-inline-strip', 'mongo-reject-operators']);
  });

  test('avoiding helpers promotes the inline strategy', () => {
    assert.equal(ids({ avoidHelpers: true })[0], 'mongo-inline-strip');
  });

  test('stricter promotes rejecting input; avoiding rejection demotes it', () => {
    assert.equal(ids({ stricter: true })[0], 'mongo-reject-operators');
    assert.equal(ids({ stricter: true, avoidRejectingInput: true }).at(-1), 'mongo-reject-operators');
  });
});
