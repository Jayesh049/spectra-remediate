/**
 * Phase 11: the .NET SQL strategies against the lab's Vulnerable sources and a few hand-written shapes.
 * Every accepted proposal is also run through the guards (scope, parse) exactly as the engine does.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import {
  LineIndex,
  ScopeLocator,
  ScopedFixEngine,
  checkAlone,
  composeFile,
  createDefaultRegistry,
  isAutoApplicable,
  type CodeScope,
  type FixContext,
  type VulnClass,
} from '../src/scoped';

const repo = path.resolve(__dirname, '../../..');
const lab = (rel: string) => fs.readFileSync(path.join(repo, 'labs/DotNetSecurityLab', rel), 'utf8');
const engine = new ScopedFixEngine(createDefaultRegistry());

/** The statement(s) from `fromLine` to `toLine`, the way the api bridge widens a scope over a taint trace. */
function scopeOver(content: string, locator: ScopeLocator, fromLine: number, toLine: number): CodeScope {
  const lines = new LineIndex(content);
  const first = locator.locate({ start: lines.startOf(fromLine), end: lines.endOf(fromLine) });
  const last = locator.locate({ start: lines.startOf(toLine), end: lines.endOf(toLine) });
  return { start: Math.min(first.start, last.start), end: Math.max(first.end, last.end), startLine: Math.min(first.startLine, last.startLine), endLine: Math.max(first.endLine, last.endLine) };
}

function ctxFor(content: string, needle: RegExp, vulnClass: VulnClass, file = 'Controllers/ProductsController.cs', widenFromLine?: number): FixContext {
  const m = new RegExp(needle.source, needle.flags.replace('g', '')).exec(content);
  assert.ok(m, `needle ${needle} not found`);
  const match = { start: m.index, end: m.index + m[0].length };
  const locator = new ScopeLocator(content, 'cs');
  let scope = locator.locate(match);
  if (widenFromLine) scope = scopeOver(content, locator, widenFromLine, scope.endLine);
  return { filePath: file, language: 'cs', content, scope, vulnClass, match, project: { npmDependencies: new Set() } };
}

function fixedText(ctx: FixContext) {
  const result = engine.propose(ctx);
  assert.equal(result.kind, 'fix', result.kind === 'no_safe_fix' ? result.reason : '');
  if (result.kind !== 'fix') throw new Error('unreachable');
  const verdict = checkAlone(ctx, result.proposal);
  assert.ok(verdict.ok, `${verdict.guard}: ${verdict.reason}`);
  const composed = composeFile({ language: 'cs', original: ctx.content, proposals: [{ findingId: 'f', scope: ctx.scope, proposal: result.proposal }] });
  assert.ok(composed.ok);
  return { result, fixed: composed.ok ? composed.fixed : '' };
}

describe('.NET SQL strategies over the lab Vulnerable twin', () => {
  const products = lab('Vulnerable/Controllers/ProductsController.cs');
  const reports = lab('Vulnerable/Controllers/ReportsController.cs');

  test('EF FromSqlRaw concatenation becomes FromSqlInterpolated, SAFE_TO_AUTOFIX at LOW risk', () => {
    const ctx = ctxFor(products, /FromSqlRaw\("SELECT \* FROM Products WHERE Name = '" \+ name \+ "'"\)/, 'ef-raw-sql');
    const { result, fixed } = fixedText(ctx);
    assert.ok(fixed.includes('_db.Products.FromSqlInterpolated($"SELECT * FROM Products WHERE Name = {name}").ToList();'), fixed);
    assert.equal(result.proposal.strategyId, 'ef-interpolated');
    assert.equal(result.proposal.remediationClass, 'SAFE_TO_AUTOFIX');
    assert.equal(result.proposal.compatRisk, 'LOW');
    assert.ok(isAutoApplicable(result.proposal.remediationClass, result.proposal.compatRisk));
    assert.match(result.proposal.controlIntroduced, /bound SQL parameters/);
    assert.ok(result.proposal.validation.length >= 3);
  });

  test('ADO.NET SqliteCommand concatenation gets @sku and an AddWithValue line after the statement', () => {
    const ctx = ctxFor(products, /new SqliteCommand\("SELECT Id, Sku, Name, Category, Price FROM Products WHERE Sku = '" \+ sku \+ "'", connection\)/, 'sql-string-building');
    const { result, fixed } = fixedText(ctx);
    assert.equal(result.proposal.strategyId, 'ado-net-parameters');
    assert.ok(fixed.includes('new SqliteCommand("SELECT Id, Sku, Name, Category, Price FROM Products WHERE Sku = @sku", connection);'), fixed);
    const eol = products.includes('\r\n') ? '\r\n' : '\n';
    assert.ok(fixed.includes(`, connection);${eol}        command.Parameters.AddWithValue("@sku", sku);${eol}        using var reader = command.ExecuteReader();`), fixed);
    assert.equal(result.proposal.remediationClass, 'SAFE_TO_AUTOFIX');
    assert.equal(result.proposal.compatRisk, 'LOW');
  });

  test('Dapper fed by a local built in the same scope: the local is parameterised and the call gets new { category }', () => {
    const ctx = ctxFor(products, /connection\.Query<ProductRow>\(sql\)/, 'sql-string-building', undefined, 51);
    assert.ok(ctx.scope.startLine <= 51 && ctx.scope.endLine >= 52, `scope ${ctx.scope.startLine}-${ctx.scope.endLine}`);
    const { result, fixed } = fixedText(ctx);
    assert.equal(result.proposal.strategyId, 'dapper-parameters');
    assert.ok(fixed.includes('var sql = "SELECT Id, Sku, Name, Category, Price FROM Products WHERE Category = @category";'), fixed);
    assert.ok(fixed.includes('connection.Query<ProductRow>(sql, new { category })'), fixed);
    assert.equal(result.proposal.remediationClass, 'SAFE_TO_AUTOFIX');
  });

  test('Dapper whose SQL local is built outside the scope is refused with guidance rather than guessed', () => {
    const ctx = ctxFor(products, /connection\.Query<ProductRow>\(sql\)/, 'sql-string-building');
    const result = engine.propose(ctx);
    assert.equal(result.kind, 'no_safe_fix');
    if (result.kind === 'no_safe_fix') {
      assert.match(result.reason, /not built inside the flagged scope/);
      assert.match(result.guidance ?? '', /new \{ name = value \}/);
    }
  });

  test('dynamic ORDER BY is MANUAL: refused by every strategy, with allow-list guidance', () => {
    const ctx = ctxFor(products, /FromSqlRaw\("SELECT \* FROM Products ORDER BY " \+ sort\)/, 'ef-raw-sql');
    const result = engine.propose(ctx);
    assert.equal(result.kind, 'no_safe_fix');
    if (result.kind === 'no_safe_fix') {
      assert.match(result.reason, /column identifier in an ORDER BY/);
      assert.match(result.guidance ?? '', /allow-list/);
      assert.equal(result.rejected.length, 2, 'both EF strategies refused');
      assert.ok(result.rejected.every((r) => /ORDER BY/.test(r.reason)));
    }
  });

  test('SqlCommand EXEC with a concatenated argument is parameterised but classed REVIEW_BEFORE_FIX / MEDIUM', () => {
    const ctx = ctxFor(reports, /new SqlCommand\("EXEC dbo\.GetSalesReport " \+ year, connection\)/, 'sql-string-building', 'Controllers/ReportsController.cs');
    const { result, fixed } = fixedText(ctx);
    assert.ok(fixed.includes('new SqlCommand("EXEC dbo.GetSalesReport @year", connection);'), fixed);
    assert.ok(fixed.includes('command.Parameters.AddWithValue("@year", year);'), fixed);
    assert.equal(result.proposal.remediationClass, 'REVIEW_BEFORE_FIX');
    assert.equal(result.proposal.compatRisk, 'MEDIUM');
    assert.equal(isAutoApplicable(result.proposal.remediationClass, result.proposal.compatRisk), false);
    assert.ok(result.proposal.validation.some((v) => /CommandType\.StoredProcedure/.test(v)));
  });
});

describe('.NET SQL strategies on other shapes', () => {
  const file = (body: string) => `using System;\n\npublic class Repo\n{\n    public void Run(string id, string filter, string ids)\n    {\n${body}\n    }\n}\n`;

  test('inline Dapper concatenation', () => {
    const src = file('        var rows = connection.Query<Row>("SELECT * FROM T WHERE Id = " + id).ToList();');
    const { fixed } = fixedText(ctxFor(src, /connection\.Query<Row>\(/, 'sql-string-building', 'Repo.cs'));
    assert.ok(fixed.includes('connection.Query<Row>("SELECT * FROM T WHERE Id = @id", new { id }).ToList();'), fixed);
  });

  test('Dapper with a member-access value names the parameter after the member', () => {
    const src = file('        var rows = connection.Query<Row>("SELECT * FROM T WHERE Id = \'" + request.Id + "\'").ToList();');
    const { fixed } = fixedText(ctxFor(src, /connection\.Query<Row>\(/, 'sql-string-building', 'Repo.cs'));
    assert.ok(fixed.includes('connection.Query<Row>("SELECT * FROM T WHERE Id = @Id", new { Id = request.Id }).ToList();'), fixed);
  });

  test('CommandText assignment form', () => {
    const src = file('        cmd.CommandText = "DELETE FROM T WHERE Id = \'" + id + "\'";');
    const { fixed } = fixedText(ctxFor(src, /cmd\.CommandText/, 'sql-string-building', 'Repo.cs'));
    assert.ok(fixed.includes('cmd.CommandText = "DELETE FROM T WHERE Id = @id";\n        cmd.Parameters.AddWithValue("@id", id);'), fixed);
  });

  test('a command created inline has nowhere to hang parameters and is refused', () => {
    const src = file('        var n = new SqlCommand("DELETE FROM T WHERE Id = " + id, connection).ExecuteNonQuery();');
    const result = engine.propose(ctxFor(src, /new SqlCommand/, 'sql-string-building', 'Repo.cs'));
    assert.equal(result.kind, 'no_safe_fix');
    if (result.kind === 'no_safe_fix') assert.match(result.reason, /created inline/);
  });

  test('a whole WHERE fragment and an expanded IN list are structural, never bound', () => {
    const fragment = file('        var rows = connection.Query<Row>("SELECT * FROM T WHERE " + filter).ToList();');
    const r1 = engine.propose(ctxFor(fragment, /connection\.Query<Row>\(/, 'sql-string-building', 'Repo.cs'));
    assert.equal(r1.kind, 'no_safe_fix');
    if (r1.kind === 'no_safe_fix') assert.match(r1.reason, /whole SQL fragment/);

    const list = file('        var rows = connection.Query<Row>("SELECT * FROM T WHERE Id IN (" + ids + ")").ToList();');
    const r2 = engine.propose(ctxFor(list, /connection\.Query<Row>\(/, 'sql-string-building', 'Repo.cs'));
    assert.equal(r2.kind, 'no_safe_fix');
    if (r2.kind === 'no_safe_fix') assert.match(r2.guidance ?? '', /one parameter per value/);
  });

  test('an unknown provider is refused instead of guessing its placeholder syntax', () => {
    const src = file('        using var command = new OracleCommand("SELECT * FROM T WHERE Id = " + id, connection);');
    const result = engine.propose(ctxFor(src, /new OracleCommand/, 'sql-string-building', 'Repo.cs'));
    assert.equal(result.kind, 'no_safe_fix');
    if (result.kind === 'no_safe_fix') assert.match(result.reason, /OracleCommand is not a provider/);
  });

  test('strategies that do not classify themselves default to REVIEW_BEFORE_FIX / MEDIUM', () => {
    const src = 'const rows = await db.query("SELECT * FROM t WHERE id = " + req.query.id);\n';
    const m = /query\(/.exec(src)!;
    const locator = new ScopeLocator(src, 'js');
    const match = { start: m.index, end: m.index + m[0].length };
    const ctx: FixContext = { filePath: 'a.js', language: 'js', content: src, scope: locator.locate(match), vulnClass: 'sql-string-building', match, project: { npmDependencies: new Set(['pg']) } };
    const result = engine.propose(ctx);
    assert.equal(result.kind, 'fix');
    if (result.kind === 'fix') {
      assert.equal(result.proposal.remediationClass, 'REVIEW_BEFORE_FIX');
      assert.equal(result.proposal.compatRisk, 'MEDIUM');
    }
  });
});
