/**
 * Phase 3: the .NET semantics adapter.
 *
 * Two paths are exercised on the same fixtures:
 *   - the TypeScript fallback, which always runs;
 *   - the self-written Roslyn extractor, when `dotnet` and its build output are present.
 * The Roslyn tests are skipped, and say so, when the toolchain is absent: a skipped test is not a pass.
 */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { declaredEndpoints, dotnetVersion, extractorDllPath, extractSemantics, fallbackSemantics, type Semantics, type SemanticsDocument } from '../src/analyzers/dotnet/semantics';
import { ExposureMap } from '../src/traffic/exposureMap';

const FIXTURES = path.join(__dirname, 'fixtures/rules/csharp');

function fixtureFiles(): Record<string, string> {
  const files: Record<string, string> = {};
  for (const name of readdirSync(FIXTURES)) if (name.endsWith('.cs')) files[name] = readFileSync(path.join(FIXTURES, name), 'utf8');
  return files;
}

/** `// ruleid:` and `// ok:` annotations: the line after each carries the sink the comment describes. */
function annotations(files: Record<string, string>): Array<{ file: string; line: number; expectUnsafe: boolean }> {
  const out: Array<{ file: string; line: number; expectUnsafe: boolean }> = [];
  for (const [file, text] of Object.entries(files)) {
    const lines = text.split(/\r?\n/);
    lines.forEach((l, i) => {
      const m = /\/\/\s*(ruleid|ok):/.exec(l);
      if (m) out.push({ file, line: i + 2, expectUnsafe: m[1] === 'ruleid' });
    });
  }
  return out;
}

function compare(document: SemanticsDocument, files: Record<string, string>) {
  const result = { agree: 0, disagree: [] as string[], missing: [] as string[] };
  for (const a of annotations(files)) {
    const sinks = document.sinks.filter((s) => path.basename(s.location.file) === a.file && s.location.line <= a.line && a.line <= s.location.endLine + 1 && Math.abs(s.location.line - a.line) <= 1);
    if (!sinks.length) {
      result.missing.push(`${a.file}:${a.line}`);
      continue;
    }
    const unsafe = sinks.some((s) => s.verdict === 'unsafe');
    if (unsafe === a.expectUnsafe) result.agree += 1;
    else result.disagree.push(`${a.file}:${a.line} expected ${a.expectUnsafe ? 'unsafe' : 'not unsafe'} got ${sinks.map((s) => `${s.api}=${s.verdict}`).join(',')}`);
  }
  return result;
}

describe('TypeScript fallback extractor', () => {
  const files = fixtureFiles();
  const doc = fallbackSemantics(files);

  it('labels itself so nobody mistakes text analysis for compiler facts', () => {
    assert.equal(doc.diagnostics.semanticResolution, 'none');
    assert.match(doc.generator, /ts-fallback/);
    for (const s of doc.sinks) assert.equal(s.resolution, 'syntactic');
    for (const c of doc.controllers) assert.equal(c.resolution, 'syntactic');
  });

  it('reads controllers, routes, verbs and authorization from attributes', () => {
    const users = doc.controllers.find((c) => c.name === 'UsersController');
    assert.ok(users, 'UsersController found');
    assert.equal(users.isApiController, true);
    assert.deepEqual(users.routePrefixes, ['api/[controller]']);
    const search = users.actions.find((a) => a.name === 'Search');
    assert.ok(search);
    assert.deepEqual(search.httpMethods, ['GET']);
    assert.deepEqual(search.routeTemplates, ['/api/Users/search']);
    assert.deepEqual(search.parameters.map((p) => [p.name, p.location, p.valueKind]), [['name', 'query', 'string']]);
    const del = users.actions.find((a) => a.name === 'Delete');
    assert.ok(del);
    assert.deepEqual(del.httpMethods, ['DELETE']);
    assert.deepEqual(del.routeTemplates, ['/api/Users/{id}']);
    assert.equal(del.parameters[0].location, 'path');
    const byEmail = users.actions.find((a) => a.name === 'ByEmail');
    assert.equal(byEmail?.parameters[0].bindingAttribute, 'FromQuery');
  });

  it('reads minimal API endpoints with their bound parameters', () => {
    const lookup = doc.minimalEndpoints.find((e) => e.routeTemplate === '/lookup');
    assert.ok(lookup);
    assert.deepEqual(lookup.httpMethods, ['GET']);
    assert.deepEqual(
      lookup.parameters.map((p) => [p.name, p.location]),
      [
        ['name', 'query'],
        ['conn', 'none'],
      ],
    );
    assert.ok(lookup.sinks.length >= 1, 'the SqlCommand sink is attached to the endpoint');
  });

  it('agrees with every ruleid/ok annotation in the C# fixtures', () => {
    const result = compare(doc, files);
    assert.deepEqual(result.disagree, [], 'verdicts that disagree with the fixture annotation');
    assert.deepEqual(result.missing, [], 'annotated sinks the fallback did not see');
    assert.ok(result.agree >= 40, `agreed on ${result.agree} annotations`);
  });

  it('says how each SQL statement was built and whether caller text reaches it', () => {
    const sql = doc.sinks.filter((s) => s.category === 'sql' && path.basename(s.location.file) === 'UsersController.cs');
    const byLine = new Map(sql.map((s) => [s.location.line, s]));
    assert.equal(byLine.get(23)?.argument.kind, 'concatenation');
    assert.deepEqual(byLine.get(23)?.argument.parameters, ['name']);
    assert.equal(byLine.get(31)?.argument.kind, 'interpolated');
    assert.equal(byLine.get(58)?.argument.parameterized, true);
    assert.equal(byLine.get(58)?.verdict, 'safe');
    assert.equal(byLine.get(62)?.verdict, 'safe', 'int concatenation is not injectable');
    assert.deepEqual(byLine.get(41)?.argument.requestSources, ['Request.Query']);
    assert.deepEqual(byLine.get(41)?.argument.viaLocals, ['sql', 'city']);
    assert.equal(byLine.get(41)?.verdict, 'unsafe');
  });

  it('never copies string literals from startup code into settings', () => {
    const startup = fallbackSemantics({
      'Program.cs': [
        'var builder = WebApplication.CreateBuilder(args);',
        'builder.Services.AddAuthentication("Bearer").AddJwtBearer(options => {',
        '  options.TokenValidationParameters.IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("super-secret-signing-key-value"));',
        '  options.Audience = "spectra-api";',
        '});',
        'builder.Services.AddCors(o => o.AddPolicy("open", p => p.AllowAnyOrigin().AllowAnyHeader()));',
        'builder.Services.AddScoped<IUserRepository, UserRepository>();',
        'builder.Services.AddDbContext<AppDb>(o => o.UseSqlite("Data Source=app.db"));',
        'var app = builder.Build();',
        'app.UseAuthentication();',
        'app.UseAuthorization();',
        'app.MapControllers();',
      ].join('\n'),
    });
    const json = JSON.stringify(startup);
    assert.ok(!json.includes('super-secret-signing-key-value'));
    assert.ok(!json.includes('spectra-api'));
    assert.ok(startup.startup.settings.some((s) => s.path === 'TokenValidationParameters.IssuerSigningKey' && s.value === '<key from string literal>'));
    assert.ok(startup.startup.settings.some((s) => s.path === 'Audience' && /<string, \d+ chars>/.test(s.value)));
    assert.deepEqual(startup.startup.authentication.map((a) => a.kind), ['jwt']);
    assert.deepEqual(startup.startup.middleware.map((m) => m.api), ['UseAuthentication', 'UseAuthorization', 'MapControllers']);
    assert.deepEqual(startup.startup.services.map((s) => [s.lifetime, s.service, s.implementation, s.provider ?? null]), [
      ['scoped', 'IUserRepository', 'UserRepository', null],
      ['scoped', 'AppDb', 'DbContext', 'UseSqlite'],
    ]);
    assert.equal(startup.startup.cors[0]?.allowAnyOrigin, true);
  });

  it('feeds the exposure map as declared endpoints', () => {
    const declared = declaredEndpoints(doc);
    const map = new ExposureMap('lab');
    const { added } = map.mergeSource('localhost', declared);
    assert.equal(added, declared.length);
    const search = map.find('localhost', 'GET', '/api/Users/search');
    assert.ok(search);
    assert.equal(search.discoveredBy, 'source');
    assert.equal(search.handler?.className, 'UsersController');
    assert.equal(search.handler?.methodName, 'Search');
    assert.deepEqual(search.parameters.map((p) => `${p.location}:${p.name}`), ['query:name']);
    assert.ok(map.find('localhost', 'GET', '/lookup'));
    assert.equal(map.find('localhost', 'GET', '/lookup')?.parameters.length, 1, 'the SqlConnection service parameter is not an input');
  });
});

describe('extractSemantics()', () => {
  it('falls back when asked to and says why', async () => {
    const files = fixtureFiles();
    const semantics = await extractSemantics({ files, preferFallback: true });
    assert.equal(semantics.source, 'typescript-fallback');
    assert.equal(semantics.fallbackReason, 'fallback requested');
    assert.ok(semantics.controllers.length >= 4);
  });

  it('falls back when there is nothing for the compiler to read', async () => {
    const semantics = await extractSemantics({ files: { 'index.ts': 'export const x = 1;' } });
    assert.equal(semantics.source, 'typescript-fallback');
    assert.equal(semantics.fallbackReason, 'no C# files');
    assert.equal(semantics.controllers.length, 0);
  });
});

describe('Roslyn extractor through the adapter', async () => {
  const version = await dotnetVersion();
  const dll = extractorDllPath();
  const available = !!version && !!dll;
  const skipReason = !version ? 'dotnet SDK not found on PATH' : !dll ? 'spectra-semantics.dll not built (npm run semantics:build)' : undefined;

  let roslyn: Semantics | undefined;
  const load = async () => (roslyn ??= await extractSemantics({ root: FIXTURES, autoBuild: false, timeoutMs: 240_000 }));

  it('runs the self-written extractor and reports full type resolution', { skip: skipReason }, async () => {
    const semantics = await load();
    assert.equal(semantics.source, 'roslyn', semantics.fallbackReason);
    assert.equal(semantics.diagnostics.semanticResolution, 'full');
    assert.ok(semantics.diagnostics.referenceAssemblies > 50);
    assert.ok(semantics.sinks.every((s) => s.resolution === 'semantic' || s.resolution === 'syntactic'));
  });

  it('agrees with every ruleid/ok annotation in the C# fixtures', { skip: skipReason }, async () => {
    const semantics = await load();
    const result = compare(semantics, fixtureFiles());
    assert.deepEqual(result.disagree, []);
    assert.deepEqual(result.missing, []);
    assert.ok(result.agree >= 40);
  });

  it('materialises in-memory files for the compiler and cleans up', { skip: skipReason }, async () => {
    const semantics = await extractSemantics({ files: fixtureFiles(), autoBuild: false, timeoutMs: 240_000 });
    assert.equal(semantics.source, 'roslyn', semantics.fallbackReason);
    assert.equal(semantics.controllers.length, 5);
    assert.equal(semantics.minimalEndpoints.length, 4);
    const users = semantics.controllers.find((c) => c.name === 'UsersController');
    assert.equal(users?.resolution, 'semantic');
    assert.match(users?.baseType ?? '', /ControllerBase$/);
  });

  it('produces the same endpoints as the fallback, with compiler-grade resolution', { skip: skipReason }, async () => {
    const semantics = await load();
    const fromRoslyn = declaredEndpoints(semantics).map((e) => `${e.method} ${e.routeTemplate}`).sort();
    const fromFallback = declaredEndpoints(fallbackSemantics(fixtureFiles())).map((e) => `${e.method} ${e.routeTemplate}`).sort();
    assert.deepEqual(fromFallback, fromRoslyn);
  });

  if (!available) {
    it('reports why the compiler path was not exercised', () => {
      // Not a failure of the code under test; a fact about this machine.
      assert.ok(skipReason);
      console.warn(`[dotnet-semantics] Roslyn tests skipped: ${skipReason}`);
    });
  }
});
