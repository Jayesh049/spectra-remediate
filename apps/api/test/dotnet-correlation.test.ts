/**
 * Section 7: runtime <-> source correlation over a layered fixture
 * (controller -> service -> interface -> repository -> SQL sink, plus a sink nobody can reach).
 *
 * The fallback extractor is exercised always; the Roslyn extractor when the toolchain is present.
 */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  buildSourceGraph,
  correlateEndpoint,
  correlateLocation,
  correlateMap,
  correlationEvidence,
  reachableSinks,
  routesReaching,
  webConfigFacts,
  type SourceGraph,
} from '../src/analyzers/dotnet/correlation';
import { dotnetVersion, extractorDllPath, extractSemantics, fallbackSemantics } from '../src/analyzers/dotnet/semantics';
import { calculateConfidence } from '../src/security-core';
import type { Endpoint, HttpSecurityRequest } from '../src/security-core/models';
import { ExposureMap } from '../src/traffic/exposureMap';

const ROOT = path.join(__dirname, 'fixtures/correlation');

function readTree(dir: string, base = dir): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) Object.assign(out, readTree(full, base));
    else out[path.relative(base, full).replace(/\\/g, '/')] = readFileSync(full, 'utf8');
  }
  return out;
}

const files = readTree(ROOT);
const SINK_LINE = 34; // FromSqlRaw in UserRepository.FindByName
const SAFE_LINE = 40; // FromSqlInterpolated in UserRepository.FindById
const DEAD_LINE = 54; // ExecuteSqlRaw in Maintenance.Purge

function observedEndpoint(method: HttpSecurityRequest['method'], pathTemplate: string, hits: number, authentication: Endpoint['authentication']): Endpoint {
  const map = new ExposureMap('lab');
  let endpoint!: Endpoint;
  for (let i = 0; i < hits; i++) {
    const request: HttpSecurityRequest = {
      id: `r${i}`,
      observedAt: new Date().toISOString(),
      source: 'observer',
      method,
      scheme: 'http',
      host: 'localhost',
      port: 5001,
      path: pathTemplate.replace('{id}', '7'),
      routeTemplate: pathTemplate,
      headers: {},
      parameters: [],
      authentication: { scheme: authentication === 'anonymous' ? 'none' : 'bearer', authenticated: authentication !== 'anonymous' },
      session: { cookieNames: [] },
      body: { kind: 'none', bytes: 0 },
    } as HttpSecurityRequest;
    endpoint = map.observe(request, { requestId: request.id, statusCode: 200, headers: {}, bytes: 10, durationMs: 1 }).endpoint;
  }
  endpoint.authentication = authentication;
  return endpoint;
}

function assertChain(graph: SourceGraph, label: string) {
  describe(label, () => {
    it('follows GET /api/users/search down to the FromSqlRaw sink', () => {
      const result = correlateEndpoint(graph, { method: 'GET', routeTemplate: '/api/users/search' });
      assert.ok(result, 'the observed route matches a declared one');
      const kinds = result.chain.map((s) => `${s.kind}:${s.name}`);
      assert.ok(kinds.includes('controller:UsersController'), kinds.join(' | '));
      assert.ok(kinds.includes('action:Search'));
      assert.ok(kinds.includes('service:UserService.Search'));
      assert.ok(kinds.includes('repository:UserRepository.FindByName'));
      assert.ok(kinds.some((k) => k.startsWith('sink:sql: FromSqlRaw')));
      assert.ok(kinds.includes('layer:middleware'));
      assert.ok(kinds.includes('layer:IIS web.config'));
      assert.equal(result.sinks.length, 1, 'only the sink on this path, not the safe one or the dead one');
      assert.equal(result.sinks[0].sink.verdict, 'unsafe');
      assert.equal(result.sinks[0].depth, 2);
      const flow = result.parameterFlows.find((f) => f.parameter === 'name');
      assert.ok(flow, 'the query parameter is known to reach the sink');
      assert.deepEqual(flow.via, ['UserService.Search', 'UserRepository.FindByName']);
    });

    it('the anonymous route reaches only the parameterised sink', () => {
      const result = correlateEndpoint(graph, { method: 'GET', routeTemplate: '/api/users/42' });
      assert.ok(result, 'a concrete path matches the {id} template');
      assert.equal(result.declared.authentication, 'anonymous');
      assert.equal(result.sinks.length, 1);
      assert.equal(result.sinks[0].sink.api, 'FromSqlInterpolated');
      assert.equal(result.sinks[0].sink.verdict, 'safe');
    });

    it('walks backwards from the weak line to the route, and knows when the route was observed', () => {
      const declaredOnly = correlateLocation(graph, { file: 'Data/UserRepository.cs', line: SINK_LINE }, [], 'aise.csharp.sqli.tainted-sql-string');
      assert.equal(declaredOnly.exposure, 'declared');
      assert.equal(declaredOnly.where.className, 'UserRepository');
      assert.equal(declaredOnly.where.methodName, 'FindByName');
      assert.deepEqual(declaredOnly.where.endpoint, { method: 'GET', routeTemplate: '/api/Users/search' });
      assert.equal(declaredOnly.origin, 'CODE');

      const observed = observedEndpoint('GET', '/api/users/search', 3, 'required');
      const live = correlateLocation(graph, { file: 'Data/UserRepository.cs', line: SINK_LINE }, [observed], 'aise.csharp.sqli.tainted-sql-string');
      assert.equal(live.exposure, 'observed');
      assert.equal(live.routes[0].observed?.hitCount, 3);
      assert.deepEqual(live.where.parameter, { name: 'name', location: 'query' });
      const endpointStep = live.chain.find((s) => s.kind === 'endpoint');
      assert.match(endpointStep?.detail ?? '', /observed 3 time/);
    });

    it('moves confidence through evidence, in both directions', () => {
      const observed = observedEndpoint('GET', '/api/users/search', 3, 'required');
      const live = correlationEvidence(correlateLocation(graph, { file: 'Data/UserRepository.cs', line: SINK_LINE }, [observed]));
      const reach = live.find((e) => e.kind === 'evidence-correlation');
      assert.ok(reach);
      assert.equal(reach.direction, 'supports');
      assert.match(reach.summary, /Reachable from GET \/api\/Users\/search, observed 3 time\(s\)/);
      assert.ok(live.some((e) => e.kind === 'static-analysis' && e.direction === 'supports'), 'the unsafe construction is evidence too');

      const dead = correlationEvidence(correlateLocation(graph, { file: 'Data/UserRepository.cs', line: DEAD_LINE }));
      const unreachable = dead.find((e) => e.kind === 'evidence-correlation');
      assert.ok(unreachable);
      assert.equal(unreachable.direction, 'weakens');
      assert.match(unreachable.summary, /No declared route reaches Maintenance\.Purge/);

      const safe = correlationEvidence(correlateLocation(graph, { file: 'Data/UserRepository.cs', line: SAFE_LINE }));
      assert.ok(safe.some((e) => e.kind === 'static-analysis' && e.direction === 'weakens'), 'a safe construction argues against a rule hit on that line');

      // Same sink facts, different reachability: the observed route raises the score, the unreachable one lowers it.
      const withoutCorrelation = (evidence: typeof live) => calculateConfidence({ ruleConfidence: 'medium', evidence: evidence.filter((e) => e.kind !== 'evidence-correlation') });
      const up = calculateConfidence({ ruleConfidence: 'medium', evidence: live });
      const down = calculateConfidence({ ruleConfidence: 'medium', evidence: dead });
      assert.ok(up.score > withoutCorrelation(live).score, `${up.score} > ${withoutCorrelation(live).score}`);
      assert.ok(down.score < withoutCorrelation(dead).score, `${down.score} < ${withoutCorrelation(dead).score}`);
      assert.ok(down.score < up.score);
      assert.ok(up.factors.some((f) => f.label.includes('evidence-correlation supports') && f.delta > 0));
      assert.ok(down.factors.some((f) => f.label.includes('evidence-correlation weakens') && f.delta < 0));
    });

    it('classifies the dead sink as unreachable and reports the routes that reach the live one', () => {
      const dead = correlateLocation(graph, { file: 'Data/UserRepository.cs', line: DEAD_LINE });
      assert.equal(dead.exposure, 'unreachable');
      assert.equal(dead.routes.length, 0);
      const holder = [...graph.methods.values()].find((m) => m.methodName === 'FindByName' && m.typeName === 'UserRepository');
      assert.ok(holder);
      const routes = routesReaching(graph, holder.id);
      assert.deepEqual(routes.map((r) => `${r.declared.method} ${r.declared.routeTemplate}`), ['GET /api/Users/search']);
      assert.deepEqual(routes[0].path.map((n) => `${n.typeName}.${n.methodName}`), ['UsersController.Search', 'UserService.Search', 'UserRepository.FindByName']);
    });

    it('puts declared routes on the exposure map with their input -> sink links', () => {
      const map = new ExposureMap('lab');
      // One observed request first, so the map knows a host.
      const request = {
        id: 'r1',
        observedAt: new Date().toISOString(),
        source: 'observer',
        method: 'GET',
        scheme: 'http',
        host: 'localhost',
        port: 5001,
        path: '/api/users/search',
        routeTemplate: '/api/users/search',
        headers: {},
        parameters: [{ name: 'name', location: 'query', valueKind: 'string' }],
        authentication: { scheme: 'bearer', authenticated: true },
        session: { cookieNames: [] },
        body: { kind: 'none', bytes: 0 },
      } as HttpSecurityRequest;
      map.observe(request, { requestId: 'r1', statusCode: 200, headers: {}, bytes: 2, durationMs: 1 });

      const result = correlateMap(graph, map);
      assert.deepEqual(result.hosts, ['localhost']);
      assert.equal(result.merged, 1);
      assert.equal(result.added, 1);
      assert.ok(result.sinksAttached >= 1);
      const search = map.find('localhost', 'GET', '/api/users/search');
      assert.ok(search);
      assert.equal(search.discoveredBy, 'both');
      assert.equal(search.handler?.className, 'UsersController');
      assert.equal(search.authentication, 'required');
      const name = search.parameters.find((p) => p.name === 'name');
      assert.ok(name?.reachesSinks?.some((s) => s.startsWith('sql:FromSqlRaw@')), JSON.stringify(name));
      const get = map.find('localhost', 'GET', '/api/users/{id}');
      assert.ok(get);
      assert.equal(get.discoveredBy, 'source');
      assert.equal(get.authentication, 'anonymous');
    });
  });
}

describe('web.config and middleware layers', () => {
  it('reads IIS facts without inventing any', () => {
    const facts = webConfigFacts(files);
    assert.ok(facts);
    assert.equal(facts.authenticationMode, 'None');
    assert.equal(facts.customErrors, 'On');
    assert.equal(facts.debug, false);
    assert.equal(facts.enableVersionHeader, false);
    assert.equal(facts.requestFiltering, true);
    assert.equal(facts.maxAllowedContentLength, 10485760);
    assert.equal(facts.httpOnlyCookies, true);
    assert.deepEqual(facts.customHeaders, ['X-Content-Type-Options', 'X-Frame-Options', 'X-Powered-By']);
    assert.deepEqual(facts.handlers, ['aspNetCore']);
    assert.equal(facts.rewrite, false);
    assert.equal(webConfigFacts({ 'a.cs': '' }), undefined);
  });

  it('notes a middleware order that defeats authorization', () => {
    const reversed = fallbackSemantics({
      'Program.cs': ['var app = builder.Build();', 'app.UseAuthorization();', 'app.UseAuthentication();', 'app.MapControllers();'].join('\n'),
    });
    const graph = buildSourceGraph(reversed);
    assert.ok(graph.notes.some((n) => /UseAuthorization runs before UseAuthentication/.test(n)), graph.notes.join('; '));
    assert.equal(graph.layers[0].detail, 'UseAuthorization -> UseAuthentication -> MapControllers');
    const fine = buildSourceGraph(fallbackSemantics(files));
    assert.deepEqual(fine.notes, []);
  });
});

assertChain(buildSourceGraph(fallbackSemantics(files), files), 'correlation over the TypeScript fallback');

describe('correlation over the Roslyn extractor', async () => {
  const version = await dotnetVersion();
  const dll = extractorDllPath();
  const skip = !version ? 'dotnet SDK not found on PATH' : !dll ? 'spectra-semantics.dll not built (npm run semantics:build)' : undefined;
  if (skip) {
    it('is skipped on this machine', { skip }, () => undefined);
    return;
  }
  const semantics = await extractSemantics({ root: ROOT, autoBuild: false, timeoutMs: 240_000 });
  it('really used the compiler', () => {
    assert.equal(semantics.source, 'roslyn', semantics.fallbackReason);
    assert.equal(semantics.diagnostics.semanticResolution, 'full');
  });
  const graph = buildSourceGraph(semantics, files);
  it('resolves the call through the interface to its implementation with compiler certainty', () => {
    const sinks = reachableSinks(graph, graph.endpoints.find((e) => e.routeTemplate.endsWith('/search'))!.handlerId);
    assert.equal(sinks.length, 1);
    assert.equal(sinks[0].resolution, 'semantic');
    assert.deepEqual(sinks[0].path.map((n) => n.typeName), ['UsersController', 'UserService', 'UserRepository']);
  });
  assertChain(graph, 'chain (Roslyn)');
});
