/**
 * SPECTRA's own test traffic never raises exposure or risk (7 October 2026).
 *
 * A send from the API client, or a click on the running copy through the proxy, is recorded like any
 * request and flagged. The exposure map counts it apart from outside hits; the risk assessor needs an
 * outside hit before it adds "reachable through an observed endpoint"; .NET correlation never sees a
 * test-only endpoint as observed; the store keeps both counts. Real traffic behaves exactly as before.
 */
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { seenFromOutside } from '../src/analyzers/enrich';
import { buildSourceGraph, correlateLocation } from '../src/analyzers/dotnet/correlation';
import { fallbackSemantics } from '../src/analyzers/dotnet/semantics';
import type { Endpoint, HttpSecurityRequest, HttpSecurityResponse, SecurityFinding } from '../src/security-core/models';
import type { RequestContext } from '../src/security-core/pipeline';
import { DefaultRiskAssessor } from '../src/security-core/risk';
import { loadEndpoints, saveEndpoints } from '../src/traffic/eventStore';
import { ExposureMap } from '../src/traffic/exposureMap';
import { normalizeExchange, type RawExchange } from '../src/traffic/normalizer';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

function request(over: Partial<HttpSecurityRequest> = {}): HttpSecurityRequest {
  return {
    id: `r-${Math.random().toString(36).slice(2)}`,
    observedAt: new Date().toISOString(),
    source: 'proxy',
    method: 'GET',
    scheme: 'http',
    host: 'localhost',
    port: 5001,
    path: '/api/users/search',
    routeTemplate: '/api/users/search',
    parameters: [],
    headers: {},
    cookieNames: [],
    contentType: null,
    body: { kind: 'none', bytes: 0 },
    authentication: { scheme: 'none', authenticated: false, tokenType: 'none' },
    session: { cookieNames: [] },
    ...over,
  };
}

const response = (requestId: string): HttpSecurityResponse => ({ requestId, statusCode: 200, headers: {}, contentType: 'application/json', bytes: 10, durationMs: 3 });

function endpointAfter(hits: Array<{ testTraffic?: boolean }>): Endpoint {
  const map = new ExposureMap('lab');
  let endpoint!: Endpoint;
  for (const hit of hits) {
    const r = request(hit.testTraffic ? { source: 'probe', testTraffic: true } : {});
    endpoint = map.observe(r, response(r.id)).endpoint;
  }
  return endpoint;
}

describe('the exposure map counts test traffic apart', () => {
  test('a test send maps the endpoint without an outside hit; a real request is an outside hit', () => {
    const testOnly = endpointAfter([{ testTraffic: true }, { testTraffic: true }, { testTraffic: true }]);
    assert.equal(testOnly.hitCount, 0);
    assert.equal(testOnly.testHitCount, 3);
    assert.deepEqual(testOnly.statusCodes, { '200': 3 }, 'status codes are still recorded');
    assert.equal(testOnly.authentication, 'anonymous', 'the authentication judgement still runs');

    const mixed = endpointAfter([{ testTraffic: true }, {}]);
    assert.equal(mixed.hitCount, 1);
    assert.equal(mixed.testHitCount, 1);

    const real = endpointAfter([{}, {}]);
    assert.equal(real.hitCount, 2);
    assert.equal(real.testHitCount, undefined, 'real traffic never sets the test count');
  });

  test('the normaliser carries the flag from the raw exchange, and only when set', () => {
    const raw: RawExchange = { source: 'probe', method: 'GET', url: 'http://localhost:5001/api/ping', headers: {}, testTraffic: true, response: { statusCode: 200, headers: {}, durationMs: 1 } };
    assert.equal(normalizeExchange(raw).request.testTraffic, true);
    const plain = normalizeExchange({ ...raw, source: 'proxy', testTraffic: undefined });
    assert.equal(plain.request.testTraffic, undefined);
    assert.equal('testTraffic' in plain.request, false, 'the field is absent, not false, for real traffic');
  });
});

describe('risk needs an outside hit', () => {
  const finding: SecurityFinding = {
    id: 'f-1',
    tenantId: 't-1',
    projectId: 'p-1',
    fingerprint: 'fp-1',
    weakness: 'sql-injection',
    ruleId: 'r',
    title: 't',
    cwe: [89],
    severity: 'high',
    confidence: { score: 0.8, band: 'high', factors: [] },
    state: 'evidence_collected',
    origin: 'CODE',
    where: { file: 'Controllers/UsersController.cs' },
    detectionSources: ['static-analysis'],
    evidence: [],
    verification: [],
    remediation: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  } as unknown as SecurityFinding;

  const context = (endpoint: Endpoint): RequestContext => {
    const r = request();
    return { tenantId: 't-1', projectId: 'p-1', request: r, response: response(r.id), endpoint, parameters: [], authentication: r.authentication, session: r.session };
  };

  test('an endpoint only test traffic reached adds nothing; one real hit adds the observed bonus', () => {
    const assessor = new DefaultRiskAssessor();
    const testOnly = assessor.assess(finding, context({ ...endpointAfter([{ testTraffic: true }, { testTraffic: true }, { testTraffic: true }]), authentication: 'required' }));
    const real = assessor.assess(finding, context({ ...endpointAfter([{}]), authentication: 'required' }));
    const none = assessor.assess(finding);
    assert.equal(testOnly.inputs.observedEndpoint, false);
    assert.equal(real.inputs.observedEndpoint, true);
    assert.equal(real.score, none.score + 10, 'one outside hit is worth the same as before');
    assert.equal(testOnly.score, none.score, 'test traffic is worth nothing');
    assert.ok(!testOnly.why.includes('observed endpoint'));
    assert.ok(real.why.includes('reachable through an observed endpoint'));
    assert.equal(testOnly.exposed, none.exposed, 'exposure stays whatever the path alone says, as with no traffic at all');
    assert.equal(real.exposed, true);
  });

  test('a finding that names an endpoint itself is still observed, as before', () => {
    const assessor = new DefaultRiskAssessor();
    const named = assessor.assess({ ...finding, where: { ...finding.where, endpoint: { method: 'GET', routeTemplate: '/api/users/search' } } } as SecurityFinding);
    assert.equal(named.inputs.observedEndpoint, true);
  });
});

describe('.NET correlation never treats a test-only endpoint as observed', () => {
  const root = path.join(__dirname, 'fixtures/correlation');
  const files: Record<string, string> = {};
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const full = path.join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else files[path.relative(root, full).replace(/\\/g, '/')] = readFileSync(full, 'utf8');
    }
  };
  walk(root);
  const graph = buildSourceGraph(fallbackSemantics(files), files);
  const repository = Object.keys(files).find((f) => /UserRepository\.cs$/.test(f))!;
  const SINK_LINE = 34; // FromSqlRaw in UserRepository.FindByName, reached from GET /api/users/search

  test('the enrichment filter keeps only endpoints real traffic reached', () => {
    assert.equal(seenFromOutside(endpointAfter([{ testTraffic: true }])), false);
    assert.equal(seenFromOutside(endpointAfter([{ testTraffic: true }, {}])), true);
    assert.equal(seenFromOutside(endpointAfter([{}])), true);
    // 8 Oct 2026 (approved): a route declared in code and never hit is not observed exposure, so no finding reads "observed 0 time(s)".
    assert.equal(seenFromOutside({ ...endpointAfter([{}]), hitCount: 0, testHitCount: undefined, discoveredBy: 'source' }), false, 'a route declared in code and never hit is not observed');
  });

  test('with the filter applied the sink is declared, not observed; a real hit makes it observed', () => {
    const testOnly = [endpointAfter([{ testTraffic: true }, { testTraffic: true }])].filter(seenFromOutside);
    const declared = correlateLocation(graph, { file: repository, line: SINK_LINE }, testOnly, 'sql-injection');
    assert.ok(declared.routes.length, 'the sink is reached from a declared route');
    assert.equal(declared.exposure, 'declared');

    const real = [endpointAfter([{}])].filter(seenFromOutside);
    const observed = correlateLocation(graph, { file: repository, line: SINK_LINE }, real, 'sql-injection');
    assert.equal(observed.exposure, 'observed');
  });
});

describe('the store keeps both counts', () => {
  let tenant: TestTenant;
  const projectId = `p-guard-${Math.random().toString(36).slice(2, 8)}`;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('guard');
    const { exec, withTenant } = await import('../src/db/pg');
    const now = new Date().toISOString();
    await withTenant(tenant.tenantId, tenant.userId, () =>
      exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
         VALUES ($1, $2, 'guard', 'github', 'git_pr', 'dotnet', 'angular', 'main', $3, $3)`,
        [projectId, tenant.tenantId, now]
      )
    );
  });

  after(async () => {
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('test_hit_count and hit_count survive a save and load; real endpoints load without the field', async () => {
    const { withTenant } = await import('../src/db/pg');
    const testOnly = { ...endpointAfter([{ testTraffic: true }, { testTraffic: true }]), applicationId: projectId, routeTemplate: '/api/test-only' };
    const real = { ...endpointAfter([{}, {}, {}]), applicationId: projectId, routeTemplate: '/api/real' };
    await withTenant(tenant.tenantId, tenant.userId, () => saveEndpoints(tenant.tenantId, projectId, [testOnly, real]));
    const loaded = await withTenant(tenant.tenantId, tenant.userId, () => loadEndpoints(tenant.tenantId, projectId));
    const t = loaded.find((e) => e.routeTemplate === '/api/test-only')!;
    const r = loaded.find((e) => e.routeTemplate === '/api/real')!;
    assert.equal(t.hitCount, 0);
    assert.equal(t.testHitCount, 2);
    assert.equal(r.hitCount, 3);
    assert.equal('testHitCount' in r, false);
    assert.deepEqual(loaded.filter(seenFromOutside).map((e) => e.routeTemplate), ['/api/real']);
  });
});
