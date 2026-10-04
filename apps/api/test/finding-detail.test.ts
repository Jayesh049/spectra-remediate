/**
 * Phase 13: what the finding page is given.
 *
 * A scan of the lab's vulnerable controller runs through the pipeline with the default analyzers, so
 * the finding carries WHERE, WHY, WHAT CAN HAPPEN and its evidence. Traffic on the matching route
 * gives it a runtime endpoint and a request. A recorded probe and a recorded proposal complete the
 * picture. GET /security/findings/:id must return all of it, redacted, and nothing to another tenant.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import type { Remediation, VerificationResult } from '../src/security-core';

type Mods = {
  pg: typeof import('../src/db/pg');
  store: typeof import('../src/services/scan/store');
  pipeline: typeof import('../src/services/scan/pipeline');
  analyzers: typeof import('../src/analyzers');
  traffic: typeof import('../src/traffic');
  state: typeof import('../src/security-core/findingState');
};

let m: Mods;
let app: FastifyInstance;
let tenant: TestTenant;
let other: TestTenant;
let token = '';
let otherToken = '';
let projectId = '';
let findingId = '';

const LAB = path.resolve(__dirname, '../../../labs/DotNetSecurityLab/Vulnerable');
const inTenant = <T>(fn: () => Promise<T>, who: TestTenant = tenant): Promise<T> => m.pg.withTenant(who.tenantId, who.userId, fn);

before(async () => {
  await prepareDatabase();
  m = {
    pg: await import('../src/db/pg'),
    store: await import('../src/services/scan/store'),
    pipeline: await import('../src/services/scan/pipeline'),
    analyzers: await import('../src/analyzers'),
    traffic: await import('../src/traffic'),
    state: await import('../src/security-core/findingState'),
  };
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });
  tenant = await createTenant('detail');
  other = await createTenant('detail-other');
  for (const [t, set] of [[tenant, (v: string) => (token = v)], [other, (v: string) => (otherToken = v)]] as const) {
    const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
    assert.equal(res.statusCode, 200, res.body);
    set(JSON.parse(res.body).token);
  }
  projectId = `p-${tenant.slug}`;
  const now = new Date().toISOString();
  await inTenant(() =>
    m.pg.exec(
      `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
       VALUES ($1, $2, 'lab', 'github', 'git_pr', 'dotnet', 'angular', 'main', $3, $3)`,
      [projectId, tenant.tenantId, now]
    )
  );

  // The scan, with the analyzers the API registers at startup.
  const registry = m.analyzers.registerDefaultAnalyzers();
  const files = {
    'Controllers/ProductsController.cs': readFileSync(path.join(LAB, 'Controllers/ProductsController.cs'), 'utf8'),
    'Program.cs': readFileSync(path.join(LAB, 'Program.cs'), 'utf8'),
  };
  await inTenant(() =>
    m.pipeline.runScan({ tenantId: tenant.tenantId, projectId, projectName: 'lab', commitSha: 'c'.repeat(40), trigger: 'push', prNumber: null, isDefaultBranch: true, files, actorUserId: tenant.userId, analyzers: registry })
  );
  const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
  const search = findings.find((f) => f.ruleId.includes('sqli') && f.occurrence?.startLine === 27);
  assert.ok(search, `the FromSqlRaw search finding was recorded: ${findings.map((f) => `${f.ruleId}@${f.occurrence?.startLine}`).join(', ')}`);
  findingId = search!.id;

  // Traffic on the route the finding is correlated to.
  m.traffic.forgetEngines();
  const engine = await inTenant(() => m.traffic.engineFor(tenant.tenantId, projectId, { registry: new m.analyzers.AnalyzerRegistry() }));
  await inTenant(() =>
    engine.observeRaw({
      source: 'proxy',
      method: 'GET',
      url: 'http://localhost:5001/api/products/search?name=lamp',
      headers: { accept: 'application/json', cookie: 'session=SECRET-VALUE' },
      response: { statusCode: 200, headers: { 'content-type': 'application/json' }, durationMs: 4 },
    })
  );
  await inTenant(() => engine.flush());
});

after(async () => {
  await app?.close();
  if (tenant) await dropTenant(tenant.tenantId);
  if (other) await dropTenant(other.tenantId);
  await closeDatabase();
});

describe('T-P13 the finding page', () => {
  test('the finding carries WHERE, WHY, WHAT CAN HAPPEN and evidence after the scan', async () => {
    const res = await app.inject({ method: 'GET', url: `/security/findings/${findingId}`, headers: { authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 200, res.body);
    const body = JSON.parse(res.body);
    const f = body.finding;
    assert.equal(f.lifecycleState, 'evidence_collected');
    assert.equal(f.origin, 'CODE');
    assert.equal(f.where.file, 'Controllers/ProductsController.cs');
    assert.equal(f.where.className, 'ProductsController');
    assert.equal(f.where.methodName, 'Search');
    assert.deepEqual(f.where.endpoint, { method: 'GET', routeTemplate: '/api/products/search' });
    assert.deepEqual(f.where.parameter, { name: 'name', location: 'query' });
    assert.ok(Array.isArray(f.rootCause.chain) && f.rootCause.chain.length >= 5, 'root cause chain');
    assert.ok(f.rootCause.afterFix.length === 5, 'after-fix chain');
    for (const area of ['technical', 'application', 'data', 'business']) assert.ok(f.impact[area].length >= 1, area);
    assert.ok(f.evidence.length >= 3, 'evidence');
    assert.ok(f.detectionSources.includes('static-analysis') && f.detectionSources.includes('data-flow'));
    assert.equal(typeof f.confidenceDetail.score, 'number');
  });

  test('the runtime endpoint and its recent requests are joined, as shapes only', async () => {
    const res = await app.inject({ method: 'GET', url: `/security/findings/${findingId}`, headers: { authorization: `Bearer ${token}` } });
    const body = JSON.parse(res.body);
    assert.ok(body.endpoint, 'endpoint joined by method and route');
    assert.equal(body.endpoint.method, 'GET');
    assert.equal(body.endpoint.routeTemplate, '/api/products/search');
    // The cookie is known by name only; its value never left the normaliser.
    assert.deepEqual(body.endpoint.parameters.map((p: { location: string; name: string }) => `${p.location}:${p.name}`).sort(), ['cookie:session', 'query:name']);
    assert.equal(body.requests.length, 1);
    const r = body.requests[0];
    assert.equal(r.method, 'GET');
    assert.equal(r.path, '/api/products/search');
    assert.equal(r.status, 200);
    assert.deepEqual(r.parameters.filter((p: { location: string }) => p.location === 'query'), [{ name: 'name', location: 'query', valueKind: 'string' }]);
    assert.ok(!res.body.includes('SECRET-VALUE'), 'no cookie value anywhere in the response');
    assert.ok(!res.body.includes('lamp'), 'no parameter value anywhere in the response');
  });

  test('verifications and proposals come from their own tables and are mirrored on the finding', async () => {
    const now = new Date().toISOString();
    const probe: VerificationResult = {
      id: 'v-probe-1',
      findingId,
      kind: 'safe-probe',
      outcome: 'confirmed',
      summary: 'Boolean differential confirmed on GET /api/products/search',
      detail: { endpoint: 'GET /api/products/search', parameter: 'query:name', probes: [{ label: 'baseline', status: 200, bodyHash: 'a'.repeat(16) }] },
      scope: { host: '127.0.0.1', authorizedBy: 'lab' },
      nonDestructive: true,
      reproducible: true,
      startedAt: now,
      finishedAt: now,
      evidenceIds: [],
    };
    await inTenant(() => m.state.recordVerification(tenant.tenantId, probe));

    const proposal: Remediation = {
      id: 'r-1',
      findingId,
      classification: 'SAFE_TO_AUTOFIX',
      compatibilityRisk: 'LOW',
      strategyId: 'ef-interpolated',
      title: 'Bind the value as a parameter',
      originalFinding: { ruleId: 'aise.csharp.sqli.tainted-sql-string', file: 'Controllers/ProductsController.cs', startLine: 27, endLine: 27 },
      proposedChange: { file: 'Controllers/ProductsController.cs', before: 'before', after: 'after', unifiedDiff: '--- a\n+++ b\n@@ -1 +1 @@\n-before\n+after\n' },
      reason: 'The value becomes a bound parameter.',
      securityControlIntroduced: 'BOUND_PARAMETERS',
      rollback: { originalSha256: 'f'.repeat(64), reversePatch: '' },
      validationProcedure: ['build', 'test', 're-check'],
      explanation: { before: 'b', after: 'a', securityBehaviour: 's', functionalBehaviour: 'f', userExperience: 'u', compatibility: [{ area: 'database', effect: 'none', risk: 'LOW' }] },
      autoApplicable: true,
      createdAt: now,
    };
    await inTenant(() => m.state.recordRemediationProposal(tenant.tenantId, proposal));

    const res = await app.inject({ method: 'GET', url: `/security/findings/${findingId}`, headers: { authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 200, res.body);
    const body = JSON.parse(res.body);
    assert.equal(body.verifications.length, 1);
    assert.equal(body.verifications[0].kind, 'safe-probe');
    assert.equal(body.verifications[0].outcome, 'confirmed');
    assert.equal(body.verifications[0].scope.host, '127.0.0.1');
    assert.equal(body.proposals.length, 1);
    assert.equal(body.proposals[0].strategyId, 'ef-interpolated');
    assert.equal(body.finding.remediationClass, 'SAFE_TO_AUTOFIX');
    assert.equal(body.finding.compatRisk, 'LOW');
    assert.equal(body.finding.remediationProposal.proposedChange.file, 'Controllers/ProductsController.cs');
    assert.equal(body.finding.verification.length, 1, 'the row mirror');
  });

  test('a HIGH-risk proposal can never be recorded as auto-applicable', async () => {
    const bad: Remediation = {
      id: 'r-2',
      findingId,
      classification: 'REVIEW_BEFORE_FIX',
      compatibilityRisk: 'HIGH',
      strategyId: 'x',
      title: 'x',
      originalFinding: { ruleId: 'r', file: 'f', startLine: 1, endLine: 1 },
      proposedChange: { file: 'f', before: '', after: '', unifiedDiff: '' },
      reason: '',
      securityControlIntroduced: '',
      rollback: { originalSha256: '', reversePatch: '' },
      validationProcedure: [],
      explanation: { before: '', after: '', securityBehaviour: '', functionalBehaviour: '', userExperience: '', compatibility: [] },
      autoApplicable: true,
      createdAt: new Date().toISOString(),
    };
    await assert.rejects(inTenant(() => m.state.recordRemediationProposal(tenant.tenantId, bad)), /HIGH compatibility-risk/);
  });

  test('another tenant sees nothing, and the live summary counts the finding', async () => {
    const res = await app.inject({ method: 'GET', url: `/security/findings/${findingId}`, headers: { authorization: `Bearer ${otherToken}` } });
    assert.equal(res.statusCode, 404);

    const summary = await app.inject({ method: 'GET', url: `/live/summary?projectId=${projectId}`, headers: { authorization: `Bearer ${token}` } });
    assert.equal(summary.statusCode, 200, summary.body);
    const s = JSON.parse(summary.body);
    assert.ok(s.potential >= 1, 'evidence_collected counts as potential');
    assert.equal(s.endpoints, 1);
    assert.equal(s.parameters, 2, 'query:name and cookie:session');
    assert.ok(s.requestsAnalyzed >= 1);
  });
});
