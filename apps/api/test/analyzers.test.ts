/**
 * T-RT-2: the analyzer framework (Phase 9).
 *
 * The registry only runs analyzers that say they apply, runs them in priority order, and keeps one
 * analyzer's failure from costing the others their results. The base analyzer turns a rule hit into
 * a candidate, evidence, confidence and a Detection with WHERE and WHY filled in. The scan hook
 * attaches all of that to the stored finding and moves it to evidence_collected, and a scan with no
 * analyzers registered behaves exactly as before.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import {
  AnalyzerRegistry,
  BaseAnalyzer,
  DuplicateAnalyzerError,
  enclosingMembers,
  type AnalysisTarget,
  type Candidate,
  type FingerprintedRawFinding,
} from '../src/analyzers';
import type { Evidence, RequestContext } from '../src/security-core';
import { makeEvidence } from '../src/security-core';

const CONTROLLER = `using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Lab.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class UsersController : ControllerBase
    {
        private readonly AppDbContext _db;
        public UsersController(AppDbContext db) { _db = db; }

        [HttpGet("{id}")]
        public IActionResult Get(string id)
        {
            if (id == null) { return BadRequest(); }
            var sql = "SELECT * FROM Users WHERE Id = '" + id + "'";
            var user = _db.Users.FromSqlRaw(sql).FirstOrDefault();
            return Ok(user);
        }
    }
}
`;

function rawHit(over: Partial<FingerprintedRawFinding> = {}): FingerprintedRawFinding {
  return {
    kind: 'sast',
    tool: 'aise-rules',
    ruleId: 'aise.csharp.sqli.tainted-sql-string',
    title: 'SQL query built from untrusted input',
    message: 'm',
    severity: 'critical',
    confidence: 'high',
    cwe: [89],
    owasp: ['A05:2025 - Injection'],
    remediation: 'r',
    language: 'csharp',
    location: { path: 'Controllers/UsersController.cs', startLine: 18, startCol: 24, endLine: 18, endCol: 60 },
    snippet: '_db.Users.FromSqlRaw(sql)',
    trace: [
      { path: 'Controllers/UsersController.cs', line: 15, label: 'source: parameter string id' },
      { path: 'Controllers/UsersController.cs', line: 17, label: 'carries untrusted data from id' },
      { path: 'Controllers/UsersController.cs', line: 18, label: 'sink: Entity Framework raw SQL' },
    ],
    extra: {},
    fingerprint: 'fp-sqli-controller',
    ...over,
  };
}

class TestSqliAnalyzer extends BaseAnalyzer {
  readonly id = 'sql-injection';
  readonly name = 'Test SQL injection analyzer';
  readonly cwe = [89];
  readonly priority = 10;
  protected readonly ruleIds = ['aise.csharp.sqli.tainted-sql-string'];
}

class TestXssAnalyzer extends BaseAnalyzer {
  readonly id = 'xss';
  readonly name = 'Test XSS analyzer';
  readonly cwe = [79];
  readonly priority = 20;
  protected readonly ruleIds = ['aise.csharp.xss.raw-html'];
}

class BrokenAnalyzer extends BaseAnalyzer {
  readonly id = 'broken';
  readonly name = 'Always fails';
  readonly cwe = [0];
  readonly priority = 5;
  protected readonly ruleIds = ['aise.csharp.sqli.tainted-sql-string'];
  override async collectEvidence(): Promise<Evidence[]> {
    throw new Error('evidence collector exploded');
  }
}

class RuntimeOnlyAnalyzer extends BaseAnalyzer {
  readonly id = 'missing-authentication';
  readonly name = 'Runtime auth analyzer';
  readonly cwe = [306];
  readonly priority = 30;
  protected readonly ruleIds: string[] = [];
  override canAnalyze(target: AnalysisTarget): boolean {
    return Boolean(target.context && target.context.endpoint.authentication === 'anonymous');
  }
  override async analyze(target: AnalysisTarget): Promise<Candidate[]> {
    const ep = target.context!.endpoint;
    return [
      {
        analyzer: this.id,
        ruleId: 'aise.runtime.auth.anonymous-write',
        title: 'Anonymous write endpoint',
        severity: 'high',
        ruleConfidence: 'medium',
        cwe: [306],
        where: { endpoint: { method: ep.method, routeTemplate: ep.routeTemplate } },
        fingerprint: `rt-${ep.method}-${ep.routeTemplate}`,
      },
    ];
  }
  override async collectEvidence(): Promise<Evidence[]> {
    return [makeEvidence({ kind: 'runtime-observation', summary: 'POST accepted without any credential' })];
  }
}

describe('T-RT-2a the registry', () => {
  test('refuses two analyzers with one id and lists by priority', () => {
    const registry = new AnalyzerRegistry().register(new TestXssAnalyzer()).register(new TestSqliAnalyzer());
    assert.throws(() => registry.register(new TestSqliAnalyzer()), DuplicateAnalyzerError);
    assert.deepEqual(registry.list().map((a) => a.id), ['sql-injection', 'xss']);
  });

  test('only analyzers whose canAnalyze says yes see the target', async () => {
    const registry = new AnalyzerRegistry().register(new TestSqliAnalyzer()).register(new TestXssAnalyzer()).register(new RuntimeOnlyAnalyzer());
    const target: AnalysisTarget = { tenantId: 't', projectId: 'p', files: { 'Controllers/UsersController.cs': CONTROLLER }, rawFindings: [rawHit()] };
    assert.deepEqual(registry.select(target).map((a) => a.id), ['sql-injection']);
    const run = await registry.run(target);
    assert.deepEqual(run.ran, ['sql-injection']);
    assert.deepEqual(run.skipped, ['xss', 'missing-authentication']);
    assert.equal(run.detections.length, 1);
    assert.equal(run.errors.length, 0);
  });

  test('one analyzer failing does not cost the others their detections', async () => {
    const registry = new AnalyzerRegistry().register(new BrokenAnalyzer()).register(new TestSqliAnalyzer());
    const run = await registry.run({ tenantId: 't', projectId: 'p', rawFindings: [rawHit()] });
    assert.deepEqual(run.ran, ['broken', 'sql-injection'], 'the broken one has the lower priority number and ran first');
    assert.equal(run.detections.length, 1);
    assert.equal(run.detections[0].analyzer, 'sql-injection');
    assert.equal(run.errors.length, 1);
    assert.equal(run.errors[0].step, 'collectEvidence');
    assert.match(run.errors[0].message, /exploded/);
  });

  test('the registry is the Detector for the real-time pipeline', async () => {
    const registry = new AnalyzerRegistry().register(new TestSqliAnalyzer()).register(new RuntimeOnlyAnalyzer());
    const now = new Date().toISOString();
    const context: RequestContext = {
      tenantId: 't',
      projectId: 'p',
      request: {
        id: 'r',
        observedAt: now,
        source: 'proxy',
        method: 'POST',
        scheme: 'http',
        host: 'localhost',
        port: 5000,
        path: '/api/orders',
        parameters: [],
        headers: {},
        cookieNames: [],
        contentType: 'application/json',
        body: { kind: 'json', bytes: 40, fieldNames: ['sku'] },
        authentication: { scheme: 'none', authenticated: false },
        session: { cookieNames: [] },
      },
      endpoint: {
        id: 'e',
        applicationId: 'a',
        host: 'localhost',
        method: 'POST',
        routeTemplate: '/api/orders',
        discoveredBy: 'runtime',
        authentication: 'anonymous',
        authorization: { required: 'unknown', policies: [], roles: [] },
        parameters: [],
        hitCount: 1,
        firstSeenAt: now,
        lastSeenAt: now,
      },
      parameters: [],
      authentication: { scheme: 'none', authenticated: false },
      session: { cookieNames: [] },
    };
    const detections = await registry.detect(context);
    assert.equal(detections.length, 1);
    assert.equal(detections[0].analyzer, 'missing-authentication');
    assert.deepEqual(detections[0].where.endpoint, { method: 'POST', routeTemplate: '/api/orders' });
    assert.equal(detections[0].evidence[0].kind, 'runtime-observation');
  });
});

describe('T-RT-2b the base analyzer', () => {
  test('turns a rule hit into WHERE (file, class, method), evidence, confidence and WHY', async () => {
    const analyzer = new TestSqliAnalyzer();
    const target: AnalysisTarget = { tenantId: 't', projectId: 'p', files: { 'Controllers/UsersController.cs': CONTROLLER }, rawFindings: [rawHit()] };
    const [candidate] = await analyzer.analyze(target);
    assert.equal(candidate.fingerprint, 'fp-sqli-controller');
    assert.equal(candidate.where.file, 'Controllers/UsersController.cs');
    assert.equal(candidate.where.className, 'UsersController');
    assert.equal(candidate.where.methodName, 'Get');

    const evidence = await analyzer.collectEvidence(candidate, target);
    assert.deepEqual(evidence.map((e) => e.kind), ['static-analysis', 'data-flow']);
    assert.match(evidence[1].summary, /parameter string id .* reaches Entity Framework raw SQL/);

    const confidence = analyzer.calculateConfidence(candidate, evidence);
    assert.equal(confidence.band, 'high');

    const detection = analyzer.generateFinding(candidate, evidence, confidence, target);
    assert.equal(detection.weakness, 'sql-injection');
    assert.equal(detection.rootCause?.chain.length, 3);
    assert.deepEqual(detection.rootCause?.chain.map((s) => s.stage), ['input', 'unsafe_processing', 'sensitive_sink']);
    assert.equal(detection.impact, undefined, 'the base analyzer claims no impact it cannot back');

    assert.deepEqual(await analyzer.confirmSafely({} as never, { baseUrl: 'http://localhost:1', authorizedBy: 'lab', maxRequests: 1, timeoutMs: 1 }), [], 'no probe by default');
    assert.equal(await analyzer.generateRemediation({} as never, target), null);
  });

  test('enclosingMembers reads the class and method above a line', () => {
    assert.deepEqual(enclosingMembers(CONTROLLER, 18), { className: 'UsersController', methodName: 'Get' });
    assert.deepEqual(enclosingMembers(CONTROLLER, 11), { className: 'UsersController', methodName: undefined });
    assert.deepEqual(enclosingMembers('var x = 1;\n', 1), { className: undefined, methodName: undefined });
  });
});

// ------------------------------------------------------------------ the scan hook

type Mods = {
  pg: typeof import('../src/db/pg');
  store: typeof import('../src/services/scan/store');
  pipeline: typeof import('../src/services/scan/pipeline');
  audit: typeof import('../src/services/audit');
};

let m: Mods;
let tenant: TestTenant;
let projectId = '';

before(async () => {
  await prepareDatabase();
  m = {
    pg: await import('../src/db/pg'),
    store: await import('../src/services/scan/store'),
    pipeline: await import('../src/services/scan/pipeline'),
    audit: await import('../src/services/audit'),
  };
  tenant = await createTenant('analyzers');
  projectId = `p-${tenant.slug}`;
  const now = new Date().toISOString();
  await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
    m.pg.exec(
      `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
       VALUES ($1, $2, 'lab', 'github', 'git_pr', 'dotnet', 'angular', 'main', $3, $3)`,
      [projectId, tenant.tenantId, now]
    )
  );
});

after(async () => {
  if (tenant) await dropTenant(tenant.tenantId);
  await closeDatabase();
});

describe('T-RT-2c analyzers explain what a scan found', () => {
  test('with no analyzers registered a scan records findings exactly as before', async () => {
    const summary = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.pipeline.runScan({
        tenantId: tenant.tenantId,
        projectId,
        commitSha: '1'.repeat(40),
        trigger: 'push',
        isDefaultBranch: true,
        files: { 'Controllers/UsersController.cs': CONTROLLER, 'Lab.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>' },
        analyzers: new AnalyzerRegistry(),
      })
    );
    assert.equal(summary.scan.status, 'completed');
    const findings = await m.pg.withTenant(tenant.tenantId, tenant.userId, () => m.store.listFindings(tenant.tenantId, { projectId }));
    const sqli = findings.find((f) => f.ruleId === 'aise.csharp.sqli.tainted-sql-string');
    assert.ok(sqli);
    assert.equal(sqli!.lifecycleState, 'analyzed');
    assert.equal(sqli!.evidence.length, 0);
    assert.deepEqual(summary.stats.analyzers, []);
  });

  test('with an analyzer registered the finding gains WHERE, evidence, WHY and moves to evidence_collected', async () => {
    const registry = new AnalyzerRegistry().register(new TestSqliAnalyzer()).register(new TestXssAnalyzer());
    const summary = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.pipeline.runScan({
        tenantId: tenant.tenantId,
        projectId,
        commitSha: '2'.repeat(40),
        trigger: 'push',
        isDefaultBranch: true,
        files: { 'Controllers/UsersController.cs': CONTROLLER, 'Lab.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>' },
        analyzers: registry,
      })
    );
    assert.deepEqual(summary.stats.analyzers, ['sql-injection'], 'xss had nothing to look at');
    assert.equal(summary.stats.analyzerAttached, 1);
    assert.equal(summary.stats.analyzerAdvanced, 1);
    assert.deepEqual(summary.stats.analyzerErrors, []);

    const findings = await m.pg.withTenant(tenant.tenantId, tenant.userId, () => m.store.listFindings(tenant.tenantId, { projectId }));
    const sqli = findings.find((f) => f.ruleId === 'aise.csharp.sqli.tainted-sql-string')!;
    assert.equal(sqli.lifecycleState, 'evidence_collected');
    assert.equal(sqli.status, 'open', 'evidence is not confirmation');
    assert.equal(sqli.origin, 'CODE');
    assert.equal((sqli.where as { className?: string }).className, 'UsersController');
    assert.equal((sqli.where as { methodName?: string }).methodName, 'Get');
    // Section 7: the scan also correlated the hit with the route that reaches it (declared, not yet observed).
    assert.deepEqual(sqli.detectionSources, ['static-analysis', 'data-flow', 'evidence-correlation']);
    const evidence = sqli.evidence as Array<{ kind: string; summary: string; direction: string }>;
    assert.equal(evidence.length, 4, 'rule hit, taint trace, reachability, and the construction proof from the semantics');
    const reach = evidence.find((e) => e.kind === 'evidence-correlation')!;
    assert.equal(reach.direction, 'supports');
    assert.match(reach.summary, /Reachable from declared route GET \/api\/Users\/\{id\}/);
    assert.ok(evidence.some((e) => e.kind === 'static-analysis' && /FromSqlRaw receives concatenation text/.test(e.summary)), JSON.stringify(evidence.map((e) => e.summary)));
    assert.deepEqual((sqli.where as { endpoint?: unknown }).endpoint, { method: 'GET', routeTemplate: '/api/Users/{id}' });
    assert.deepEqual((sqli.where as { parameter?: unknown }).parameter, { name: 'id', location: 'path' });
    assert.equal(summary.stats.correlated, 1);
    assert.ok((sqli.rootCause as { chain?: Array<{ stage: string; text: string }> }).chain!.length >= 3);
    assert.match((sqli.rootCause as { chain: Array<{ stage: string; text: string }> }).chain[0].text, /Request to GET \/api\/Users\/\{id\}/);
    assert.equal((sqli.confidenceDetail as { band?: string }).band, 'high');

    const entries = await m.pg.withTenant(tenant.tenantId, tenant.userId, () => m.audit.listAudit(tenant.tenantId, 20));
    const moved = entries.find((e) => e.action === 'finding.lifecycle.evidence_collected' && e.resourceId === sqli.id);
    assert.ok(moved, 'the move is audited');
    assert.equal(moved!.metadata.analyzer, 'sql-injection');
  });

  test('a second scan does not move the finding again, and a broken analyzer is reported, not fatal', async () => {
    const registry = new AnalyzerRegistry().register(new BrokenAnalyzer()).register(new TestSqliAnalyzer());
    const summary = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.pipeline.runScan({
        tenantId: tenant.tenantId,
        projectId,
        commitSha: '3'.repeat(40),
        trigger: 'push',
        isDefaultBranch: true,
        files: { 'Controllers/UsersController.cs': CONTROLLER, 'Lab.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>' },
        analyzers: registry,
      })
    );
    assert.equal(summary.scan.status, 'completed');
    assert.equal(summary.stats.analyzerAdvanced, 0);
    assert.equal((summary.stats.analyzerErrors as unknown[]).length, 1);
    const findings = await m.pg.withTenant(tenant.tenantId, tenant.userId, () => m.store.listFindings(tenant.tenantId, { projectId }));
    const sqli = findings.find((f) => f.ruleId === 'aise.csharp.sqli.tainted-sql-string')!;
    assert.equal(sqli.lifecycleState, 'evidence_collected');
  });
});
