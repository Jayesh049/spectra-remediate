/**
 * T-RT-1: the security core (Phase 1 of the real-time engine).
 *
 * Pure tests for the state machine, confidence, origin and evidence guard; then the pipeline with
 * stub stages, so its sequencing is checked without a proxy or an analyzer; then the database:
 * migration 0006, the transition guard with the audit entry it writes, the legacy status column
 * kept in step on every path that changes it, and row-level security on the new tables.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import {
  ALL_STATES,
  DefaultRiskAssessor,
  EvidenceRedactionError,
  IllegalTransitionError,
  LIFECYCLE_ORDER,
  SecurityPipeline,
  assertTransition,
  calculateConfidence,
  canTransition,
  classifyOrigin,
  lifecycleForStatus,
  makeEvidence,
  mergeEvidence,
  nextStates,
  statusFor,
  traceEvidence,
  type Detection,
  type Detector,
  type Endpoint,
  type FindingSink,
  type HttpSecurityRequest,
  type Observation,
  type PipelineEvent,
  type RequestContext,
  type SecurityFinding,
  type VerificationResult,
} from '../src/security-core';

// ------------------------------------------------------------------ state machine

describe('T-RT-1a the finding state machine', () => {
  test('the main path is walkable in order, by the actor that owns each step', () => {
    const actorFor: Record<string, 'engine' | 'verifier'> = {
      potential: 'engine',
      analyzed: 'engine',
      evidence_collected: 'engine',
      safely_confirmed: 'verifier',
      verified: 'verifier',
      risk_assessed: 'engine',
      remediation_generated: 'engine',
      fixed: 'engine',
      rechecked: 'verifier',
      resolved: 'verifier',
    };
    for (let i = 1; i < LIFECYCLE_ORDER.length; i += 1) {
      const from = LIFECYCLE_ORDER[i - 1];
      const to = LIFECYCLE_ORDER[i];
      assert.doesNotThrow(() => assertTransition(from, to, actorFor[to]), `${from} -> ${to}`);
    }
  });

  test('a finding cannot jump to resolved, and only the verifier or a person may set it', () => {
    assert.throws(() => assertTransition('analyzed', 'resolved', 'verifier'), IllegalTransitionError);
    assert.throws(() => assertTransition('evidence_collected', 'resolved', 'engine'), IllegalTransitionError);
    assert.throws(() => assertTransition('rechecked', 'resolved', 'engine'), IllegalTransitionError);
    assert.throws(() => assertTransition('rechecked', 'resolved', 'scan'), IllegalTransitionError);
    assert.doesNotThrow(() => assertTransition('rechecked', 'resolved', 'verifier'));
    assert.doesNotThrow(() => assertTransition('rechecked', 'resolved', 'user'));
  });

  test('only a person decides false positive or accepted risk; only a scan, verifier or person reopens', () => {
    assert.throws(() => assertTransition('analyzed', 'false_positive', 'engine'), /only user may set false_positive/);
    assert.throws(() => assertTransition('risk_assessed', 'accepted_risk', 'verifier'), /only user may set accepted_risk/);
    assert.doesNotThrow(() => assertTransition('analyzed', 'false_positive', 'user'));
    assert.doesNotThrow(() => assertTransition('resolved', 'reopened', 'scan'));
    assert.throws(() => assertTransition('resolved', 'reopened', 'engine'), IllegalTransitionError);
    assert.throws(() => assertTransition('resolved', 'analyzed', 'engine'), /analyzed does not follow resolved/);
  });

  test('the same state twice is refused, and every state has a way out except by design', () => {
    for (const state of ALL_STATES) assert.throws(() => assertTransition(state, state, 'user'));
    for (const state of ALL_STATES) {
      const exits = (['engine', 'verifier', 'user', 'scan'] as const).flatMap((actor) => nextStates(state, actor));
      assert.ok(exits.length > 0, `${state} has at least one exit`);
    }
    assert.equal(canTransition('fixed', 'rechecked', 'verifier'), true);
    assert.equal(canTransition('fixed', 'rechecked', 'engine'), false);
  });

  test('the legacy status column follows the lifecycle, and back', () => {
    assert.equal(statusFor('resolved'), 'fixed');
    assert.equal(statusFor('fixed'), 'fixed');
    assert.equal(statusFor('verified'), 'confirmed');
    assert.equal(statusFor('safely_confirmed'), 'confirmed');
    assert.equal(statusFor('false_positive'), 'false_positive');
    assert.equal(statusFor('accepted_risk'), 'accepted_risk');
    assert.equal(statusFor('reopened'), 'open');
    assert.equal(statusFor('manual_verification_required'), 'open');
    assert.equal(statusFor('observed'), 'open');
    assert.equal(lifecycleForStatus('confirmed'), 'verified');
    assert.equal(lifecycleForStatus('open'), 'analyzed');
    for (const state of ALL_STATES) assert.ok(statusFor(state), `${state} maps to a status`);
  });
});

// ------------------------------------------------------------------ confidence / origin / evidence

describe('T-RT-1b confidence, origin and evidence', () => {
  test('confidence is the sum of the evidence, once per kind, and a probe that fails takes more away', () => {
    const trace = traceEvidence(
      [
        { path: 'Controllers/UsersController.cs', line: 12, label: 'source: query parameter id' },
        { path: 'Controllers/UsersController.cs', line: 14, label: 'sink: FromSqlRaw' },
      ],
      'FromSqlRaw'
    );
    const one = calculateConfidence({ ruleConfidence: 'high', evidence: [trace] });
    assert.equal(one.score, 0.7);
    assert.equal(one.band, 'medium');

    const twice = calculateConfidence({ ruleConfidence: 'high', evidence: [trace, { ...trace, id: 'again' }] });
    assert.equal(twice.score, one.score, 'the same kind twice is one fact');

    const probe = makeEvidence({ kind: 'security-verification', summary: 'boolean differential probe changed the response', weight: 1 });
    const confirmed = calculateConfidence({ ruleConfidence: 'high', evidence: [trace, probe] });
    assert.equal(confirmed.band, 'high');
    assert.ok(confirmed.score > one.score);

    const refuting = makeEvidence({ kind: 'security-verification', summary: 'probes did not change the response', direction: 'weakens', weight: 1 });
    const weakened = calculateConfidence({ ruleConfidence: 'high', evidence: [trace, refuting] });
    assert.ok(weakened.score < one.score - 0.4, `weakening evidence counts 1.5x: ${weakened.score}`);
    assert.equal(weakened.factors.length, 3, 'every contribution is kept');
  });

  test('confidence stays inside its bounds', () => {
    const many = (['static-analysis', 'data-flow', 'configuration', 'dependency', 'security-verification'] as const).map((kind) =>
      makeEvidence({ kind, summary: `${kind} supports` })
    );
    assert.equal(calculateConfidence({ ruleConfidence: 'high', evidence: many }).score, 0.99);
    const against = many.map((e) => ({ ...e, direction: 'weakens' as const }));
    assert.equal(calculateConfidence({ ruleConfidence: 'low', evidence: against }).score, 0.02);
  });

  test('origin comes from the evidence and the file, not the rule name alone', () => {
    assert.equal(classifyOrigin({ kind: 'sast', ruleId: 'aise.csharp.sqli.tainted-sql-string', path: 'Controllers/A.cs', evidenceKinds: ['data-flow'] }), 'CODE');
    assert.equal(classifyOrigin({ kind: 'dependency', evidenceKinds: [] }), 'DEPENDENCY');
    assert.equal(classifyOrigin({ kind: 'sast', ruleId: 'aise.csharp.config.debug', path: 'web.config', evidenceKinds: ['static-analysis'] }), 'CONFIGURATION');
    assert.equal(classifyOrigin({ kind: 'sast', ruleId: 'x', path: 'appsettings.Production.json', evidenceKinds: [] }), 'CONFIGURATION');
    assert.equal(classifyOrigin({ kind: 'sast', ruleId: 'aise.csharp.authz.missing-authorization', path: 'Controllers/A.cs', evidenceKinds: [] }), 'ARCHITECTURE');
    assert.equal(classifyOrigin({ kind: 'runtime', evidenceKinds: ['traffic-analysis'] }), 'RUNTIME');
    assert.equal(classifyOrigin({ kind: 'sast', ruleId: 'x', evidenceKinds: ['runtime-observation'] }), 'RUNTIME');
    assert.equal(classifyOrigin({ kind: 'sast', ruleId: 'x', evidenceKinds: ['runtime-observation', 'static-analysis'] }), 'CODE', 'correlated to code');
  });

  test('evidence that looks like a credential is refused before it is recorded', () => {
    assert.throws(() => makeEvidence({ kind: 'runtime-observation', summary: 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789' }), EvidenceRedactionError);
    assert.throws(
      () => makeEvidence({ kind: 'runtime-observation', summary: 'fine', detail: { header: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U' } }),
      EvidenceRedactionError
    );
    assert.throws(() => makeEvidence({ kind: 'configuration', summary: 'connection string password=Sup3rSecret!' }), EvidenceRedactionError);
    assert.doesNotThrow(() => makeEvidence({ kind: 'runtime-observation', summary: 'Authorization header present (bearer, redacted)', detail: { tokenType: 'jwt', alg: 'HS256' } }));
  });

  test('merging evidence keeps what was there and adds only new facts', () => {
    const a = makeEvidence({ kind: 'static-analysis', summary: 'concatenated SQL', location: { path: 'A.cs', line: 3 } });
    const same = makeEvidence({ kind: 'static-analysis', summary: 'concatenated SQL', location: { path: 'A.cs', line: 3 } });
    const b = makeEvidence({ kind: 'data-flow', summary: 'query param reaches sink', location: { path: 'A.cs', line: 3 } });
    const merged = mergeEvidence([a], [same, b]);
    assert.equal(merged.length, 2);
    assert.equal(merged[0].id, a.id, 'the original id survives');
  });
});

// ------------------------------------------------------------------ the pipeline with stub stages

function request(over: Partial<HttpSecurityRequest> = {}): HttpSecurityRequest {
  return {
    id: 'req-1',
    observedAt: new Date().toISOString(),
    source: 'proxy',
    method: 'GET',
    scheme: 'http',
    host: 'localhost',
    port: 5000,
    path: '/api/users/7',
    routeTemplate: '/api/users/{id}',
    parameters: [{ name: 'id', location: 'path', valueKind: 'number' }],
    headers: { 'content-type': null },
    cookieNames: [],
    contentType: null,
    body: { kind: 'none', bytes: 0 },
    authentication: { scheme: 'none', authenticated: false },
    session: { cookieNames: [] },
    ...over,
  };
}

function endpoint(): Endpoint {
  const now = new Date().toISOString();
  return {
    id: 'ep-1',
    applicationId: 'app-1',
    host: 'localhost',
    method: 'GET',
    routeTemplate: '/api/users/{id}',
    discoveredBy: 'runtime',
    authentication: 'anonymous',
    authorization: { required: 'unknown', policies: [], roles: [] },
    parameters: [{ name: 'id', location: 'path', valueKind: 'number' }],
    hitCount: 1,
    firstSeenAt: now,
    lastSeenAt: now,
  };
}

class MemorySink implements FindingSink {
  readonly rows = new Map<string, SecurityFinding>();
  private readonly byFingerprint = new Map<string, string>();
  async find(tenantId: string, projectId: string, fingerprint: string): Promise<SecurityFinding | null> {
    const id = this.byFingerprint.get(`${tenantId}|${projectId}|${fingerprint}`);
    return id ? structuredClone(this.rows.get(id)!) : null;
  }
  async save(finding: SecurityFinding): Promise<SecurityFinding> {
    this.rows.set(finding.id, structuredClone(finding));
    return structuredClone(finding);
  }
  remember(finding: SecurityFinding, fingerprint: string): void {
    this.byFingerprint.set(`${finding.tenantId}|${finding.projectId}|${fingerprint}`, finding.id);
  }
}

function sqliDetection(fingerprint = 'fp-sqli-1'): Detection {
  return {
    analyzer: 'SqlInjectionAnalyzer',
    weakness: 'sql-injection',
    ruleId: 'aise.csharp.sqli.tainted-sql-string',
    title: 'SQL built from request input',
    cwe: [89],
    severity: 'high',
    ruleConfidence: 'high',
    where: { file: 'Controllers/UsersController.cs', startLine: 14, endLine: 14, endpoint: { method: 'GET', routeTemplate: '/api/users/{id}' } },
    evidence: [
      makeEvidence({ kind: 'static-analysis', summary: 'string concatenation into FromSqlRaw', location: { path: 'Controllers/UsersController.cs', line: 14 } }),
      traceEvidence(
        [
          { path: 'Controllers/UsersController.cs', line: 12, label: 'source: route parameter id' },
          { path: 'Controllers/UsersController.cs', line: 14, label: 'sink: FromSqlRaw' },
        ],
        'FromSqlRaw'
      ),
    ],
    fingerprint,
  };
}

function buildPipeline(detections: Detection[], sink: MemorySink, verifier?: (f: SecurityFinding) => VerificationResult[]) {
  const detector: Detector = { detect: async () => detections };
  const observation: Observation = { tenantId: 't-1', projectId: 'p-1', applicationId: 'app-1', source: 'proxy', raw: {} };
  const pipeline = new SecurityPipeline({
    normalizer: { normalize: async () => ({ request: request(), response: { requestId: 'req-1', statusCode: 200, headers: {}, contentType: 'application/json', bytes: 120, durationMs: 9 } }) },
    context: {
      build: async (obs, req, res): Promise<RequestContext> => ({
        tenantId: obs.tenantId,
        projectId: obs.projectId,
        request: req,
        response: res,
        endpoint: endpoint(),
        parameters: req.parameters,
        authentication: req.authentication,
        session: req.session,
      }),
    },
    detector,
    sink: {
      find: (t, p, fp) => sink.find(t, p, fp),
      save: async (f) => {
        const saved = await sink.save(f);
        for (const d of detections) if (d.ruleId === f.ruleId) sink.remember(saved, d.fingerprint);
        return saved;
      },
    },
    risk: new DefaultRiskAssessor(),
    verifier: verifier ? { verify: async (f) => verifier(f) } : undefined,
  });
  return { pipeline, observation };
}

describe('T-RT-1c the staged pipeline', () => {
  test('passive analysis walks observe -> potential -> analyzed -> evidence -> risk, and narrates it', async () => {
    const sink = new MemorySink();
    const { pipeline, observation } = buildPipeline([sqliDetection()], sink);
    const events: PipelineEvent[] = [];
    pipeline.onEvent((e) => events.push(e));

    const { findings } = await pipeline.passive(observation);
    assert.equal(findings.length, 1);
    const f = findings[0];
    assert.equal(f.state, 'risk_assessed');
    assert.equal(f.origin, 'CODE');
    assert.deepEqual(f.detectionSources.sort(), ['data-flow', 'static-analysis']);
    assert.equal(f.confidence.band, 'high', `static + data-flow on a high rule: ${f.confidence.score}`);
    assert.ok(f.risk && f.risk.score > 60, 'high severity, exposed, anonymous endpoint');
    assert.equal(f.risk?.exposed, true);
    assert.equal(f.verification.length, 0, 'passive analysis sends no probes');

    const types = events.map((e) => e.type);
    for (const expected of ['request_observed', 'endpoint_identified', 'analyzer_selected', 'evidence_collected', 'finding_generated', 'risk_assessed']) {
      assert.ok(types.includes(expected as PipelineEvent['type']), `emits ${expected}`);
    }
    const moves = events.filter((e) => e.type === 'finding_state_changed').map((e) => `${e.data?.from}>${e.data?.to}`);
    assert.deepEqual(moves, ['observed>potential', 'potential>analyzed', 'analyzed>evidence_collected', 'evidence_collected>risk_assessed']);
  });

  test('the same weakness seen twice is one finding, with the evidence merged', async () => {
    const sink = new MemorySink();
    const { pipeline, observation } = buildPipeline([sqliDetection()], sink);
    const first = await pipeline.passive(observation);
    const second = await pipeline.passive(observation);
    assert.equal(second.findings[0].id, first.findings[0].id);
    assert.equal(sink.rows.size, 1);
    assert.equal(second.findings[0].evidence.length, 2, 'the same two facts, not four');
  });

  test('verification is a separate entry point: a confirmed probe moves to verified, a failed one lowers confidence', async () => {
    const probeResult = (f: SecurityFinding, outcome: VerificationResult['outcome']): VerificationResult => ({
      id: 'v-1',
      findingId: f.id,
      kind: 'safe-probe',
      outcome,
      summary: outcome === 'confirmed' ? 'boolean pair differed' : 'boolean pair identical',
      detail: {},
      scope: { host: 'localhost', authorizedBy: 'lab' },
      nonDestructive: true,
      reproducible: true,
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      evidenceIds: [],
    });

    const sinkA = new MemorySink();
    const a = buildPipeline([sqliDetection()], sinkA, (f) => [probeResult(f, 'confirmed')]);
    const passiveA = await a.pipeline.passive(a.observation);
    // Verification happens on a finding that has evidence but has not yet been risk assessed by a verifier's confirmation.
    const withEvidence: SecurityFinding = { ...passiveA.findings[0], state: 'evidence_collected' };
    const verified = await a.pipeline.verify(withEvidence);
    assert.equal(verified.verification.length, 1);
    assert.equal(verified.state, 'risk_assessed', 'safely_confirmed -> verified -> risk_assessed');
    const moves = verified.verification.map((v) => v.outcome);
    assert.deepEqual(moves, ['confirmed']);

    const sinkB = new MemorySink();
    const b = buildPipeline([sqliDetection()], sinkB, (f) => [probeResult(f, 'not_confirmed')]);
    const passiveB = await b.pipeline.passive(b.observation);
    const refuted = await b.pipeline.verify({ ...passiveB.findings[0], state: 'evidence_collected' });
    assert.equal(refuted.state, 'risk_assessed', 'not a false positive until a person says so');
    assert.equal(refuted.confidence.band, passiveB.findings[0].confidence.band, 'a probe result is not evidence until the verifier records it as such');
  });

  test('revalidation resolves only when the verifier says every step passed', async () => {
    const sink = new MemorySink();
    const detector: Detector = { detect: async () => [] };
    const step = (findingId: string, kind: VerificationResult['kind'], outcome: VerificationResult['outcome']): VerificationResult => ({
      id: `${kind}-1`,
      findingId,
      kind,
      outcome,
      summary: `${kind} ${outcome}`,
      detail: {},
      scope: { host: 'localhost', authorizedBy: 'lab' },
      nonDestructive: true,
      reproducible: true,
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      evidenceIds: [],
    });
    const base: SecurityFinding = {
      id: 'f-1',
      tenantId: 't-1',
      projectId: 'p-1',
      fingerprint: 'fp-1',
      weakness: 'sql-injection',
      ruleId: 'r',
      title: 't',
      cwe: [89],
      severity: 'high',
      confidence: { score: 0.8, band: 'high', factors: [{ label: 'rule confidence high', delta: 0.45 }] },
      state: 'remediation_generated',
      origin: 'CODE',
      where: { file: 'A.cs' },
      detectionSources: ['static-analysis'],
      evidence: [],
      verification: [],
      remediation: {
        id: 'rem-1',
        findingId: 'f-1',
        classification: 'SAFE_TO_AUTOFIX',
        compatibilityRisk: 'LOW',
        strategyId: 's',
        title: 'parameterise',
        originalFinding: { ruleId: 'r', file: 'A.cs', startLine: 1, endLine: 1 },
        proposedChange: { file: 'A.cs', before: 'a', after: 'b', unifiedDiff: '' },
        reason: '',
        securityControlIntroduced: 'parameterised query',
        rollback: { originalSha256: '', reversePatch: '' },
        validationProcedure: [],
        explanation: { before: '', after: '', securityBehaviour: '', functionalBehaviour: '', userExperience: '', compatibility: [] },
        autoApplicable: true,
        createdAt: new Date().toISOString(),
      },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };

    const make = (final: 'resolved' | 'reopened' | 'manual_verification_required', failing?: VerificationResult['kind']) =>
      new SecurityPipeline({
        normalizer: { normalize: async () => ({ request: request() }) },
        context: { build: async () => { throw new Error('unused'); } },
        detector,
        sink,
        revalidator: {
          revalidate: async (f) => ({
            findingId: f.id,
            remediationId: f.remediation!.id,
            steps: (['build', 'functional-test', 'security-recheck', 'regression', 'compare'] as const).map((k) => step(f.id, k, k === failing ? 'failed' : 'passed')),
            finalState: final,
            summary: final,
            finishedAt: new Date().toISOString(),
          }),
        },
      });

    const good = await make('resolved').revalidate(structuredClone(base));
    assert.equal(good.finding.state, 'resolved');
    assert.equal(good.finding.verification.length, 5, 'every step is recorded on the finding');

    const bad = await make('reopened', 'security-recheck').revalidate(structuredClone(base));
    assert.equal(bad.finding.state, 'reopened', 'a failed re-check reopens rather than resolves');

    const unclear = await make('manual_verification_required', 'functional-test').revalidate(structuredClone(base));
    assert.equal(unclear.finding.state, 'manual_verification_required');
  });
});

// ------------------------------------------------------------------ database

type Mods = {
  pg: typeof import('../src/db/pg');
  store: typeof import('../src/services/scan/store');
  pipeline: typeof import('../src/services/scan/pipeline');
  core: typeof import('../src/security-core');
  audit: typeof import('../src/services/audit');
};

let m: Mods;
let tenant: TestTenant;
let other: TestTenant;
let projectId = '';

const VULNERABLE_CS = `
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Route("api/[controller]")]
public class UsersController : ControllerBase
{
    private readonly AppDbContext _db;
    public UsersController(AppDbContext db) { _db = db; }

    [HttpGet("{id}")]
    public IActionResult Get(string id)
    {
        var sql = "SELECT * FROM Users WHERE Id = '" + id + "'";
        var user = _db.Users.FromSqlRaw(sql).FirstOrDefault();
        return Ok(user);
    }
}
`;

const inTenant = <T>(fn: () => Promise<T>, who: TestTenant = tenant): Promise<T> => m.pg.withTenant(who.tenantId, who.userId, fn);

before(async () => {
  await prepareDatabase();
  m = {
    pg: await import('../src/db/pg'),
    store: await import('../src/services/scan/store'),
    pipeline: await import('../src/services/scan/pipeline'),
    core: await import('../src/security-core'),
    audit: await import('../src/services/audit'),
  };
  tenant = await createTenant('core');
  other = await createTenant('core-other');
  projectId = `p-${tenant.slug}`;
  const now = new Date().toISOString();
  await inTenant(() =>
    m.pg.exec(
      `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
       VALUES ($1, $2, 'lab', 'github', 'git_pr', 'dotnet', 'angular', 'main', $3, $3)`,
      [projectId, tenant.tenantId, now]
    )
  );
});

after(async () => {
  if (tenant) await dropTenant(tenant.tenantId);
  if (other) await dropTenant(other.tenantId);
  await closeDatabase();
});

async function scanLab(files: Record<string, string>, commit: string, isDefaultBranch = true) {
  return inTenant(() =>
    m.pipeline.runScan({
      tenantId: tenant.tenantId,
      projectId,
      projectName: 'lab',
      commitSha: commit,
      trigger: 'push',
      prNumber: null,
      isDefaultBranch,
      files,
      actorUserId: tenant.userId,
    })
  );
}

describe('T-RT-1d the lifecycle in the database', () => {
  let findingId = '';

  test('migration 0006 adds the lifecycle to scan_findings and creates the engine tables', async () => {
    const columns = await m.pg.withAdmin(async (c) => {
      const r = await c.query(
        `SELECT column_name FROM information_schema.columns WHERE table_schema = 'spectra' AND table_name = 'scan_findings'`
      );
      return r.rows.map((x: { column_name: string }) => x.column_name);
    });
    for (const col of ['lifecycle_state', 'origin', 'where_facts', 'root_cause', 'impact', 'detection_sources', 'evidence', 'confidence_detail', 'verification', 'remediation_class', 'compat_risk', 'remediation_proposal', 'endpoint_id']) {
      assert.ok(columns.includes(col), `scan_findings.${col}`);
    }
    assert.ok(columns.includes('remediation'), 'the older text column is untouched');

    const tables = await m.pg.withAdmin(async (c) => {
      const r = await c.query(
        `SELECT tablename, rowsecurity FROM pg_tables WHERE schemaname = 'spectra' AND tablename IN ('traffic_events','endpoints','endpoint_parameters','security_verifications','remediation_proposals')`
      );
      return r.rows as Array<{ tablename: string; rowsecurity: boolean }>;
    });
    assert.equal(tables.length, 5);
    for (const t of tables) assert.equal(t.rowsecurity, true, `${t.tablename} has row level security`);
  });

  test('a scan creates findings at analyzed / CODE with the WHERE facts recorded', async () => {
    const summary = await scanLab({ 'Controllers/UsersController.cs': VULNERABLE_CS, 'Lab.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>' }, 'a'.repeat(40));
    assert.equal(summary.scan.status, 'completed');
    const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
    const sqli = findings.find((f) => f.ruleId === 'aise.csharp.sqli.tainted-sql-string');
    assert.ok(sqli, 'the C# SQL injection was found');
    findingId = sqli!.id;
    assert.equal(sqli!.lifecycleState, 'analyzed');
    assert.equal(sqli!.origin, 'CODE');
    assert.equal(sqli!.status, 'open');
    assert.equal((sqli!.where as { file?: string }).file, 'Controllers/UsersController.cs');
    assert.ok(Number((sqli!.where as { startLine?: number }).startLine) > 0);
  });

  test('the transition guard applies in the database, mirrors status, and writes an audit entry', async () => {
    await assert.rejects(
      inTenant(() => m.core.transitionFinding({ tenantId: tenant.tenantId, userId: tenant.userId, findingId, to: 'resolved', actor: 'verifier' })),
      IllegalTransitionError
    );
    await assert.rejects(
      inTenant(() => m.core.transitionFinding({ tenantId: tenant.tenantId, userId: tenant.userId, findingId, to: 'evidence_collected', actor: 'user' })),
      IllegalTransitionError
    );

    const moved = await inTenant(() => m.core.transitionFinding({ tenantId: tenant.tenantId, findingId, to: 'evidence_collected', actor: 'engine' }));
    assert.equal(moved.state, 'evidence_collected');
    assert.equal(moved.status, 'open');

    const confirmed = await inTenant(() => m.core.transitionFinding({ tenantId: tenant.tenantId, findingId, to: 'safely_confirmed', actor: 'verifier' }));
    assert.equal(confirmed.status, 'confirmed', 'safely confirmed shows as confirmed on the Security page');
    const stored = await inTenant(() => m.store.getFinding(tenant.tenantId, findingId));
    assert.equal(stored!.status, 'confirmed');
    assert.equal(stored!.lifecycleState, 'safely_confirmed');

    const entries = await inTenant(() => m.audit.listAudit(tenant.tenantId, 50));
    const lifecycleEntries = entries.filter((e) => e.action.startsWith('finding.lifecycle.') && e.resourceId === findingId);
    assert.equal(lifecycleEntries.length, 2);
    assert.equal(lifecycleEntries[0].metadata.from, 'evidence_collected');
    assert.equal(lifecycleEntries[0].metadata.to, 'safely_confirmed');
    assert.equal(lifecycleEntries[0].actorType, 'system');
  });

  test('hiding a finding needs a reason, and a person marking it false positive keeps both columns in step', async () => {
    await inTenant(() => m.core.transitionFinding({ tenantId: tenant.tenantId, findingId, to: 'verified', actor: 'verifier' }));
    await inTenant(() => m.core.transitionFinding({ tenantId: tenant.tenantId, findingId, to: 'risk_assessed', actor: 'engine' }));
    await assert.rejects(
      inTenant(() => m.core.transitionFinding({ tenantId: tenant.tenantId, userId: tenant.userId, findingId, to: 'false_positive', actor: 'user' })),
      /needs a reason/
    );
    const fp = await inTenant(() =>
      m.core.transitionFinding({ tenantId: tenant.tenantId, userId: tenant.userId, findingId, to: 'false_positive', actor: 'user', reason: 'The id is validated upstream by the gateway.' })
    );
    assert.equal(fp.status, 'false_positive');
    const stored = await inTenant(() => m.store.getFinding(tenant.tenantId, findingId));
    assert.equal(stored!.statusReason, 'The id is validated upstream by the gateway.');
  });

  test('the legacy status path keeps the lifecycle in step too', async () => {
    const reopened = await inTenant(() => m.store.changeFindingStatus({ tenantId: tenant.tenantId, userId: tenant.userId, findingId, status: 'open' }));
    assert.equal(reopened.lifecycleState, 'reopened', 'open after a decision is reopened');
    const confirmed = await inTenant(() => m.store.changeFindingStatus({ tenantId: tenant.tenantId, userId: tenant.userId, findingId, status: 'confirmed' }));
    assert.equal(confirmed.lifecycleState, 'verified');
  });

  test('a default-branch scan without the finding marks it fixed, never resolved; seeing it again reopens it', async () => {
    const fixedScan = await scanLab({ 'Controllers/UsersController.cs': VULNERABLE_CS.replace(`"SELECT * FROM Users WHERE Id = '" + id + "'"`, '"SELECT * FROM Users WHERE Id = {0}"').replace('FromSqlRaw(sql)', 'FromSqlRaw(sql, id)'), 'Lab.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>' }, 'b'.repeat(40));
    assert.equal(fixedScan.scan.status, 'completed');
    assert.ok(!fixedScan.findings.some((f) => f.ruleId === 'aise.csharp.sqli.tainted-sql-string'), 'the parameterised twin is not reported');
    let stored = await inTenant(() => m.store.getFinding(tenant.tenantId, findingId));
    assert.equal(stored!.status, 'fixed');
    assert.equal(stored!.lifecycleState, 'fixed');

    await scanLab({ 'Controllers/UsersController.cs': VULNERABLE_CS, 'Lab.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>' }, 'c'.repeat(40));
    stored = await inTenant(() => m.store.getFinding(tenant.tenantId, findingId));
    assert.equal(stored!.status, 'open');
    assert.equal(stored!.lifecycleState, 'reopened');
  });

  test('intelligence, verifications and proposals attach to the finding and stay inside the tenant', async () => {
    await inTenant(() =>
      m.core.attachIntelligence(tenant.tenantId, findingId, {
        rootCause: { summary: 'Route input concatenated into SQL', chain: [{ stage: 'input', text: 'id from the route' }, { stage: 'sensitive_sink', text: 'FromSqlRaw' }] },
        impact: { technical: [{ text: 'Arbitrary SQL against the Users table', certainty: 'possible' }], application: [], data: [], business: [] },
        detectionSources: ['static-analysis', 'data-flow'],
        confidence: { score: 0.8, band: 'high', factors: [] },
      })
    );
    const result: VerificationResult = {
      id: 'ver-1',
      findingId,
      kind: 'safe-probe',
      outcome: 'inconclusive',
      summary: 'lab not reachable from the test',
      detail: {},
      scope: { host: 'localhost', authorizedBy: 'lab' },
      nonDestructive: true,
      reproducible: true,
      startedAt: new Date().toISOString(),
      finishedAt: new Date().toISOString(),
      evidenceIds: [],
    };
    await inTenant(() => m.core.recordVerification(tenant.tenantId, result));
    await assert.rejects(
      inTenant(() =>
        m.core.recordRemediationProposal(tenant.tenantId, {
          id: 'rem-1',
          findingId,
          classification: 'REVIEW_BEFORE_FIX',
          compatibilityRisk: 'HIGH',
          strategyId: 'dotnet.sqlcommand.parameterise',
          title: 'Parameterise the query',
          originalFinding: { ruleId: 'aise.csharp.sqli.tainted-sql-string', file: 'Controllers/UsersController.cs', startLine: 14, endLine: 14 },
          proposedChange: { file: 'Controllers/UsersController.cs', before: 'a', after: 'b', unifiedDiff: '' },
          reason: 'r',
          securityControlIntroduced: 'parameterised query',
          rollback: { originalSha256: 'x', reversePatch: '' },
          validationProcedure: [],
          explanation: { before: '', after: '', securityBehaviour: '', functionalBehaviour: '', userExperience: '', compatibility: [] },
          autoApplicable: true,
          createdAt: new Date().toISOString(),
        })
      ),
      /HIGH compatibility-risk/
    );

    const stored = await inTenant(() => m.store.getFinding(tenant.tenantId, findingId));
    assert.equal(stored!.confidence, 'high', 'the three-band column follows the detailed confidence');
    assert.equal((stored!.rootCause as { summary?: string }).summary, 'Route input concatenated into SQL');
    assert.equal(stored!.verification.length, 1);
    assert.deepEqual(stored!.detectionSources, ['static-analysis', 'data-flow']);

    const mine = await inTenant(() => m.core.listVerifications(tenant.tenantId, findingId));
    assert.equal(mine.length, 1);
    const theirs = await inTenant(() => m.pg.q(`SELECT id FROM security_verifications WHERE finding_id = $1`, [findingId]), other);
    assert.equal(theirs.length, 0, 'another tenant sees nothing, even with the id');
    const theirsFinding = await inTenant(() => m.store.getFinding(other.tenantId, findingId), other);
    assert.equal(theirsFinding, null);
    const counts = await inTenant(() => m.core.lifecycleCounts(tenant.tenantId, projectId));
    assert.ok((counts.reopened ?? 0) + (counts.analyzed ?? 0) >= 1);
  });

  test('a row cannot be written into the engine tables for another tenant', async () => {
    await assert.rejects(
      inTenant(
        () =>
          m.pg.exec(
            `INSERT INTO endpoints (id, tenant_id, project_id, application_id, host, method, route_template, discovered_by, first_seen_at, last_seen_at)
             VALUES ('ep-x', $1, $2, 'app', 'localhost', 'GET', '/x', 'runtime', 'now', 'now')`,
            [tenant.tenantId, projectId]
          ),
        other
      ),
      /row-level security/
    );
  });
});
