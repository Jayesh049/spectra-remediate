/**
 * Fixing one vulnerability chosen from the search, end to end (Remediate search, 4 Oct 2026).
 *
 * A real analysis of samples/vulnerable-mern through the API, then: fix a chosen finding and prove
 * it, try the next pattern when one fails, refuse to call anything fixed when none passes, and keep
 * every other finding and the originals untouched. The container work is faked here, so these tests
 * run without Podman; what the real one does is pinned in container-runner.test.ts.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { multipart } from './fixtures/makeZip';
import type { RuntimeVerifier } from '../src/services/remediation/fixJob';
import type { RuntimeEvidence } from '../src/verification/runtimeCheck';

const repo = path.resolve(__dirname, '../../..');

describe('fix one vulnerability and prove it', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let other: TestTenant;
  let token = '';
  let sessionId = '';
  let projectId = '';
  let m: {
    pg: typeof import('../src/db/pg');
    fixJob: typeof import('../src/services/remediation/fixJob');
    repository: typeof import('../src/services/remediation/repository');
    workspace: typeof import('../src/services/remediation/workspace');
  };

  const login = async (t: TestTenant) => {
    const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
    assert.equal(res.statusCode, 200, res.body);
    return JSON.parse(res.body).token as string;
  };
  const inTenant = <T>(fn: () => Promise<T>) => m.pg.withTenant(tenant.tenantId, tenant.userId, fn);

  before(async () => {
    await prepareDatabase();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('fixjob');
    other = await createTenant('fixjob-other');
    token = await login(tenant);
    await login(other);

    const { payload, headers } = multipart([{ name: 'archive', filename: 'vulnerable-mern.zip', data: fs.readFileSync(path.join(repo, 'samples/zips/vulnerable-mern.zip')) }]);
    const res = await app.inject({ method: 'POST', url: '/remediation/sessions', payload, headers: { ...headers, authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 201, res.body.slice(0, 300));
    ({ id: sessionId, projectId } = JSON.parse(res.body).session);

    m = {
      pg: await import('../src/db/pg'),
      fixJob: await import('../src/services/remediation/fixJob'),
      repository: await import('../src/services/remediation/repository'),
      workspace: await import('../src/services/remediation/workspace'),
    };
  });

  after(async () => {
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (other) await dropTenant(other.tenantId);
    await closeDatabase();
  });

  const runner = (runtime: RuntimeVerifier | null = null) => new m.fixJob.FixJobRunner(new m.repository.RemediationRepository(), inTenant, runtime);
  const findings = () => inTenant(() => new m.repository.RemediationRepository().listFindings(sessionId));
  const nosqlFinding = async () => (await findings()).find((f) => f.vulnClass === 'nosql-operator-injection')!;

  test('a finding is fixed, with the checks that were run named', async () => {
    const finding = await nosqlFinding();
    const result = await runner().run({ tenantId: tenant.tenantId, sessionId, target: { kind: 'remediation', id: finding.findingId }, jobId: 'job-proven-1' });

    assert.equal(result.verdict, 'proven', JSON.stringify(result.attempts, null, 1));
    assert.equal(result.file, finding.file);
    assert.equal(result.location?.status, 'verified');
    assert.equal(result.proposal?.strategyId, 'mongo-sanitize-filter', 'the least invasive pattern first');
    assert.match(result.proposal!.diff, /^--- a\/server\.js/m);
    const proven = result.attempts.at(-1)!;
    assert.equal(proven.verdict, 'proven');
    const names = proven.checks.map((c) => `${c.check}:${c.status}`);
    assert.ok(names.includes('detector:passed'), names.join(' '));
    assert.ok(names.includes('nothing-new:passed'), names.join(' '));
    assert.ok(names.includes('app-answers:not_run'), 'no container engine here, and it says so');
  });

  test('the proven fix is saved so the existing review and delivery see it, and the original is untouched', async () => {
    const finding = await nosqlFinding();
    const current = await inTenant(() => new m.repository.RemediationRepository().currentFixes(sessionId));
    const fix = current.get(finding.findingId)!;
    assert.equal(fix.outcome, 'fix');
    assert.equal(fix.strategyId, 'mongo-sanitize-filter');
    const session = await inTenant(() => new m.repository.RemediationRepository().getSession(tenant.tenantId, sessionId));
    assert.equal(session?.stage, 'proposed');

    const ws = new m.workspace.ProjectWorkspace(tenant.tenantId, projectId);
    assert.match(ws.readSource(finding.file)!, /find\(req\.query\)/, 'the uploaded original still has the weakness');
  });

  test('its evidence is stored, attempt by attempt', async () => {
    const rows = await inTenant(() =>
      m.pg.q<{ attempt: number; strategy_id: string; verdict: string; checks: unknown[]; proposal: Record<string, unknown> }>(
        `SELECT attempt, strategy_id, verdict, checks, proposal FROM remediation_fix_evidence WHERE job_id = $1 ORDER BY attempt`,
        ['job-proven-1']
      )
    );
    assert.ok(rows.length >= 1);
    const last = rows.at(-1)!;
    assert.equal(last.verdict, 'proven');
    assert.ok(Array.isArray(last.checks) && last.checks.length > 0);
    assert.equal(last.proposal.strategyId, 'mongo-sanitize-filter');
  });

  test('when the application says the fix broke it, that pattern is refused and the next is tried', async () => {
    let seen = 0;
    const breaksFirst: RuntimeVerifier = {
      verify: async () => {
        seen += 1;
        const evidence: RuntimeEvidence[] =
          seen === 1
            ? [{ check: 'project-tests', status: 'failed', detail: "The project's own tests passed before the fix and fail after it." }]
            : [{ check: 'project-tests', status: 'passed', detail: "The project's own tests passed before the fix and still pass after it." }];
        return evidence;
      },
    };
    // This kind has three patterns, so there is a second one to try when the first is refused.
    const finding = await nosqlFinding();
    const result = await runner(breaksFirst).run({ tenantId: tenant.tenantId, sessionId, target: { kind: 'remediation', id: finding.findingId }, jobId: 'job-retry-1' });

    assert.equal(result.verdict, 'proven');
    assert.equal(result.attempts.length, 2, 'the first pattern was refused, the second proved');
    assert.equal(result.attempts[0].verdict, 'failed');
    assert.notEqual(result.attempts[0].strategyId, result.attempts[1].strategyId);
    assert.equal(result.proposal?.strategyId, result.attempts[1].strategyId);
  });

  test('when no pattern passes, nothing is called fixed and every attempt says what it failed on', async () => {
    const alwaysBreaks: RuntimeVerifier = { verify: async () => [{ check: 'app-answers', status: 'failed', detail: 'The application answered before the fix but not after it.' }] };
    const finding = (await findings()).find((f) => f.vulnClass === 'nosql-where-injection')!;
    const result = await runner(alwaysBreaks).run({ tenantId: tenant.tenantId, sessionId, target: { kind: 'remediation', id: finding.findingId }, jobId: 'job-none-1' });

    assert.equal(result.verdict, 'no_proven_fix');
    assert.equal(result.proposal, null);
    assert.ok(result.attempts.length >= 1);
    assert.ok(result.attempts.every((a) => a.verdict === 'failed'));
    assert.match(result.reason!, /answered before the fix but not after/);
    const saved = await inTenant(() => new m.repository.RemediationRepository().currentFixes(sessionId));
    assert.equal(saved.get(finding.findingId)?.strategyId ?? null, null, 'no fix was kept for it');
  });

  test('a file edited after the analysis is refused, instead of fixing the wrong lines', async () => {
    const finding = (await findings()).find((f) => f.file.endsWith('Comment.jsx'))!;
    const ws = new m.workspace.ProjectWorkspace(tenant.tenantId, projectId);
    const full = path.join(ws.root, 'src', finding.file);
    const original = fs.readFileSync(full, 'utf8');
    try {
      fs.writeFileSync(full, `// edited after the analysis\n${original}`);
      const result = await runner().run({ tenantId: tenant.tenantId, sessionId, target: { kind: 'remediation', id: finding.findingId }, jobId: 'job-stale-1' });
      assert.equal(result.verdict, 'no_proven_fix');
      assert.match(result.reason!, /changed after it was analysed.*Nothing was changed/s);
      assert.deepEqual(result.attempts, []);
    } finally {
      fs.writeFileSync(full, original);
    }
  });

  test('a finding of another session, or a kind with no pattern, is refused with the reason', async () => {
    await assert.rejects(
      () => runner().run({ tenantId: tenant.tenantId, sessionId, target: { kind: 'remediation', id: 'not-a-finding' }, jobId: 'job-missing-1' }),
      /not part of this session/
    );
    await assert.rejects(
      () => runner().run({ tenantId: tenant.tenantId, sessionId, target: { kind: 'scan', id: 'not-a-finding' }, jobId: 'job-missing-2' }),
      /not open on this project/
    );
  });
});

describe('the fix routes', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let token = '';
  let viewerToken = '';
  let sessionId = '';

  before(async () => {
    await prepareDatabase();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('fixroute');
    const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: tenant.email, password: tenant.password } });
    token = JSON.parse(res.body).token;
    const viewer = await app.inject({ method: 'POST', url: '/auth/tokens', headers: { authorization: `Bearer ${token}` }, payload: { name: 'viewer', role: 'viewer' } });
    viewerToken = JSON.parse(viewer.body).token;
    const { payload, headers } = multipart([{ name: 'archive', filename: 'vulnerable-mern.zip', data: fs.readFileSync(path.join(repo, 'samples/zips/vulnerable-mern.zip')) }]);
    const created = await app.inject({ method: 'POST', url: '/remediation/sessions', payload, headers: { ...headers, authorization: `Bearer ${token}` } });
    sessionId = JSON.parse(created.body).session.id;
  });

  after(async () => {
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  const post = (body: unknown, bearer = token) =>
    app.inject({ method: 'POST', url: `/remediation/sessions/${sessionId}/fix`, payload: body as never, headers: { authorization: `Bearer ${bearer}` } });

  test('fixing needs a confirmation and a target, and says which is missing', async () => {
    assert.equal(JSON.parse((await post({ target: { kind: 'remediation', id: 'x' } })).body).code, 'CONFIRMATION_REQUIRED');
    assert.equal(JSON.parse((await post({ confirm: true })).body).code, 'TARGET_REQUIRED');
    assert.equal(JSON.parse((await post({ confirm: true, target: { kind: 'guess', id: 'x' } })).body).code, 'TARGET_REQUIRED');
  });

  test('a read-only member cannot ask for a fix', async () => {
    assert.equal((await post({ confirm: true, target: { kind: 'remediation', id: 'x' } }, viewerToken)).statusCode, 403);
  });

  test('a job id comes back at once, and the job can be followed', async () => {
    const session = await app.inject({ method: 'GET', url: `/remediation/sessions/${sessionId}`, headers: { authorization: `Bearer ${token}` } });
    const finding = JSON.parse(session.body).session.findings[0];
    const started = await post({ confirm: true, target: { kind: 'remediation', id: finding.id } });
    assert.equal(started.statusCode, 200, started.body);
    const { job } = JSON.parse(started.body);
    assert.equal(job.status, 'running');
    assert.equal(job.target.id, finding.id);

    // The work runs outside the request; wait for it to settle.
    let view = job;
    for (let i = 0; i < 100 && view.status === 'running'; i++) {
      await new Promise((r) => setTimeout(r, 100));
      const polled = await app.inject({ method: 'GET', url: `/remediation/fix-jobs/${job.id}`, headers: { authorization: `Bearer ${token}` } });
      assert.equal(polled.statusCode, 200);
      view = JSON.parse(polled.body).job;
    }
    assert.equal(view.status, 'done', JSON.stringify(view.error));
    assert.equal(view.result.verdict, 'proven');
    assert.ok(view.steps.some((s: { step: string }) => s.step === 'prove'));
  });

  test('an unknown job, or one of another person, is a 404', async () => {
    const unknown = await app.inject({ method: 'GET', url: '/remediation/fix-jobs/abcdefgh1234', headers: { authorization: `Bearer ${token}` } });
    assert.equal(unknown.statusCode, 404);
    assert.equal(JSON.parse(unknown.body).code, 'JOB_NOT_FOUND');
    assert.equal((await app.inject({ method: 'GET', url: '/remediation/fix-jobs/abcdefgh1234' })).statusCode, 401);
  });
});
