/**
 * Fixing a protection the configuration leaves out, and proving it (5 Oct 2026).
 *
 * The application is the audited-shape fixture (fixtures/aspnetApp.ts). The runtime here is a
 * stand-in: it answers like an IIS older than 10, which refuses removeServerHeader, so the job has to
 * fall back to removing the header in the application's own code, which is the second approach.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { APP, auditedApp, auditedAppZip } from './fixtures/aspnetApp';
import { multipart } from './fixtures/makeZip';
import type { RuntimeVerifier } from '../src/services/remediation/fixJob';

describe('fixing a missing protection', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let token = '';
  let sessionId = '';
  let projectId = '';
  let m: {
    pg: typeof import('../src/db/pg');
    fixJob: typeof import('../src/services/remediation/fixJob');
    repository: typeof import('../src/services/remediation/repository');
    proof: typeof import('../src/services/remediation/fixProof');
  };

  const inTenant = <T>(fn: () => Promise<T>) => m.pg.withTenant(tenant.tenantId, tenant.userId, fn);
  const runner = (runtime: RuntimeVerifier | null = null) => new m.fixJob.FixJobRunner(new m.repository.RemediationRepository(), inTenant, runtime);
  const findingId = async (key: string) =>
    (await inTenant(() => m.pg.q1<{ id: string }>(`SELECT id FROM scan_findings WHERE project_id = $1 AND rule_id = $2`, [projectId, `aise.dotnet.config.${key}`])))!.id;

  before(async () => {
    await prepareDatabase();
    (await import('../src/analyzers')).registerDefaultAnalyzers();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('fix-missing');
    token = JSON.parse((await app.inject({ method: 'POST', url: '/auth/login', payload: { email: tenant.email, password: tenant.password } })).body).token;
    const { payload, headers } = multipart([{ name: 'archive', filename: 'webapp.zip', data: auditedAppZip() }]);
    const res = await app.inject({ method: 'POST', url: '/remediation/sessions', payload, headers: { ...headers, authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 201, res.body.slice(0, 300));
    ({ id: sessionId, projectId } = JSON.parse(res.body).session);
    m = {
      pg: await import('../src/db/pg'),
      fixJob: await import('../src/services/remediation/fixJob'),
      repository: await import('../src/services/remediation/repository'),
      proof: await import('../src/services/remediation/fixProof'),
    };
  });

  after(async () => {
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('the Server header: when IIS refuses removeServerHeader, the application removes the header itself', async () => {
    const seen: string[] = [];
    const oldIis: RuntimeVerifier = {
      async verify(input) {
        seen.push(input.file);
        const all = { ...(input.changes ?? { [input.file]: input.fixed }) };
        const refused = Object.values(all).some((c) => c.includes('removeServerHeader'));
        return [refused ? { check: 'app-answers', status: 'failed', detail: 'HTTP Error 500.19: unrecognized attribute removeServerHeader' } : { check: 'app-answers', status: 'passed', detail: 'The application answers before and after.' }];
      },
    };
    const result = await runner(oldIis).run({ tenantId: tenant.tenantId, sessionId, target: { kind: 'scan', id: await findingId('serverHeader') }, jobId: 'job-server-header' });
    assert.equal(result.verdict, 'proven', JSON.stringify(result.attempts.map((a) => [a.strategyId, a.checks.filter((c) => c.status !== 'passed')]), null, 1));
    assert.deepEqual(result.attempts.map((a) => `${a.strategyId}:${a.verdict}`), ['config-remove-server-header:failed', 'code-remove-server-header:proven']);
    assert.equal(result.file, `${APP}/Global.asax.cs`);
    assert.deepEqual(seen, [`${APP}/Web.config`, `${APP}/Global.asax.cs`]);
    assert.match(result.proposal!.diff, /Application_PreSendRequestHeaders/);
  });

  test('the error page: customErrors goes On, and the plain Error.html it points at comes with it', async () => {
    const result = await runner().run({ tenantId: tenant.tenantId, sessionId, target: { kind: 'scan', id: await findingId('customErrors.page') }, jobId: 'job-error-page' });
    assert.equal(result.verdict, 'proven', result.reason ?? '');
    assert.deepEqual(result.proposal!.added?.map((a) => a.path), [`${APP}/Error.html`]);
    assert.match(result.proposal!.diff, /customErrors mode="On" defaultRedirect="~\/Error\.html"/);
    assert.match(result.proposal!.diff, /\+\+\+ b\/Api\/WebApp\/Error\.html/);
    const names = result.attempts.at(-1)!.checks.map((c) => `${c.check}:${c.status}`);
    for (const n of ['guards:passed', 'well-formed:passed', 'config-analyzer:passed', 'nothing-new:passed']) assert.ok(names.includes(n), names.join(' '));
  });

  test('the security headers take the person\'s Content-Security-Policy', async () => {
    const result = await runner().run({ tenantId: tenant.tenantId, sessionId, target: { kind: 'scan', id: await findingId('securityHeaders') }, jobId: 'job-headers', options: { csp: "default-src 'self'" } });
    assert.equal(result.verdict, 'proven', result.reason ?? '');
    assert.match(result.proposal!.diff, /<add name="Content-Security-Policy" value="default-src 'self'" \/>/);
  });

  test('every missing protection in the fixture has a proven fix', async () => {
    for (const key of ['httpRuntime.enableVersionHeader', 'customHeaders.X-Powered-By', 'httpMethods.trace', 'mvc.versionHeader']) {
      const result = await runner().run({ tenantId: tenant.tenantId, sessionId, target: { kind: 'scan', id: await findingId(key) }, jobId: `job-${key}` });
      assert.equal(result.verdict, 'proven', `${key}: ${result.reason}`);
    }
  });

  test('a sham fix is refused: headers added inside a comment, or a removal left commented out', async () => {
    const files = auditedApp();
    const config = `${APP}/Web.config`;
    const sham = files[config].replace('</system.webServer>', '<!-- <httpProtocol><customHeaders><remove name="X-Powered-By" /></customHeaders></httpProtocol> -->\n  </system.webServer>');
    const proof = await m.proof.proveStatically({
      files,
      baseline: m.proof.proofBaseline(files),
      file: config,
      fixed: sham,
      target: { kind: 'config', key: 'customHeaders.X-Powered-By', cwe: [497, 200] },
      guards: { ok: true, guard: 'all' },
    });
    assert.equal(proof.passed, false);
    assert.equal(proof.checks.find((c) => c.check === 'config-analyzer')?.status, 'failed');
  });

  test('the uploaded original is never written', async () => {
    const { ProjectWorkspace } = await import('../src/services/remediation/workspace');
    const ws = new ProjectWorkspace(tenant.tenantId, projectId);
    assert.equal(ws.readSource(`${APP}/Web.config`)!.includes('removeServerHeader'), false);
    assert.equal(ws.readSource(`${APP}/Error.html`), null);
  });
});
