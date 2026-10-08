/**
 * "Fix all" for the severities a person chose (5 Oct 2026): every fixable finding fixed into one set
 * of files, each proven, the password the person chose to keep report-only left alone with the
 * reason, and with a running application, each fix retested and the next approach tried where the
 * running application still shows the problem.
 */
import assert from 'node:assert/strict';
import AdmZip from 'adm-zip';
import { after, before, describe, test } from 'node:test';
import { SaxesParser } from 'saxes';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { APP, auditedApp, auditedAppZip } from './fixtures/aspnetApp';
import { multipart } from './fixtures/makeZip';
import type { RuntimeVerifier } from '../src/services/remediation/fixJob';
import type { RetestResult } from '../src/verification/runtimeCheck';

const wellFormed = (xml: string) => {
  new SaxesParser().write(xml).close();
  return true;
};

describe('fix all, for the chosen severities', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let token = '';
  let viewerToken = '';
  let sessionId = '';
  let projectId = '';
  let m: { pg: typeof import('../src/db/pg'); fixAll: typeof import('../src/services/remediation/fixAll'); missing: typeof import('../src/analyzers/dotnetConfigMissing') };

  const call = (method: 'GET' | 'POST', url: string, body?: unknown, bearer = token) => app.inject({ method, url, payload: body as never, headers: { authorization: `Bearer ${bearer}` } });
  const runToEnd = async (body: Record<string, unknown>) => {
    const started = await call('POST', `/remediation/sessions/${sessionId}/fix-all`, body);
    assert.equal(started.statusCode, 202, started.body);
    const id = JSON.parse(started.body).job.id;
    for (let i = 0; i < 200; i += 1) {
      const job = JSON.parse((await call('GET', `/remediation/fix-all/${id}`)).body).job;
      if (job.status !== 'running') return job;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error('fix all did not finish');
  };

  before(async () => {
    await prepareDatabase();
    (await import('../src/analyzers')).registerDefaultAnalyzers();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('fix-all');
    token = JSON.parse((await app.inject({ method: 'POST', url: '/auth/login', payload: { email: tenant.email, password: tenant.password } })).body).token;
    viewerToken = JSON.parse((await call('POST', '/auth/tokens', { name: 'viewer', role: 'viewer' })).body).token;
    const { payload, headers } = multipart([{ name: 'archive', filename: 'webapp.zip', data: auditedAppZip() }]);
    const res = await app.inject({ method: 'POST', url: '/remediation/sessions', payload, headers: { ...headers, authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 201, res.body.slice(0, 300));
    ({ id: sessionId, projectId } = JSON.parse(res.body).session);
    m = { pg: await import('../src/db/pg'), fixAll: await import('../src/services/remediation/fixAll'), missing: await import('../src/analyzers/dotnetConfigMissing') };
  });

  after(async () => {
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('nothing starts without a confirmation and a list of severities, nor for a read-only member', async () => {
    assert.equal((await call('POST', `/remediation/sessions/${sessionId}/fix-all`, { severities: ['low'] })).statusCode, 400);
    assert.equal((await call('POST', `/remediation/sessions/${sessionId}/fix-all`, { confirm: true, severities: [] })).statusCode, 400);
    assert.equal((await call('POST', `/remediation/sessions/${sessionId}/fix-all`, { confirm: true, severities: ['urgent'] })).statusCode, 400);
    assert.equal((await call('POST', `/remediation/sessions/${sessionId}/fix-all`, { confirm: true, severities: ['low'] }, viewerToken)).statusCode, 403);
  });

  test('low, medium and high: every missing protection is fixed into one set; the password is left, with the reason', async () => {
    const job = await runToEnd({ confirm: true, severities: ['low', 'medium', 'high'] });
    assert.equal(job.status, 'done', job.error ?? '');
    const items = job.result.items as Array<{ ruleId: string; status: string; reason: string | null; fixedIn: string | null; checks: Array<{ check: string; status: string }> }>;
    const byRule = (id: string) => items.find((i) => i.ruleId === `aise.dotnet.config.${id}`)!;
    for (const key of ['customErrors.page', 'httpRuntime.enableVersionHeader', 'customHeaders.X-Powered-By', 'serverHeader', 'securityHeaders', 'httpMethods.trace', 'mvc.versionHeader']) {
      const item = byRule(key);
      assert.ok(item, key);
      assert.equal(item.status, 'fixed_not_retested', `${key}: ${item.reason}`);
      assert.ok(item.checks.some((c) => c.check === 'config-analyzer' && c.status === 'passed'), key);
      assert.match(item.reason ?? '', /not run here|static/);
    }
    const password = byRule('connectionStrings');
    assert.equal(password.status, 'skipped');
    assert.match(password.reason!, /Report only, as chosen/);

    const set = job.result.fixSet;
    assert.deepEqual(set.files.map((f: { path: string }) => f.path).sort(), [`${APP}/Error.html`, `${APP}/Global.asax.cs`, `${APP}/Web.config`]);
    const zip = await call('GET', `/remediation/sessions/${sessionId}/fix-sets/${set.id}/archive`);
    assert.equal(zip.statusCode, 200);
    const entries = new AdmZip(zip.rawPayload).getEntries().map((e) => e.entryName).sort();
    assert.deepEqual(entries, [`${APP}/Error.html`, `${APP}/Global.asax.cs`, `${APP}/Web.config`, 'SECURITY_CHANGES.md']);
    const fixedConfig = new AdmZip(zip.rawPayload).readAsText(`${APP}/Web.config`);
    assert.ok(wellFormed(fixedConfig));
    assert.equal(m.missing.activeXml(fixedConfig).match(/<httpProtocol>/g)?.length, 1, 'one active <httpProtocol>, every header in it');
    assert.equal(m.missing.activeXml(fixedConfig).match(/<requestFiltering/g)?.length, 1);

    // The fixed set, read back by the same analyzer, has nothing missing.
    const fixedFiles = { ...auditedApp(), [`${APP}/Web.config`]: fixedConfig, [`${APP}/Global.asax.cs`]: new AdmZip(zip.rawPayload).readAsText(`${APP}/Global.asax.cs`) };
    assert.deepEqual(m.missing.missingProtections(fixedFiles).map((c) => c.where.configuration?.key), []);
    assert.match(new AdmZip(zip.rawPayload).readAsText('SECURITY_CHANGES.md'), /Report only, as chosen/);
  });

  test('only the chosen severity is touched', async () => {
    const job = await runToEnd({ confirm: true, severities: ['medium'] });
    const touched = (job.result.items as Array<{ severity: string }>).map((i) => i.severity);
    assert.ok(touched.length > 0);
    assert.ok(touched.every((s) => s === 'medium'), touched.join(','));
  });

  test('with the application running: each fix is retested, and the Server header moves to code when IIS will not drop it', async () => {
    let rounds = 0;
    const iis: RuntimeVerifier = {
      async verify(input) {
        rounds += 1;
        const all = Object.values(input.changes ?? {}).join('\n');
        const results: RetestResult[] = (input.checks ?? []).map((c) => {
          const serverByConfig = c.expect.headersAbsent?.includes('Server') && all.includes('removeServerHeader');
          return { id: c.id, title: c.title, kind: c.kind, before: 'failed', after: serverByConfig ? 'failed' : 'passed', verdict: serverByConfig ? 'still_open' : 'closed', detail: serverByConfig ? 'the answer still has the Server header (Microsoft-IIS/8.5)' : 'answered as expected' };
        });
        return [
          { check: 'app-answers', status: 'passed', detail: 'answers' },
          { check: 'retest', status: results.some((r) => r.verdict === 'still_open') ? 'failed' : 'passed', detail: 'retest', evidence: { results } },
        ];
      },
    };
    const inTenant = <T>(fn: () => Promise<T>) => m.pg.withTenant(tenant.tenantId, tenant.userId, fn);
    const result = await m.fixAll.fixAll({ tenantId: tenant.tenantId, projectId, severities: ['low', 'medium'], jobId: 'fixall-live-1' }, { inTenant, runtime: iis });
    assert.equal(rounds, 2, 'a second run, with the other approach');
    const server = result.items.find((i) => i.ruleId === 'aise.dotnet.config.serverHeader')!;
    assert.equal(server.status, 'fixed_retested', server.reason ?? '');
    assert.equal(server.fixedIn, `${APP}/Global.asax.cs`);
    for (const item of result.items.filter((i) => i.status !== 'skipped')) {
      if (item.ruleId === 'aise.dotnet.config.mvc.versionHeader') {
        // The fixture has no MVC page to ask, so nothing can show the header either way: fixed, and
        // said plainly not to be retested, rather than counted as retested.
        assert.equal(item.status, 'fixed_not_retested');
        assert.match(item.reason ?? '', /no retest check/);
        continue;
      }
      assert.equal(item.status, 'fixed_retested', `${item.ruleId}: ${item.reason}`);
    }
  });

  test('when the upload does not build as it is, the C# fixes are kept but not run, and the rest are still retested', async () => {
    const seen: string[][] = [];
    const iis: RuntimeVerifier = {
      async verify(input) {
        const files = Object.keys(input.changes ?? {});
        seen.push(files);
        if (files.some((f) => f.endsWith('.cs'))) {
          return [
            { check: 'app-answers', status: 'not_run', detail: 'The copy with the fix could not be run. Ran under IIS Express on localhost.', evidence: { cause: 'source_does_not_build', problem: 'The uploaded source does not build as it is, before any fix.' } },
            { check: 'retest', status: 'not_run', detail: 'The retest could not run.' },
          ];
        }
        const results: RetestResult[] = (input.checks ?? []).map((c) => ({ id: c.id, title: c.title, kind: c.kind, before: 'failed', after: 'passed', verdict: 'closed', detail: 'answered as expected' }));
        return [
          { check: 'app-answers', status: 'passed', detail: 'answers' },
          { check: 'retest', status: 'passed', detail: 'retest', evidence: { results } },
        ];
      },
    };
    const inTenant = <T>(fn: () => Promise<T>) => m.pg.withTenant(tenant.tenantId, tenant.userId, fn);
    const result = await m.fixAll.fixAll({ tenantId: tenant.tenantId, projectId, severities: ['low', 'medium'], jobId: 'fixall-nobuild-1' }, { inTenant, runtime: iis });
    assert.equal(seen.length, 2, 'one run with every fix, then one without the C# changes');
    assert.ok(seen[1].every((f) => !f.endsWith('.cs')), seen[1].join(','));
    const mvc = result.items.find((i) => i.ruleId === 'aise.dotnet.config.mvc.versionHeader')!;
    assert.equal(mvc.status, 'fixed_not_retested');
    assert.match(mvc.reason ?? '', /^The static proof passed, but this C# change was not run\. The uploaded source does not build as it is/);
    for (const item of result.items.filter((i) => i.status !== 'skipped' && i !== mvc)) assert.equal(item.status, 'fixed_retested', `${item.ruleId}: ${item.reason}`);
    assert.ok(result.fixSet?.files.some((f) => f.path === `${APP}/Global.asax.cs`), 'the C# fix is still in the set to download');
  });
});
