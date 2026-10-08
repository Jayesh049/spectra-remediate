/**
 * Searching an analysed project with the words of a security audit report (5 Oct 2026).
 *
 * An audit tracker lists each issue by its own name ("Server Banner Grabbing"), a CWE list
 * ("CWE: 16, 200") and the OWASP testing checklist category it was found under ("OWASP Error
 * Handling Testing"). Each of those, typed into the search, must lead to the finding in the code, at
 * the line where the protection belongs.
 */
import assert from 'node:assert/strict';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { auditedAppZip } from './fixtures/aspnetApp';
import { multipart } from './fixtures/makeZip';

const CATALOGUE = path.join(__dirname, 'fixtures', 'catalogue');

interface Result {
  ruleIds: string[];
  cwe: number[];
  file: string;
  line: number;
  location: { status: string };
  fix: { automatic: boolean; detail: string };
}

describe('searching with the words of an audit report', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let token = '';
  let sessionId = '';

  const search = async (q: string) => {
    const res = await app.inject({ method: 'GET', url: `/remediation/sessions/${sessionId}/search?q=${encodeURIComponent(q)}`, headers: { authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 200, res.body);
    return JSON.parse(res.body).search as { query: { understood: string[] }; project: { results: Result[] }; catalogue: Array<{ id: string }> };
  };
  const keys = (results: Result[]) => results.map((r) => r.ruleIds[0]?.replace('aise.dotnet.config.', ''));

  before(async () => {
    await prepareDatabase();
    const { runCatalogueImport } = await import('../src/services/catalogue/cli');
    await runCatalogueImport({ file: path.join(CATALOGUE, 'cwe-sample.xml'), dryRun: false });
    await runCatalogueImport({ file: path.join(CATALOGUE, 'cwe-config-sample.xml'), dryRun: false });
    // The server registers the analyzers when it starts (src/index.ts); buildApp alone does not.
    (await import('../src/analyzers')).registerDefaultAnalyzers();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('vapt-search');
    const login = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: tenant.email, password: tenant.password } });
    token = JSON.parse(login.body).token;

    const { payload, headers } = multipart([
      { name: 'name', value: 'Audited Web API' },
      { name: 'archive', filename: 'webapp.zip', data: auditedAppZip() },
    ]);
    const res = await app.inject({ method: 'POST', url: '/remediation/sessions', payload, headers: { ...headers, authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 201, res.body.slice(0, 300));
    sessionId = JSON.parse(res.body).session.id;
  });

  after(async () => {
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('"Improper Error Handling" and "OWASP Error Handling Testing" find the missing error page', async () => {
    for (const q of ['Improper Error Handling', 'OWASP Error Handling Testing']) {
      const { project, query } = await search(q);
      assert.equal(keys(project.results)[0], 'customErrors.page', `${q}: ${keys(project.results).join(', ')}`);
      const top = project.results[0];
      assert.match(top.file, /Web\.config$/);
      assert.equal(top.location.status, 'verified', 'the line was checked against the file as it is now');
      assert.match(query.understood.join(' | '), /CWE-209/);
    }
    assert.match((await search('OWASP Error Handling Testing')).query.understood[0], /OWASP testing checklist/);
  });

  test('"Backend Technology Disclosure" finds every header that names the technology', async () => {
    const { project } = await search('Backend Technology Disclosure');
    assert.deepEqual(keys(project.results).sort(), ['customHeaders.X-Powered-By', 'httpRuntime.enableVersionHeader', 'mvc.versionHeader', 'serverHeader']);
  });

  test('"Server Banner Grabbing" puts the Server header first', async () => {
    const { project } = await search('Server Banner Grabbing');
    assert.equal(keys(project.results)[0], 'serverHeader', keys(project.results).join(', '));
  });

  test('"Insecure HTTP Methods" finds TRACE, and "Security Headers Missing" finds the headers', async () => {
    assert.deepEqual(keys((await search('Insecure HTTP Methods')).project.results), ['httpMethods.trace']);
    assert.deepEqual(keys((await search('Security Headers Missing')).project.results), ['securityHeaders']);
  });

  test('"OWASP Configuration and Deploy Management Testing" finds both of its rows', async () => {
    const { project } = await search('OWASP Configuration and Deploy Management Testing');
    assert.deepEqual(keys(project.results).sort(), ['httpMethods.trace', 'securityHeaders']);
  });

  test('the tracker\'s "CWE: 16, 200" finds TRACE first, and nothing outside those CWEs', async () => {
    const { project } = await search('CWE: 16, 200');
    assert.equal(keys(project.results)[0], 'httpMethods.trace', keys(project.results).join(', '));
    assert.ok(!keys(project.results).includes('securityHeaders'));
  });

  test('"CORS" finds nothing in this code, and still explains what CORS is', async () => {
    const { project, catalogue } = await search('CORS');
    assert.deepEqual(project.results, []);
    assert.ok(catalogue.some((c) => c.id === 'CWE-942'), catalogue.map((c) => c.id).join(', '));
  });

  test('a missing protection can now be fixed and proven, and says so', async () => {
    const top = (await search('Security Headers Missing')).project.results[0];
    assert.equal(top.fix.automatic, true);
    assert.equal((top.fix as unknown as { method: string }).method, 'config-setting');
  });
});
