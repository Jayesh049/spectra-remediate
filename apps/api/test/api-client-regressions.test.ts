/**
 * The API client after its Playwright regression pass (8 October 2026). Each test pins one finding the
 * regression scripts and a second, adversarial check confirmed was still open, named as the QA reports
 * name it. Shared fixes the user approved on 8 October are pinned here too: role checks on upload, scan
 * and the audit log, observed exposure only from real traffic, the Live token out of the log and the
 * Live replay kept to its project.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { parseChecks } from '../src/services/apiClient/checks';
import { credentialHeaderValuesOf, maskSecrets, maskUrl, secretForms } from '../src/services/apiClient/history';
import { readImport } from '../src/services/apiClient/postman';
import { buildRequest, captureBody } from '../src/services/apiClient/send';
import type { RequestSpec } from '../src/services/apiClient/types';
import { buildLookup, resolveTemplate } from '../src/services/apiClient/variables';
import { redactQueryToken } from '../src/plugins/logging';
import { SseHub } from '../src/traffic/sseHub';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

const spec = (patch: Partial<RequestSpec> = {}): RequestSpec => ({ method: 'GET', url: 'http://127.0.0.1:9/echo', query: [], headers: [], body: { mode: 'none' }, auth: { type: 'noauth' }, ...patch });

describe('masking and reading, without a database', () => {
  test('address-bearer-unmasked: a Bearer credential written into an address is masked there too', () => {
    const masked = maskUrl('http://127.0.0.1:1/json?auth=Bearer%20abcdefghijklmnopqrstuvwxyz0123', []);
    assert.equal(masked, 'http://127.0.0.1:1/json?auth=Bearer%20<masked>');
    assert.equal(maskUrl('http://127.0.0.1:1/json?auth=Basic+dXNlcjpwYXNzd29yZDEyMzQ1Ng==', []), 'http://127.0.0.1:1/json?auth=Basic%20<masked>');
  });

  test('echoed-credential-header: values written in credential header rows are masked wherever an echo repeats them', () => {
    const values = credentialHeaderValuesOf([
      { key: 'Cookie', value: 'sid=cookieval12345; theme=dark' },
      { key: 'X-Api-Key', value: 'apikeyval12345' },
      { key: 'Authorization', value: 'Bearer tokenvalue-abcdef' },
      { key: 'X-Trace', value: 'not-a-credential' },
      { key: 'X-Api-Key', value: 'switched-off-key', enabled: false },
    ]);
    assert.ok(values.includes('cookieval12345'), 'a cookie value');
    assert.ok(values.includes('apikeyval12345'), 'an API key header');
    assert.ok(values.includes('tokenvalue-abcdef'), 'the token after Bearer');
    assert.ok(!values.includes('not-a-credential'), 'an ordinary header is not a credential');
    assert.ok(!values.includes('switched-off-key'), 'a row that is off is not sent, so not masked');
    assert.equal(maskSecrets('{"cookie":"sid=cookieval12345","key":"apikeyval12345"}', secretForms(values)), '{"cookie":"sid=<masked>","key":"<masked>"}');
  });

  test('SECRET-ENCODED-FORMS-IN-HISTORY: the forms the URL serialiser puts on the wire are masked', () => {
    const forms = secretForms(["P@ss(w0rd)!'~", "Url'Secret!(x)~"]);
    assert.ok(forms.includes('P%40ss(w0rd)!%27~'), 'a Params row: encodeURIComponent, then the query escapes the apostrophe');
    assert.ok(forms.includes('Url%27Secret!(x)~'), 'typed into the address: only the query set is escaped');
    const url = new URL('http://127.0.0.1:1/x');
    url.search = `?p=${encodeURIComponent("P@ss(w0rd)!'~")}`;
    assert.equal(maskSecrets(url.href, forms), 'http://127.0.0.1:1/x?p=<masked>');
    assert.equal(maskSecrets(new URL("http://127.0.0.1:1/x?q=Url'Secret!(x)~").href, forms), 'http://127.0.0.1:1/x?q=<masked>');
  });

  test('MISSED-VARIABLE-CYCLE-LITERAL-SENT: a variable cycle or a chain too deep is unresolved, never sent as {{x}}', () => {
    const lookup = (rows: Array<[string, string]>) => buildLookup({ collection: rows.map(([key, value]) => ({ key, value })) });
    assert.deepEqual(resolveTemplate('/echo?x={{a}}', lookup([['a', '{{b}}'], ['b', '{{a}}']])).unresolved.sort(), ['a']);
    assert.deepEqual(resolveTemplate('{{self}}', lookup([['self', 'x{{self}}']])).unresolved, ['self']);
    assert.deepEqual(resolveTemplate('{{a}}', lookup([['a', '{{b}}'], ['b', '{{c}}'], ['c', '{{d}}'], ['d', 'end']])).unresolved, ['d']);
    const ok = resolveTemplate('{{a}}', lookup([['a', '{{b}}'], ['b', '{{c}}'], ['c', 'end']]));
    assert.deepEqual(ok, { text: 'end', unresolved: [] }, 'a chain of three still resolves');
    const secret = resolveTemplate('{{s}}', buildLookup({ secrets: { s: 'has{{braces}}' } }));
    assert.deepEqual(secret, { text: 'has{{braces}}', unresolved: [] }, 'a secret is used as typed');
  });

  test('charset-ignored: an answer is read in the charset its Content-Type names; a request body stays UTF-8', () => {
    const latin1 = Buffer.from([0x63, 0x61, 0x66, 0xe9]);
    assert.equal(captureBody(latin1, 4, 'text/plain; charset=iso-8859-1', undefined, true).text, 'café');
    assert.equal(captureBody(latin1, 4, 'text/plain; charset="windows-1252"', undefined, true).text, 'café');
    assert.equal(captureBody(Buffer.from('café', 'utf8'), 5, 'text/plain; charset=utf-8', undefined, true).text, 'café');
    assert.equal(captureBody(Buffer.from('café', 'utf8'), 5, 'text/plain; charset=no-such-label', undefined, true).text, 'café', 'an unknown label is read as UTF-8');
    assert.equal(captureBody(Buffer.from('café', 'utf8'), 5, 'text/plain; charset=iso-8859-1').text, 'café', 'without honourCharset (a sent body) it is UTF-8');
  });

  test('apikey-header-forwarded-cross-origin: the request knows which headers carry a credential', () => {
    const built = buildRequest(spec({ headers: [{ key: 'X-Session-Token', value: 'abc' }, { key: 'X-Trace', value: '1' }], auth: { type: 'apikey', key: 'X-Custom-Token', value: 'k', in: 'header' } }));
    assert.ok(built.credentialHeaders.includes('x-custom-token'), 'the API key header, whatever its name');
    assert.ok(built.credentialHeaders.includes('x-session-token'), 'a known credential header name');
    assert.ok(!built.credentialHeaders.includes('x-trace'));
  });

  test('nul-in-sent-body-500-after-send: a NUL in a check is refused before anything is sent', () => {
    assert.throws(() => parseChecks([{ title: 'a\u0000b', expect: { status: 200 } }]), /title contains a NUL character/);
    assert.throws(() => parseChecks([{ expect: { bodyContains: ['x\u0000'] } }]), /bodyContains contains a NUL character/);
    assert.throws(() => parseChecks([{ expect: { jsonEquals: [{ path: 'a', value: 'x\u0000' }] } }]), /jsonEquals at a contains a NUL character/);
  });

  test('import-over-limit-empty-folders: the folder where the 1,000-request cut fell is not created empty', () => {
    const folders = Array.from({ length: 12 }, (_, f) => ({ name: `Folder ${f}`, item: Array.from({ length: 100 }, (_, r) => ({ name: `r${r}`, request: { method: 'GET', url: `http://localhost:3000/${f}/${r}` } })) }));
    const imported = readImport(JSON.stringify({ info: { name: 'Big', schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json' }, item: [...folders, { name: 'Empty in the export', item: [] }] }));
    assert.equal(imported.folders.length, 10);
    assert.ok(imported.folders.every((f) => f.requests.length === 100), 'every folder kept has its requests');
    assert.equal(imported.summary.folders, 10);
    assert.ok(imported.summary.warnings.some((w) => /only the first 1000 requests were read/.test(w)));
    const small = readImport(JSON.stringify({ info: { name: 'Small', schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json' }, item: [{ name: 'Empty', item: [] }, { name: 'r', request: { method: 'GET', url: 'http://localhost:3000/' } }] }));
    assert.deepEqual(small.folders.map((f) => f.name), ['Empty'], 'a folder empty in the export is still kept');
  });

  test('live-stream-token-logged: a token in a query string never reaches the log', () => {
    assert.equal(redactQueryToken('/live/stream?projectId=p1&token=eyJhbGciOi.payload.sig&replay=50'), '/live/stream?projectId=p1&token=[redacted]&replay=50');
    assert.equal(redactQueryToken('/x?access_token=abc'), '/x?access_token=[redacted]');
    assert.equal(redactQueryToken('/x?tokenizer=on'), '/x?tokenizer=on', 'only a parameter named token');
  });

  test('live-replay-cross-project: Live for one project never replays another project\'s events', () => {
    const hub = new SseHub();
    const frames: string[] = [];
    const response = { writeHead() {}, write(chunk: string) { frames.push(chunk); return true; }, on() {}, end() {} } as unknown as http.ServerResponse;
    const at = new Date().toISOString();
    hub.publish({ id: 'a1', type: 'traffic', at, tenantId: 't1', projectId: 'pA', summary: 'project A' });
    hub.publish({ id: 'b1', type: 'traffic', at, tenantId: 't1', projectId: 'pB', summary: 'project B' });
    hub.publish({ id: 'w1', type: 'traffic', at, tenantId: 't1', summary: 'the whole workspace' });
    const stop = hub.subscribe('t1', response, { projectId: 'pB', replay: 50 });
    stop();
    const ids = frames.map((f) => /^id: (\S+)/.exec(f)?.[1]).filter((id) => id && !id.startsWith('hello-'));
    assert.deepEqual(ids, ['b1', 'w1']);
  });
});

describe('the routes after the regression pass', () => {
  type Pg = typeof import('../src/db/pg');
  let pg: Pg;
  let app: FastifyInstance;
  let tenant: TestTenant;
  let token = '';
  let viewerToken = '';
  let projectId = '';
  let server: http.Server;
  let other: http.Server;
  let origin = '';
  let otherOrigin = '';
  const otherSeen: http.IncomingHttpHeaders[] = [];
  const auth = (t: string) => ({ authorization: `Bearer ${t}` });
  const json = (res: { body: string }) => JSON.parse(res.body);
  const inTenant = <T>(fn: () => Promise<T>): Promise<T> => pg.withTenant(tenant.tenantId, tenant.userId, fn);

  before(async () => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://target');
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        switch (url.pathname) {
          case '/echo-all':
            res.writeHead(200, { 'content-type': 'application/json' });
            return res.end(JSON.stringify({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') }));
          case '/post-redirect':
            res.writeHead(303, { location: '/landing' });
            return res.end();
          case '/landing':
            res.writeHead(200, { 'content-type': 'text/plain' });
            return res.end(`landed with ${req.method}`);
          case '/to-other':
            res.writeHead(302, { location: `${otherOrigin}/seen` });
            return res.end();
          case '/hang':
            return; // never answers: the send times out after the request went out
          default:
            res.writeHead(404);
            return res.end('nope');
        }
      });
    });
    other = http.createServer((req, res) => {
      otherSeen.push(req.headers);
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('other origin');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    await new Promise<void>((resolve) => other.listen(0, '127.0.0.1', () => resolve()));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    otherOrigin = `http://127.0.0.1:${(other.address() as AddressInfo).port}`;

    await prepareDatabase();
    pg = await import('../src/db/pg');
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('apireg');
    const login = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: tenant.email, password: tenant.password } });
    assert.equal(login.statusCode, 200, login.body);
    token = json(login).token;
    viewerToken = json(await app.inject({ method: 'POST', url: '/auth/tokens', headers: auth(token), payload: { name: 'read only', role: 'viewer' } })).token;
    projectId = `p-${tenant.slug}`;
    const now = new Date().toISOString();
    await inTenant(() =>
      pg.exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
         VALUES ($1, $2, 'regressions', 'github', 'git_pr', 'node', 'react', 'main', $3, $3)`,
        [projectId, tenant.tenantId, now]
      )
    );
  });

  after(async () => {
    await app?.close();
    for (const s of [server, other]) {
      s?.closeAllConnections?.();
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  const sendIt = (payload: Record<string, unknown>) => app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, ...payload } });

  test('viewer-upload-scan and MISSED-AUDIT-READ-NO-CAPABILITY: a viewer cannot upload, scan or read the audit log', async () => {
    const upload = await app.inject({ method: 'POST', url: '/projects/upload', headers: { ...auth(viewerToken), 'content-type': 'multipart/form-data; boundary=x' }, payload: '--x--\r\n' });
    assert.equal(upload.statusCode, 403, upload.body);
    const scan = await app.inject({ method: 'POST', url: `/projects/${projectId}/scan`, headers: auth(viewerToken), payload: {} });
    assert.equal(scan.statusCode, 403, scan.body);
    for (const url of ['/audit', '/audit/export']) {
      assert.equal((await app.inject({ method: 'GET', url, headers: auth(viewerToken) })).statusCode, 403, url);
      assert.equal((await app.inject({ method: 'GET', url, headers: auth(token) })).statusCode, 200, `${url} for the owner`);
    }
  });

  test('echoed-credential-header: a credential header row echoed by the target is masked in history', async () => {
    const res = await sendIt({ request: { method: 'POST', url: `${origin}/echo-all`, headers: [{ key: 'X-Api-Key', value: 'apikeyval12345' }, { key: 'Cookie', value: 'sid=cookieval12345' }], body: { mode: 'raw', text: 'plain', language: 'text' } } });
    assert.equal(res.statusCode, 200, res.body);
    const kept = json(await app.inject({ method: 'GET', url: `/api-client/history/${json(res).run.id}`, headers: auth(token) })).run;
    const text = kept.response.body.text as string;
    assert.doesNotMatch(text, /apikeyval12345|cookieval12345/);
    assert.match(text, /<masked>/);
  });

  test('history-limit-fraction-500 and history-no-paging: a fractional limit is a whole number, and older sends are reachable', async () => {
    for (let i = 0; i < 3; i += 1) {
      const sent = await sendIt({ request: { method: 'GET', url: `${origin}/landing?n=${i}` } });
      assert.equal(sent.statusCode, 200, sent.body);
    }
    const first = await app.inject({ method: 'GET', url: `/api-client/history?projectId=${projectId}&limit=1.5`, headers: auth(token) });
    assert.equal(first.statusCode, 200, first.body);
    const page1 = json(first).runs as Array<{ id: string; createdAt: string }>;
    assert.equal(page1.length, 1);
    const page2 = json(await app.inject({ method: 'GET', url: `/api-client/history?projectId=${projectId}&limit=2&before=${encodeURIComponent(page1[0].createdAt)}`, headers: auth(token) })).runs as Array<{ id: string; createdAt: string }>;
    assert.equal(page2.length, 2);
    assert.ok(page2.every((r) => r.createdAt < page1[0].createdAt && r.id !== page1[0].id), 'the next page is older');
    assert.equal((await app.inject({ method: 'GET', url: `/api-client/history?projectId=${projectId}&before=yesterday`, headers: auth(token) })).statusCode, 400);
  });

  test('redirect-traffic-method: a POST answered by 303 is traffic as the GET that was made', async () => {
    const res = await sendIt({ request: { method: 'POST', url: `${origin}/post-redirect`, body: { mode: 'raw', text: '{"a":1}', language: 'json' } }, options: { followRedirects: true } });
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(json(res).response.body.text, 'landed with GET');
    const event = await inTenant(() => pg.q1<{ method: string; path: string }>('SELECT method, path FROM traffic_events WHERE tenant_id = $1 AND id = $2', [tenant.tenantId, json(res).run.trafficEventId]));
    assert.deepEqual(event, { method: 'GET', path: '/landing' });
  });

  test('apikey-header-forwarded-cross-origin: another origin never gets the API key header or a credential header', async () => {
    otherSeen.length = 0;
    const res = await sendIt({ request: { method: 'GET', url: `${origin}/to-other`, headers: [{ key: 'X-Session-Token', value: 'session-0123456789' }], auth: { type: 'apikey', key: 'X-Custom-Token', value: 'custom-cross-origin-0123456789', in: 'header' } }, options: { followRedirects: true } });
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(otherSeen.length, 1, 'the redirect was followed');
    assert.equal(otherSeen[0]['x-custom-token'], undefined);
    assert.equal(otherSeen[0]['x-session-token'], undefined);
  });

  test('no-answer-sends-not-in-live: a send that went out and timed out is test traffic too', async () => {
    const res = await sendIt({ request: { method: 'GET', url: `${origin}/hang` }, options: { timeoutMs: 300 } });
    assert.equal(res.statusCode, 200, res.body);
    const run = json(res).run;
    assert.equal(run.outcome, 'timeout');
    assert.ok(run.trafficEventId, 'the run links its traffic event');
    const event = await inTenant(() => pg.q1<{ source: string; test_traffic: number; path: string; status_code: number | null }>('SELECT source, test_traffic, path, status_code FROM traffic_events WHERE tenant_id = $1 AND id = $2', [tenant.tenantId, run.trafficEventId]));
    assert.equal(event?.source, 'probe');
    assert.equal(Number(event?.test_traffic), 1);
    assert.equal(event?.path, '/hang');
  });

  test('refused-host-from-secret-in-audit: a host built from a secret is masked in the refusal audit entry', async () => {
    const res = await sendIt({ request: { method: 'GET', url: 'http://{{h}}.evil.example/x' }, secrets: { h: 'AuditSecretMuz5dd83k22a' } });
    assert.equal(res.statusCode, 403, res.body);
    const rows = await inTenant(() => pg.q<{ details: unknown }>(`SELECT details FROM audit_log WHERE tenant_id = $1 AND action = 'api_client.refused'`, [tenant.tenantId]));
    assert.ok(rows.length > 0);
    for (const r of rows) assert.doesNotMatch(JSON.stringify(r.details).toLowerCase(), /auditsecretmuz5dd83k22a/);
  });

  test('nul-in-sent-body-500-after-send: a NUL in a check title is refused and nothing is sent', async () => {
    const res = await sendIt({ request: { method: 'GET', url: `${origin}/landing` }, checks: [{ title: 'a\u0000b', expect: { status: 200 } }] });
    assert.equal(res.statusCode, 400, res.body);
    assert.equal(json(res).code, 'INVALID_CHECKS');
  });
});
