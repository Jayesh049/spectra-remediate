/**
 * The API client after its Playwright QA (8 October 2026). Each test pins one confirmed finding, named
 * in its title as the QA reports name it, so the fix cannot quietly come undone.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { evaluateChecks, parseChecks } from '../src/services/apiClient/checks';
import type { CollectionRunView } from '../src/services/apiClient/collectionRun';
import { maskChecks, secretForms } from '../src/services/apiClient/history';
import { buildRequest, connectionProblem, type SendResult } from '../src/services/apiClient/send';
import type { RequestSpec } from '../src/services/apiClient/types';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

const spec = (patch: Partial<RequestSpec> = {}): RequestSpec => ({ method: 'GET', url: 'http://127.0.0.1:9/echo', query: [], headers: [], body: { mode: 'none' }, auth: { type: 'noauth' }, ...patch });

function answer(patch: Partial<SendResult> = {}): SendResult {
  return {
    status: 200,
    statusText: 'OK',
    headers: [],
    body: { kind: 'text', text: '{"ok":true}', bytes: 11, truncated: false, contentType: 'application/json' },
    timing: { totalMs: 3, firstByteMs: 2 },
    requestBytes: 40,
    redirects: [],
    target: { kind: 'loopback' },
    finalUrl: 'http://127.0.0.1:9/json',
    sent: { method: 'GET', url: 'http://127.0.0.1:9/json', headers: [], body: { kind: 'none', bytes: 0, truncated: false, contentType: null } },
    ...patch,
  };
}

describe('building the request as written', () => {
  test('query-rewritten-by-params: Params rows are added after the typed query, which is left exactly as written', () => {
    const built = buildRequest(spec({ url: 'http://127.0.0.1:9/echo?a=b%20c&flag', query: [{ key: 'p', value: 'one two' }, { key: 'off', value: 'x', enabled: false }] }));
    assert.equal(built.url.search, '?a=b%20c&flag&p=one%20two');
    const apiKey = buildRequest(spec({ url: 'http://127.0.0.1:9/echo?a=b%20c', auth: { type: 'apikey', key: 'api_key', value: 'k&v', in: 'query' } }));
    assert.equal(apiKey.url.search, '?a=b%20c&api_key=k%26v');
    assert.equal(buildRequest(spec({ url: 'http://127.0.0.1:9/echo?x=1' })).url.search, '?x=1', 'no rows: the query is untouched');
  });

  test('empty-raw-sends-content-type: an empty raw body is no body', () => {
    const built = buildRequest(spec({ body: { mode: 'raw', text: '', language: 'json' } }));
    assert.equal(built.body, null);
    assert.equal(built.headers['content-type'], undefined);
    assert.equal(built.headers['content-length'], undefined);
    const full = buildRequest(spec({ method: 'POST', body: { mode: 'raw', text: '{}', language: 'json' } }));
    assert.equal(full.headers['content-type'], 'application/json; charset=utf-8');
  });

  test('host-header-dropped: a Host or framing row is left out and the send says so', () => {
    const built = buildRequest(spec({ headers: [{ key: 'Host', value: 'virtual.test' }, { key: 'Content-Length', value: '9' }, { key: 'X-Keep', value: 'yes' }] }));
    assert.equal(built.headers.host, undefined);
    assert.equal(built.headers['x-keep'], 'yes');
    assert.equal(built.notes.length, 2);
    assert.match(built.notes[0], /Host header comes from the address/);
    assert.match(built.notes[1], /^content-length is set from the body/);
    assert.deepEqual(buildRequest(spec()).notes, [], 'nothing left out, nothing said');
  });

  test('empty-connect-error: a failed connection always has a reason', () => {
    const both = new AggregateError([Object.assign(new Error('connect ECONNREFUSED ::1:3000'), { code: 'ECONNREFUSED' }), Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:3000'), { code: 'ECONNREFUSED' })], '');
    assert.equal(connectionProblem(both, new URL('http://localhost:3000/')), 'connect ECONNREFUSED ::1:3000; connect ECONNREFUSED 127.0.0.1:3000');
    const bare = Object.assign(new Error(''), { code: 'ECONNREFUSED' });
    assert.match(connectionProblem(bare, new URL('http://localhost:3000/')), /Nothing answered at localhost:3000/);
    assert.match(connectionProblem(new Error(''), new URL('http://localhost:3000/')), /The connection to localhost:3000 failed\./);
    assert.equal(connectionProblem(new Error('socket hang up'), new URL('http://x/')), 'socket hang up');
  });
});

describe('checks never repeat a credential', () => {
  test('setcookie-in-check-detail: a failed header check names the header but not its value', () => {
    const [outcome] = evaluateChecks(parseChecks([{ title: 'no session cookie', expect: { headersAbsent: ['set-cookie'] } }]), answer({ headers: [{ key: 'Set-Cookie', value: 'sid=SESSION-VALUE-abc123456789; HttpOnly' }] }));
    assert.equal(outcome.status, 'failed');
    assert.doesNotMatch(outcome.detail, /SESSION-VALUE/);
    assert.match(outcome.detail, /still has the set-cookie header \(<masked>\)/);
    const [present] = evaluateChecks(parseChecks([{ expect: { headersPresent: ['authorization'] } }]), answer({ headers: [{ key: 'Authorization', value: 'Bearer abc' }] }));
    assert.equal(present.status, 'passed', 'a masked header is still there to be found');
  });

  test('secrets-in-run-record: check details lose secret values and written-out credentials', () => {
    const [masked] = maskChecks([{ id: 'c', title: 't', kind: 'behaviour', status: 'failed', detail: 'GET /json?api_key=MY-REAL-API-KEY-77665544: Bearer abcdefghijklmnopqrstuvwxyz0123 answered 200' }], secretForms(['MY-REAL-API-KEY-77665544']));
    assert.equal(masked.detail, 'GET /json?api_key=<masked>: Bearer <masked> answered 200');
  });

  test('check-title-shows-generated-id: an untitled check is stored untitled and named after what it checks', () => {
    const parsed = parseChecks([{ id: 'check-muyijc6a-1', expect: { status: 201 } }, { expect: { bodyContains: ['ok'], headersAbsent: ['server'], statusBelow: 500 } }]);
    assert.deepEqual(parsed.map((c) => c.title), ['', '']);
    const outcomes = evaluateChecks(parsed, answer());
    assert.equal(outcomes[0].title, 'Status is 201');
    assert.equal(outcomes[1].title, 'Status below 500, Body contains "ok" and 1 more');
    const [legacy] = evaluateChecks([{ id: 'old-check', title: 'old-check', expect: { status: [200] } }], answer());
    assert.equal(legacy.title, 'Status is 200', 'a check saved with its id as the title is named the new way');
  });
});

describe('the API client routes after QA', () => {
  type Pg = typeof import('../src/db/pg');
  let pg: Pg;
  let app: FastifyInstance;
  let tenant: TestTenant;
  let other: TestTenant;
  let token = '';
  let otherToken = '';
  let projectId = '';
  let server: http.Server;
  let origin = '';
  let jsonHits = 0;
  const auth = (t: string) => ({ authorization: `Bearer ${t}` });
  const json = (res: { body: string }) => JSON.parse(res.body);
  const inTenant = <T>(fn: () => Promise<T>): Promise<T> => pg.withTenant(tenant.tenantId, tenant.userId, fn);

  before(async () => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://target');
      if (url.pathname === '/echo') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ url: req.url, authorization: req.headers.authorization ?? null }));
      }
      if (url.pathname === '/json') {
        jsonHits += 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end('{"ok":true}');
      }
      if (url.pathname === '/slow') {
        setTimeout(() => {
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end('late');
        }, 900);
        return;
      }
      if (url.pathname === '/redirect-out') {
        res.writeHead(302, { location: 'http://example.com/stolen' });
        return res.end();
      }
      res.writeHead(404);
      res.end('nope');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    await prepareDatabase();
    pg = await import('../src/db/pg');
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('apiqa');
    other = await createTenant('apiqa-other');
    for (const [t, set] of [[tenant, (v: string) => (token = v)], [other, (v: string) => (otherToken = v)]] as const) {
      const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
      assert.equal(res.statusCode, 200, res.body);
      set(json(res).token);
    }
    projectId = `p-${tenant.slug}`;
    const now = new Date().toISOString();
    await inTenant(() =>
      pg.exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
         VALUES ($1, $2, 'qa fixes', 'github', 'git_pr', 'node', 'react', 'main', $3, $3)`,
        [projectId, tenant.tenantId, now]
      )
    );
  });

  after(async () => {
    await app?.close();
    server?.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (tenant) await dropTenant(tenant.tenantId);
    if (other) await dropTenant(other.tenantId);
    await closeDatabase();
  });

  async function collection(name: string, body: Record<string, unknown> = {}): Promise<string> {
    const res = await app.inject({ method: 'POST', url: '/api-client/collections', headers: auth(token), payload: { projectId, name, ...body } });
    assert.equal(res.statusCode, 201, res.body);
    return json(res).collection.id as string;
  }

  async function saved(collectionId: string, payload: Record<string, unknown>): Promise<string> {
    const res = await app.inject({ method: 'POST', url: `/api-client/collections/${collectionId}/requests`, headers: auth(token), payload: { method: 'GET', ...payload } });
    assert.equal(res.statusCode, 201, res.body);
    return json(res).request.id as string;
  }

  test('single-send-ignores-folder-auth: a saved request sent alone takes its folder auth, filled from the secrets', async () => {
    const id = await collection('Folder auth', { auth: { type: 'noauth' } });
    const folder = json(await app.inject({ method: 'POST', url: `/api-client/collections/${id}/folders`, headers: auth(token), payload: { name: 'Secure', auth: { type: 'bearer', token: '{{token}}' } } })).folder;
    const requestId = await saved(id, { name: 'inside', url: `${origin}/echo`, folderId: folder.id, auth: { type: 'inherit' } });
    const res = await app.inject({
      method: 'POST',
      url: '/api-client/send',
      headers: auth(token),
      payload: { projectId, collectionId: id, savedRequestId: requestId, request: { method: 'GET', url: `${origin}/echo`, auth: { type: 'inherit' } }, secrets: { token: 'folder-secret-value-0001' } },
    });
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(JSON.parse(json(res).response.body.text).authorization, 'Bearer folder-secret-value-0001');

    const elsewhere = await collection('Elsewhere');
    const mismatched = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, collectionId: elsewhere, savedRequestId: requestId, request: { method: 'GET', url: `${origin}/echo` } } });
    assert.equal(mismatched.statusCode, 400, mismatched.body);
    assert.equal(json(mismatched).code, 'SAVED_REQUEST_NOT_IN_COLLECTION');
  });

  test('secrets-in-run-record: the checks a send answers with are masked like history', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api-client/send',
      headers: auth(token),
      payload: { projectId, request: { method: 'GET', url: `${origin}/json?api_key={{apiKey}}` }, secrets: { apiKey: 'MY-REAL-API-KEY-77665544' }, checks: [{ id: 'strict', expect: { status: 201 } }] },
    });
    assert.equal(res.statusCode, 200, res.body);
    const body = json(res);
    assert.equal(body.checks[0].status, 'failed');
    assert.doesNotMatch(body.checks[0].detail, /MY-REAL-API-KEY/);
    assert.match(body.checks[0].detail, /api_key=<masked>/);
  });

  test('redirect-refusal-not-403: a redirect refused mid-chain names the hop and the allow-list', async () => {
    const res = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, request: { method: 'GET', url: `${origin}/redirect-out` }, options: { followRedirects: true } } });
    assert.equal(res.statusCode, 200, res.body);
    const body = json(res);
    assert.equal(body.response, null);
    assert.equal(body.run.outcome, 'refused');
    assert.equal(body.refused.hop, 1);
    assert.equal(body.refused.host, 'example.com');
    assert.match(body.refused.message, /^Redirect 1 points at example\.com/);
    assert.ok(Array.isArray(body.refused.allowed.loopback) && body.refused.allowed.loopback.length > 0);
    assert.equal(body.refused.redirects[0].location, 'http://example.com/stolen');
  });

  test('host-header-dropped: history keeps what the send left out, so a send read back later says so too', async () => {
    const res = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, request: { method: 'GET', url: `${origin}/json`, headers: [{ key: 'Host', value: 'virtual.test' }] } } });
    assert.equal(res.statusCode, 200, res.body);
    const body = json(res);
    assert.deepEqual(body.response.sent.notes, ['The Host header comes from the address, so the Host row was not sent.']);
    const kept = await app.inject({ method: 'GET', url: `/api-client/history/${body.run.id}`, headers: auth(token) });
    assert.equal(kept.statusCode, 200, kept.body);
    assert.deepEqual(json(kept).run.request.notes, ['The Host header comes from the address, so the Host row was not sent.']);
  });

  test('COPY-07: the targets list does not show the server machine name', async () => {
    const res = await app.inject({ method: 'GET', url: '/api-client/targets', headers: auth(token) });
    assert.equal(res.statusCode, 200, res.body);
    assert.equal('apiHost' in json(res), false);
  });

  test('runs-list-not-404: runs of a collection that is not there, or not this tenant\'s, are not found', async () => {
    const id = await collection('Never run');
    assert.deepEqual(json(await app.inject({ method: 'GET', url: `/api-client/collections/${id}/runs`, headers: auth(token) })).runs, []);
    assert.equal((await app.inject({ method: 'GET', url: '/api-client/collections/nosuchcollection01/runs', headers: auth(token) })).statusCode, 404);
    assert.equal((await app.inject({ method: 'GET', url: `/api-client/collections/${id}/runs`, headers: auth(otherToken) })).statusCode, 404);
  });

  test('delete-while-running: deleting the collection mid-run ends the run and nothing more is sent', async () => {
    const id = await collection('Doomed');
    await saved(id, { name: 'slow', url: `${origin}/slow` });
    for (const n of [1, 2, 3]) await saved(id, { name: `after ${n}`, url: `${origin}/json` });
    jsonHits = 0;
    const started = await app.inject({ method: 'POST', url: `/api-client/collections/${id}/run`, headers: auth(token), payload: {} });
    assert.equal(started.statusCode, 202, started.body);
    const jobId = (json(started).job as CollectionRunView).id;
    await new Promise((r) => setTimeout(r, 250));
    const removed = await app.inject({ method: 'DELETE', url: `/api-client/collections/${id}`, headers: auth(token), payload: { confirm: true } });
    assert.equal(removed.statusCode, 200, removed.body);

    let job: CollectionRunView | null = null;
    for (const startedAt = Date.now(); Date.now() - startedAt < 15_000; ) {
      const res = await app.inject({ method: 'GET', url: `/api-client/collection-runs/${jobId}`, headers: auth(token) });
      assert.equal(res.statusCode, 200, res.body);
      job = json(res).job as CollectionRunView;
      if (job.status !== 'running') break;
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.ok(job && job.result, 'the run ended');
    assert.equal(job.result.status, 'stopped');
    assert.match(job.result.error ?? '', /collection was deleted during the run/);
    assert.deepEqual(job.result.items.map((i) => i.status), ['passed', 'skipped', 'skipped', 'skipped']);
    assert.equal(jsonHits, 0, 'nothing was sent after the delete');
  });
});
