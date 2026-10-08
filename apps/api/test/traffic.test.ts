/**
 * T-RT-3: the self-written traffic engine (Phase 2).
 *
 * Redaction never lets a credential through. The normaliser reads every body kind into names and
 * shapes, never values. The proxy forwards every method against a real local upstream, streams
 * bodies bigger than its capture slice, leaves redirects to the client, answers 502 when the
 * upstream is down, and refuses an upstream outside the authorised scope. Exchanges land in the
 * ring buffer, the exposure map and the database, inside the tenant that owns them; the SSE hub
 * delivers to that tenant's subscribers only. The routes tie it together, including the stream.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import {
  ExposureMap,
  ReverseProxy,
  SseHub,
  UnauthorizedTargetError,
  authenticationFrom,
  cookieNames,
  inferRouteTemplate,
  isAuthorizedHost,
  normalizeExchange,
  normalizeObserverEvent,
  pathParameters,
  redactHeaders,
  rewriteLocation,
  sessionFrom,
  summariseBody,
  type RawExchange,
} from '../src/traffic';
import { AnalyzerRegistry } from '../src/analyzers';

const JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyIiwicm9sZSI6ImFkbWluIiwiZXhwIjo0MTAyNDQ0ODAwfQ.c2lnbmF0dXJlLXNpZ25hdHVyZS1zaWduYXR1cmU';

// ------------------------------------------------------------------ redaction

describe('T-RT-3a redaction', () => {
  test('credential headers keep their name and lose their value; safe headers keep both', () => {
    const out = redactHeaders({ Authorization: `Bearer ${JWT}`, Cookie: 'sid=abc; theme=dark', 'Content-Type': 'application/json', 'X-Api-Key': 'k-123', Referer: 'https://app.local/page?token=secret' });
    assert.equal(out.authorization, null);
    assert.equal(out.cookie, null);
    assert.equal(out['x-api-key'], null);
    assert.equal(out['content-type'], 'application/json');
    assert.equal(out.referer, 'https://app.local/page?<redacted>');
    assert.ok(!JSON.stringify(out).includes(JWT.slice(0, 20)));
  });

  test('a bearer JWT becomes an algorithm, claim names and a subject hash, never the token', () => {
    const auth = authenticationFrom({ authorization: `Bearer ${JWT}` });
    assert.equal(auth.scheme, 'bearer');
    assert.equal(auth.tokenType, 'jwt');
    assert.equal(auth.jwt?.alg, 'HS256');
    assert.equal(auth.jwt?.signed, true);
    assert.deepEqual(auth.claimNames, ['exp', 'role', 'sub']);
    assert.ok(auth.principalHash && auth.principalHash.length === 32 && !auth.principalHash.includes('user-42'));
    assert.ok(!JSON.stringify(auth).includes(JWT.slice(0, 20)));
    assert.equal(authenticationFrom({ authorization: 'Bearer opaque-token-value-1234567890' }).tokenType, 'opaque');
    assert.equal(authenticationFrom({ authorization: `Basic ${Buffer.from('alice:pw').toString('base64')}` }).scheme, 'basic');
    assert.equal(authenticationFrom({ 'x-api-key': 'abc' }).scheme, 'api-key');
    assert.equal(authenticationFrom({ cookie: '.AspNetCore.Identity.Application=xyz' }).scheme, 'cookie');
    assert.deepEqual(authenticationFrom({}), { scheme: 'none', authenticated: false, tokenType: 'none' });
  });

  test('cookies keep their names; the session becomes a hash', () => {
    assert.deepEqual(cookieNames('sid=abc; theme=dark; sid=dup'), ['sid', 'theme']);
    const session = sessionFrom({ cookie: '.AspNetCore.Session=CfDJ8-secret-value; theme=dark' }, ['.AspNetCore.Session=new; path=/']);
    assert.equal(session.cookieNames.length, 2);
    assert.ok(session.sessionHash && !session.sessionHash.includes('secret'));
    assert.equal(session.isNew, true);
  });
});

// ------------------------------------------------------------------ normalisation

describe('T-RT-3b normalisation', () => {
  test('route templates are inferred and path parameters matched', () => {
    assert.equal(inferRouteTemplate('/api/users/42/orders/3fa85f64-5717-4562-b3fc-2c963f66afa6'), '/api/users/{id}/orders/{guid}');
    const params = pathParameters('/api/users/{id:int}/files/{*path}', '/api/users/42/files/a/b.txt');
    assert.deepEqual(params.map((p) => [p.name, p.location, p.valueKind]), [['id', 'path', 'number'], ['path', 'path', 'string']]);
  });

  test('every body kind becomes names and shapes, never values', () => {
    const json = summariseBody('application/json', Buffer.from(JSON.stringify({ email: 'a@b.c', age: 3, tags: ['x'], nested: { a: 1 } })), 0);
    assert.equal(json.summary.kind, 'json');
    assert.deepEqual(json.summary.fieldNames, ['email', 'age', 'tags', 'nested']);
    assert.deepEqual(json.parameters.map((p) => [p.name, p.valueKind]), [['email', 'string'], ['age', 'number'], ['tags', 'array'], ['nested', 'object']]);
    assert.ok(!JSON.stringify(json).includes('a@b.c'));

    const form = summariseBody('application/x-www-form-urlencoded', Buffer.from('username=alice&password=hunter2'), 0);
    assert.equal(form.summary.kind, 'form');
    assert.deepEqual(form.parameters.map((p) => `${p.location}:${p.name}`), ['form:username', 'form:password']);
    assert.ok(!JSON.stringify(form).includes('hunter2'));

    const boundary = '----spectra';
    const multipart = Buffer.from(
      [`--${boundary}`, 'Content-Disposition: form-data; name="title"', '', 'My upload', `--${boundary}`, 'Content-Disposition: form-data; name="file"; filename="evil.aspx"', 'Content-Type: application/octet-stream', '', '<%@ Page %>', `--${boundary}--`, ''].join('\r\n')
    );
    const mp = summariseBody(`multipart/form-data; boundary=${boundary}`, multipart, multipart.length);
    assert.equal(mp.summary.kind, 'multipart');
    assert.deepEqual(mp.summary.fieldNames, ['title']);
    assert.deepEqual(mp.summary.files, [{ fieldName: 'file', fileName: 'evil.aspx', contentType: 'application/octet-stream', bytes: 11 }]);
    assert.deepEqual(mp.parameters.map((p) => `${p.location}:${p.name}`), ['multipart:title', 'file:file']);

    const xml = summariseBody('application/xml', Buffer.from('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><order><id>1</id><note>&xxe;</note></order>'), 0);
    assert.equal(xml.summary.kind, 'xml');
    assert.ok(xml.summary.fieldNames?.includes('order'));
    assert.ok(xml.parameters.some((p) => p.name === '<!DOCTYPE>'), 'a DOCTYPE in a request body is a fact the XXE analyzer needs');

    assert.equal(summariseBody('image/png', Buffer.from([1, 2, 3]), 3).summary.kind, 'binary');
    assert.equal(summariseBody(null, undefined, 0).summary.kind, 'none');
  });

  test('a proxy capture becomes one request and one response with everything redacted', () => {
    const raw: RawExchange = {
      source: 'proxy',
      method: 'post',
      url: 'http://localhost:5001/api/users/42?verbose=true&q=alice',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${JWT}`, cookie: 'sid=abc', 'x-tenant': 'acme', host: 'localhost:5001' },
      body: Buffer.from('{"name":"Alice","age":30}'),
      clientAddress: '10.0.0.7',
      response: { statusCode: 302, headers: { location: '/login?next=/api/users/42', 'set-cookie': ['sid=new; HttpOnly'], 'content-type': 'text/html' }, body: Buffer.from('<a>'), durationMs: 12 },
    };
    const { request, response } = normalizeExchange(raw);
    assert.equal(request.method, 'POST');
    assert.equal(request.host, 'localhost');
    assert.equal(request.port, 5001);
    assert.equal(request.path, '/api/users/42');
    assert.equal(request.routeTemplate, '/api/users/{id}');
    assert.deepEqual(
      request.parameters.map((p) => `${p.location}:${p.name}`).sort(),
      ['body:age', 'body:name', 'cookie:sid', 'header:x-tenant', 'path:id', 'query:q', 'query:verbose'].sort()
    );
    assert.equal(request.parameters.find((p) => p.name === 'verbose')?.valueKind, 'boolean');
    assert.equal(request.authentication.tokenType, 'jwt');
    assert.equal(request.headers.authorization, null);
    assert.ok(request.clientHash && !request.clientHash.includes('10.0.0.7'));
    assert.equal(request.body.kind, 'json');
    assert.ok(!JSON.stringify(request).includes('Alice'));
    assert.equal(response?.statusCode, 302);
    assert.equal(response?.redirectLocation, '/login?next=/api/users/42');
    assert.equal(response?.headers['set-cookie'], null);
    assert.equal(response?.bytes, 3);
  });

  test('an observer event keeps the framework facts the proxy cannot know', () => {
    const { request, response } = normalizeObserverEvent({
      method: 'GET',
      scheme: 'https',
      host: 'localhost',
      port: 5001,
      path: '/api/Users/42',
      routeTemplate: 'api/Users/{id}',
      handler: { className: 'UsersController', methodName: 'Get', displayName: 'Lab.Controllers.UsersController.Get (Lab)' },
      boundParameters: [{ name: 'id', bindingSource: 'Path', valueKind: 'number' }],
      authentication: { scheme: 'cookie', authenticated: true, claimNames: ['sub', 'role'] },
      headers: { authorization: 'should-not-survive', accept: 'application/json' },
      response: { statusCode: 200, bytes: 512, durationMs: 4 },
    });
    assert.equal(request.source, 'observer');
    assert.equal(request.routeTemplate, 'api/Users/{id}');
    assert.equal(request.handler?.methodName, 'Get');
    assert.deepEqual(request.parameters.map((p) => `${p.location}:${p.name}`), ['path:id']);
    assert.equal(request.authentication.authenticated, true);
    assert.equal(request.headers.authorization, null);
    assert.equal(response?.statusCode, 200);
  });
});

// ------------------------------------------------------------------ exposure map

describe('T-RT-3c the exposure map', () => {
  test('merges hits per route, learns authentication from behaviour, and merges source-declared routes', () => {
    const map = new ExposureMap('lab');
    const anon = (path: string, status: number) =>
      normalizeExchange({ source: 'proxy', method: 'GET', url: `http://localhost:5001${path}`, headers: {}, response: { statusCode: status, headers: {}, durationMs: 1 } });
    const a = map.observe(anon('/api/users/1', 200).request, anon('/api/users/1', 200).response);
    const b = map.observe(anon('/api/users/2?verbose=1', 200).request, anon('/api/users/2', 200).response);
    assert.equal(a.isNew, true);
    assert.equal(b.isNew, false);
    assert.equal(b.endpoint.hitCount, 2);
    assert.equal(b.endpoint.authentication, 'anonymous');
    assert.deepEqual(b.newParameters.map((p) => p.name), ['verbose']);

    const admin = anon('/api/admin/report', 401);
    const c = map.observe(admin.request, admin.response);
    assert.equal(c.endpoint.authentication, 'required');

    const merged = map.mergeSource('localhost', [
      { method: 'GET', routeTemplate: '/api/Users/{id:int}', handler: { className: 'UsersController', methodName: 'Get' }, authentication: 'required', authorization: { required: true, policies: [], roles: ['User'] }, parameters: [{ name: 'id', location: 'path', valueKind: 'number', bindingSource: 'route', reachesSinks: ['FromSqlRaw'] }] },
      { method: 'DELETE', routeTemplate: '/api/users/{id}', authentication: 'required' },
    ]);
    assert.deepEqual(merged, { added: 1, merged: 1 });
    const users = map.find('localhost', 'GET', '/api/users/{id}')!;
    assert.equal(users.discoveredBy, 'both');
    assert.equal(users.authentication, 'anonymous', 'traffic saw a 200 without a credential; the attribute claim does not override an observation');
    assert.deepEqual(users.parameters.find((p) => p.name === 'id')?.reachesSinks, ['FromSqlRaw']);
    assert.equal(users.handler?.className, 'UsersController');

    const tree = map.tree();
    assert.equal(tree.counts.endpoints, 3);
    assert.equal(tree.counts.unobserved, 1);
    assert.equal(tree.counts.anonymous, 1);
    const route = tree.domains[0].applications[0].routes.find((r) => r.routeTemplate === '/api/users/{id}')!;
    assert.deepEqual(route.endpoints.map((e) => e.method), ['DELETE', 'GET'], 'both methods hang off one route');
    const input = route.endpoints.find((e) => e.method === 'GET')!.inputs.find((i) => i.parameter.name === 'id')!;
    assert.deepEqual(input.sinks, ['FromSqlRaw']);
    assert.equal(input.inputSource, 'route');
  });
});

// ------------------------------------------------------------------ the proxy against a real upstream

interface Captured {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  bytes: number;
}

function startUpstream(): Promise<{ server: http.Server; port: number; seen: Captured[] }> {
  const seen: Captured[] = [];
  const server = http.createServer((req, res) => {
    let bytes = 0;
    req.on('data', (c: Buffer) => (bytes += c.length));
    req.on('end', () => {
      seen.push({ method: req.method!, url: req.url!, headers: req.headers, bytes });
      if (req.url === '/redirect') {
        res.writeHead(301, { location: 'http://elsewhere.example/landing', 'set-cookie': 'sid=abc; HttpOnly' });
        return res.end();
      }
      if (req.url === '/slow') return setTimeout(() => res.end('late'), 400);
      if (req.url === '/big') {
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        const chunk = Buffer.alloc(64 * 1024, 7);
        for (let i = 0; i < 16; i += 1) res.write(chunk);
        return res.end();
      }
      if (req.method === 'OPTIONS') {
        res.writeHead(204, { allow: 'GET, POST', 'access-control-allow-origin': '*' });
        return res.end();
      }
      res.writeHead(200, { 'content-type': 'application/json', 'x-upstream': 'yes' });
      res.end(JSON.stringify({ method: req.method, url: req.url, bytes, auth: req.headers.authorization ?? null, host: req.headers.host }));
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ server, port: (server.address() as AddressInfo).port, seen })));
}

function send(port: number, options: http.RequestOptions & { body?: Buffer | string }): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, ...options }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

describe('T-RT-3d the reverse proxy', () => {
  let upstream: Awaited<ReturnType<typeof startUpstream>>;
  let proxy: ReverseProxy;
  let port = 0;
  const exchanges: RawExchange[] = [];

  before(async () => {
    upstream = await startUpstream();
    proxy = new ReverseProxy({ upstream: `http://127.0.0.1:${upstream.port}`, onExchange: (raw) => void exchanges.push(raw), captureBytes: 4096, timeoutMs: 200 });
    port = (await proxy.listen(0)).port;
  });

  after(async () => {
    await proxy.close();
    await new Promise((r) => upstream.server.close(r));
  });

  test('forwards every method with the body and headers intact, and adds the forwarding headers', async () => {
    for (const method of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']) {
      const body = method === 'GET' || method === 'HEAD' || method === 'OPTIONS' ? undefined : Buffer.from(`{"m":"${method}"}`);
      const res = await send(port, { method, path: `/api/things/7?x=1`, headers: { 'content-type': 'application/json', authorization: `Bearer ${JWT}`, ...(body ? { 'content-length': body.length } : {}) }, body });
      assert.ok(res.status === 200 || res.status === 204, `${method} -> ${res.status}`);
      assert.equal(res.headers['x-spectra-observed'], '1');
      if (method !== 'HEAD' && method !== 'OPTIONS') {
        const echoed = JSON.parse(res.body.toString());
        assert.equal(echoed.method, method);
        assert.equal(echoed.bytes, body?.length ?? 0, 'the upstream received the whole body');
        assert.equal(echoed.auth, `Bearer ${JWT}`, 'the credential reaches the application untouched');
        assert.equal(echoed.host, `127.0.0.1:${upstream.port}`);
      }
    }
    const last = upstream.seen[upstream.seen.length - 1];
    assert.equal(last.headers['x-forwarded-proto'], 'http');
    assert.ok(String(last.headers['x-forwarded-for']).includes('127.0.0.1'));
    assert.equal(last.headers.via, '1.1 spectra-observer');
  });

  test('the captured exchange has the request, the response and no credential', async () => {
    await new Promise((r) => setTimeout(r, 20));
    const post = exchanges.find((e) => e.method === 'POST')!;
    assert.ok(post);
    assert.equal(post.url, '/api/things/7?x=1');
    assert.equal(post.response?.statusCode, 200);
    assert.equal(post.response?.headers['x-upstream'], 'yes');
    assert.equal(post.body?.toString(), '{"m":"POST"}');
    const { request } = normalizeExchange(post);
    assert.equal(request.headers.authorization, null);
    assert.equal(request.authentication.tokenType, 'jwt');
    assert.ok(!JSON.stringify(request).includes(JWT.slice(0, 20)));
  });

  test('a multipart upload streams through and is summarised', async () => {
    const boundary = '----spectraTest';
    const body = Buffer.from([`--${boundary}`, 'Content-Disposition: form-data; name="doc"; filename="report.pdf"', 'Content-Type: application/pdf', '', 'PDFPDFPDF', `--${boundary}--`, ''].join('\r\n'));
    const res = await send(port, { method: 'POST', path: '/upload', headers: { 'content-type': `multipart/form-data; boundary=${boundary}`, 'content-length': body.length }, body });
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.body.toString()).bytes, body.length);
    await new Promise((r) => setTimeout(r, 20));
    const { request } = normalizeExchange(exchanges.find((e) => e.url === '/upload')!);
    assert.equal(request.body.kind, 'multipart');
    assert.deepEqual(request.body.files?.map((f) => f.fileName), ['report.pdf']);
    assert.ok(request.parameters.some((p) => p.location === 'file' && p.name === 'doc'));
  });

  test('a response larger than the capture slice streams through whole; only the slice is kept', async () => {
    const res = await send(port, { method: 'GET', path: '/big' });
    assert.equal(res.status, 200);
    assert.equal(res.body.length, 16 * 64 * 1024);
    await new Promise((r) => setTimeout(r, 20));
    const big = exchanges.find((e) => e.url === '/big')!;
    assert.equal(big.response?.bodyBytes, 16 * 64 * 1024);
    assert.ok((big.response?.body?.length ?? 0) <= 4096);
  });

  test('a redirect is handed back to the client, not followed', async () => {
    const res = await send(port, { method: 'GET', path: '/redirect' });
    assert.equal(res.status, 301);
    assert.equal(res.headers.location, 'http://elsewhere.example/landing');
    assert.ok(res.headers['set-cookie']);
    assert.equal(upstream.seen.filter((s) => s.url.includes('landing')).length, 0);
    await new Promise((r) => setTimeout(r, 20));
    const { response } = normalizeExchange(exchanges.find((e) => e.url === '/redirect')!);
    assert.equal(response?.redirectLocation, 'http://elsewhere.example/landing');
    assert.equal(response?.headers['set-cookie'], null);
  });

  test('a slow upstream gets a 504 and a down upstream a 502, and both are recorded', async () => {
    const slow = await send(port, { method: 'GET', path: '/slow' });
    assert.equal(slow.status, 504);
    const closed = await startUpstream();
    await new Promise((r) => closed.server.close(r));
    const dead = new ReverseProxy({ upstream: `http://127.0.0.1:${closed.port}`, onExchange: (raw) => void exchanges.push(raw) });
    const deadPort = (await dead.listen(0)).port;
    const res = await send(deadPort, { method: 'GET', path: '/anything' });
    assert.equal(res.status, 502);
    assert.match(res.body.toString(), /upstream unreachable/);
    await dead.close();
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(exchanges.some((e) => e.url === '/anything' && e.response?.statusCode === 502 && e.response.headers['x-spectra-proxy'] === 'upstream-unreachable'));
    assert.ok(exchanges.some((e) => e.url === '/slow' && e.response?.statusCode === 504));
    assert.ok(proxy.stats.errors >= 1);
  });

  test('an upstream outside the authorised scope is refused before anything is sent', () => {
    assert.throws(() => new ReverseProxy({ upstream: 'https://production.example.com', onExchange: () => undefined }), UnauthorizedTargetError);
    assert.throws(() => new ReverseProxy({ upstream: 'ftp://localhost/x', onExchange: () => undefined }), UnauthorizedTargetError);
    assert.equal(isAuthorizedHost('localhost:5001'), true);
    assert.equal(isAuthorizedHost('api.customer.com'), false);
    const previous = process.env.SPECTRA_AUTHORIZED_HOSTS;
    process.env.SPECTRA_AUTHORIZED_HOSTS = 'staging.lab.local, *.test.internal';
    try {
      assert.equal(isAuthorizedHost('staging.lab.local'), true);
      assert.equal(isAuthorizedHost('svc-a.test.internal'), true);
      assert.equal(isAuthorizedHost('test.internal.evil.com'), false);
    } finally {
      if (previous === undefined) delete process.env.SPECTRA_AUTHORIZED_HOSTS;
      else process.env.SPECTRA_AUTHORIZED_HOSTS = previous;
    }
  });
});

// ------------------------------------------------------------------ the SSE hub

describe('T-RT-3e the live feed', () => {
  test('delivers to the right tenant only, replays recent events, and drops nothing for the others', () => {
    const hub = new SseHub();
    const make = () => {
      const stream = new PassThrough();
      let text = '';
      stream.on('data', (c: Buffer) => (text += c.toString()));
      const fake = Object.assign(stream, { writeHead: () => fake }) as unknown as http.ServerResponse;
      return { fake, read: () => text };
    };
    const a = make();
    const b = make();
    hub.subscribe('tenant-a', a.fake);
    hub.subscribe('tenant-b', b.fake);
    hub.publish({ id: 'e1', type: 'traffic', at: 'now', tenantId: 'tenant-a', summary: 'GET /x -> 200' });
    hub.publish({ id: 'e2', type: 'finding_generated', at: 'now', tenantId: 'tenant-b', summary: 'a finding', findingId: 'f1' });
    assert.match(a.read(), /event: hello/);
    assert.match(a.read(), /event: traffic[\s\S]*GET \/x/);
    assert.ok(!a.read().includes('a finding'), 'tenant A never sees tenant B');
    assert.match(b.read(), /event: finding_generated/);
    assert.equal(hub.subscriberCount('tenant-a'), 1);

    const late = make();
    hub.subscribe('tenant-a', late.fake, { replay: 5 });
    assert.match(late.read(), /GET \/x/, 'a page that opens late gets the recent events');
    hub.closeAll();
    assert.equal(hub.subscriberCount(), 0);
  });
});

// ------------------------------------------------------------------ the database and the routes

type Mods = { pg: typeof import('../src/db/pg'); traffic: typeof import('../src/traffic'); audit: typeof import('../src/services/audit') };
let m: Mods;
let app: FastifyInstance;
let tenant: TestTenant;
let other: TestTenant;
let token = '';
let otherToken = '';
let projectId = '';

const inTenant = <T>(fn: () => Promise<T>, who: TestTenant = tenant): Promise<T> => m.pg.withTenant(who.tenantId, who.userId, fn);

before(async () => {
  await prepareDatabase();
  m = { pg: await import('../src/db/pg'), traffic: await import('../src/traffic'), audit: await import('../src/services/audit') };
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });
  tenant = await createTenant('traffic');
  other = await createTenant('traffic-other');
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
});

after(async () => {
  const { stopAllProxies } = await import('../src/routes/traffic');
  await stopAllProxies();
  await app?.close();
  if (tenant) await dropTenant(tenant.tenantId);
  if (other) await dropTenant(other.tenantId);
  await closeDatabase();
});

describe('T-RT-3f the engine, the store and the routes', () => {
  test('an engine records exchanges and endpoints inside its tenant, and another tenant sees none of it', async () => {
    const engine = await inTenant(() => m.traffic.engineFor(tenant.tenantId, projectId, { registry: new AnalyzerRegistry() }));
    const raw = (path: string, status = 200): RawExchange => ({ source: 'proxy', method: 'GET', url: `http://localhost:5001${path}`, headers: { accept: 'application/json' }, response: { statusCode: status, headers: { 'content-type': 'application/json' }, durationMs: 3 } });
    await inTenant(() => engine.observeRaw(raw('/api/users/1')));
    await inTenant(() => engine.observeRaw(raw('/api/users/2?verbose=true')));
    await inTenant(() => engine.observeRaw(raw('/api/admin', 401)));
    await inTenant(() => engine.flush());

    assert.equal(engine.counters().requests, 3);
    assert.equal(engine.counters().endpoints.endpoints, 2);
    assert.equal(await inTenant(() => m.traffic.countTraffic(tenant.tenantId, projectId)), 3);
    const endpoints = await inTenant(() => m.traffic.loadEndpoints(tenant.tenantId, projectId));
    assert.equal(endpoints.length, 2);
    const users = endpoints.find((e) => e.routeTemplate === '/api/users/{id}')!;
    assert.equal(users.hitCount, 2);
    assert.equal(users.authentication, 'anonymous');
    assert.deepEqual(users.parameters.map((p) => `${p.location}:${p.name}`).sort(), ['path:id', 'query:verbose']);
    assert.equal(endpoints.find((e) => e.routeTemplate === '/api/admin')?.authentication, 'required');

    assert.equal(await inTenant(() => m.traffic.countTraffic(other.tenantId), other), 0);
    assert.equal((await inTenant(() => m.traffic.loadEndpoints(other.tenantId, projectId), other)).length, 0);
    const stored = await inTenant(() => m.traffic.listTraffic(tenant.tenantId, projectId, 10));
    assert.equal(stored.length, 3);
    assert.ok(!JSON.stringify(stored).includes('"body":"'), 'no body text is stored');

    // A restart keeps the map.
    m.traffic.forgetEngines();
    const again = await inTenant(() => m.traffic.engineFor(tenant.tenantId, projectId, { registry: new AnalyzerRegistry() }));
    assert.equal(again.map.summary().endpoints, 2);
    assert.equal(await inTenant(() => m.traffic.trimTraffic(tenant.tenantId, projectId, 2)), 1, 'retention trims the oldest');
    // The routes below create their own engine, with the default registry and the shared feed.
    m.traffic.forgetEngines();
  });

  test('POST /traffic/events accepts observer events and GET /live/summary counts them', async () => {
    const hub = m.traffic.getSseHub();
    const before = hub.recent(tenant.tenantId).length;
    const res = await app.inject({
      method: 'POST',
      url: '/traffic/events',
      headers: { authorization: `Bearer ${token}` },
      payload: {
        projectId,
        events: [
          { method: 'POST', scheme: 'http', host: 'localhost', port: 5001, path: '/api/orders', routeTemplate: 'api/orders', handler: { className: 'OrdersController', methodName: 'Create' }, boundParameters: [{ name: 'order', bindingSource: 'Body', valueKind: 'object' }], authentication: { scheme: 'none', authenticated: false }, response: { statusCode: 201, bytes: 40, durationMs: 9 } },
          { method: 'GET', path: '/nope' },
        ],
      },
    });
    assert.equal(res.statusCode, 202, res.body);
    const body = JSON.parse(res.body);
    assert.equal(body.accepted, 1);
    assert.equal(body.rejected, 1);
    assert.ok(hub.recent(tenant.tenantId).length > before, 'the feed saw it');

    const summary = await app.inject({ method: 'GET', url: `/live/summary?projectId=${projectId}`, headers: { authorization: `Bearer ${token}` } });
    assert.equal(summary.statusCode, 200, summary.body);
    const s = JSON.parse(summary.body);
    assert.ok(s.requestsAnalyzed >= 1);
    assert.ok(s.endpoints >= 3);
    assert.ok(s.anonymousEndpoints >= 2);
    assert.equal(typeof s.bySeverity.critical, 'number');

    const tree = await app.inject({ method: 'GET', url: `/traffic/endpoints?projectId=${projectId}`, headers: { authorization: `Bearer ${token}` } });
    assert.equal(tree.statusCode, 200);
    const orders = JSON.parse(tree.body).domains[0].applications[0].routes.find((r: { routeTemplate: string }) => r.routeTemplate === '/api/orders');
    assert.ok(orders, 'the observer-reported route is on the map');
    assert.equal(orders.endpoints[0].handler.className, 'OrdersController');

    const otherView = await app.inject({ method: 'GET', url: `/traffic/endpoints?projectId=${projectId}`, headers: { authorization: `Bearer ${otherToken}` } });
    assert.equal(JSON.parse(otherView.body).counts.endpoints, 0, 'another tenant sees an empty map for this project id');
    const forbidden = await app.inject({ method: 'POST', url: '/traffic/events', headers: { authorization: `Bearer ${otherToken}` }, payload: { projectId, event: { method: 'GET', scheme: 'http', host: 'localhost', port: 1, path: '/x' } } });
    assert.equal(forbidden.statusCode, 404, 'the project is not theirs');
  });

  test('a batch really emitted by the ASP.NET observer is accepted whole and lands on the map with its facts intact', async () => {
    // Fixture provenance: apps/dotnet-observer tests run with SPECTRA_OBSERVER_DUMP; nothing in it was typed by hand.
    const fixture = JSON.parse(readFileSync(path.join(__dirname, 'fixtures/observer/observer-batch.json'), 'utf8')) as { events: Array<Record<string, unknown>> };
    assert.equal(fixture.events.length, 13);
    const res = await app.inject({
      method: 'POST',
      url: '/traffic/events',
      headers: { authorization: `Bearer ${token}` },
      payload: { projectId, applicationId: 'observer-lab', events: fixture.events },
    });
    assert.equal(res.statusCode, 202, res.body);
    const body = JSON.parse(res.body);
    assert.equal(body.accepted, 13, 'every real observer event is understood');
    assert.equal(body.rejected, 0);

    const tree = await app.inject({ method: 'GET', url: `/traffic/endpoints?projectId=${projectId}`, headers: { authorization: `Bearer ${token}` } });
    const appNode = JSON.parse(tree.body).domains
      .flatMap((d: { applications: Array<{ applicationId: string; routes: Array<{ routeTemplate: string; endpoints: Array<Record<string, any>> }> }> }) => d.applications)
      .find((a: { applicationId: string }) => a.applicationId === 'observer-lab');
    assert.ok(appNode, 'the observer application is on the map');
    const routes = Object.fromEntries(appNode.routes.map((r: { routeTemplate: string; endpoints: Array<Record<string, any>> }) => [r.routeTemplate, r]));
    // {id:int} constraint is normalised away; the concrete ids 1, 2, 5, 8 and 17 are one endpoint.
    const users = routes['/api/users/{id}'].endpoints.find((e: { method: string }) => e.method === 'GET');
    assert.equal(users.hitCount, 5);
    assert.equal(users.handler.className, 'Spectra.Observer.Tests.UsersController');
    assert.equal(users.handler.methodName, 'Get');
    assert.equal(users.authentication, 'anonymous', 'a 200 without a credential');
    const params = Object.fromEntries(users.parameters.map((p: { name: string; location: string }) => [`${p.location}:${p.name}`, p]));
    assert.equal(params['path:id'].valueKind, 'number');
    assert.equal(params['path:id'].bindingSource, 'Path');
    assert.equal(params['query:fields'].valueKind, 'string');
    assert.ok(params['query:fields'].shape.length > 0, 'shape survives, value never arrived');

    const me = routes['/api/users/me'].endpoints[0];
    assert.equal(me.hitCount, 2);
    assert.equal(me.authentication, 'required', 'the anonymous 401 marks it as requiring authentication; the cookie 200 confirms it');

    const avatar = routes['/api/users/{id}/avatar'].endpoints[0];
    const avatarParams = avatar.parameters.map((p: { name: string; location: string }) => `${p.location}:${p.name}`).sort();
    assert.deepEqual(avatarParams, ['file:file', 'form:caption', 'path:id']);

    const create = routes['/api/users'].endpoints.find((e: { method: string }) => e.method === 'POST');
    assert.ok(create.parameters.some((p: { location: string; name: string }) => p.location === 'body' && p.name === 'body'));

    const search = routes['/api/users/search'].endpoints[0];
    assert.ok(search.parameters.some((p: { location: string; name: string }) => p.location === 'header' && p.name === 'x-search-mode'));
    assert.ok(search.parameters.some((p: { location: string; name: string }) => p.location === 'header' && p.name === 'x-tenant-hint'));

    assert.ok(routes['/minimal/{name}'], 'minimal API endpoints arrive with their pattern');
    assert.ok(routes['/nothing/here'], 'an unmatched request still becomes an observed endpoint, inferred from the path');

    const stored = await inTenant(() => m.traffic.listTraffic(tenant.tenantId, projectId, 50));
    const text = JSON.stringify(stored);
    for (const secret of ['Pa55w0rd', 'alice@example.com', 'CfDJ8SessionValue', 'holiday photo', 'SECRET-BYTES', 'fuzzy', 'acme-corp', 'widgets', 'user-99']) {
      assert.ok(!text.includes(secret), `${secret} never reached the store`);
    }
  });

  test('POST /traffic/proxy starts an observing proxy for an authorised upstream and refuses the rest, audited', async () => {
    const refused = await app.inject({ method: 'POST', url: '/traffic/proxy', headers: { authorization: `Bearer ${token}` }, payload: { projectId, upstream: 'https://prod.customer.example' } });
    assert.equal(refused.statusCode, 403, refused.body);
    assert.match(refused.body, /not in the authorised scope/);
    const entries = await inTenant(() => m.audit.listAudit(tenant.tenantId, 50));
    assert.ok(entries.some((e) => e.action === 'traffic.proxy.refused'), `the refusal is audited: ${refused.body} / ${entries.map((e) => e.action).join(',')}`);

    const upstream = await startUpstream();
    try {
      const started = await app.inject({ method: 'POST', url: '/traffic/proxy', headers: { authorization: `Bearer ${token}` }, payload: { projectId, upstream: `http://127.0.0.1:${upstream.port}` } });
      assert.equal(started.statusCode, 201, started.body);
      const running = JSON.parse(started.body);
      assert.equal(running.listen.host, '127.0.0.1');

      const res = await send(running.listen.port, { method: 'GET', path: '/api/products/9?sort=asc', headers: { cookie: 'sid=abc' } });
      assert.equal(res.status, 200);
      await new Promise((r) => setTimeout(r, 150));

      const recent = await app.inject({ method: 'GET', url: `/traffic/recent?projectId=${projectId}&limit=5`, headers: { authorization: `Bearer ${token}` } });
      const events = JSON.parse(recent.body).events as Array<{ request: { path: string; parameters: Array<{ name: string }>; headers: Record<string, string | null> } }>;
      const seen = events.find((e) => e.request.path === '/api/products/9');
      assert.ok(seen, 'the proxied exchange reached the engine inside the tenant');
      assert.ok(seen!.request.parameters.some((p) => p.name === 'sort'));
      assert.equal(seen!.request.headers.cookie, null);

      const list = await app.inject({ method: 'GET', url: '/traffic/proxy', headers: { authorization: `Bearer ${token}` } });
      assert.equal(JSON.parse(list.body).proxies.length, 1);
      const otherList = await app.inject({ method: 'GET', url: '/traffic/proxy', headers: { authorization: `Bearer ${otherToken}` } });
      assert.equal(JSON.parse(otherList.body).proxies.length, 0);

      const stopped = await app.inject({ method: 'DELETE', url: `/traffic/proxy/${running.id}`, headers: { authorization: `Bearer ${token}` } });
      assert.equal(stopped.statusCode, 200);
      assert.equal(JSON.parse(stopped.body).stats.requests, 1);
    } finally {
      await new Promise((r) => upstream.server.close(r));
    }
  });

  test('GET /live/stream delivers server-sent events to the signed-in tenant over a real socket', async () => {
    const address = await app.listen({ port: 0, host: '127.0.0.1' });
    const port = Number(new URL(address).port);
    const frames = await new Promise<string>((resolve, reject) => {
      const timers: NodeJS.Timeout[] = [];
      const done = (text: string) => {
        for (const t of timers) clearTimeout(t);
        resolve(text);
      };
      const req = http.get({ host: '127.0.0.1', port, path: `/live/stream?token=${encodeURIComponent(token)}&projectId=${projectId}` }, (res) => {
        assert.equal(res.statusCode, 200);
        assert.match(String(res.headers['content-type']), /text\/event-stream/);
        let text = '';
        res.on('data', (c: Buffer) => {
          text += c.toString();
          if (text.includes('/api/ping')) {
            req.destroy();
            done(text);
          }
        });
        res.on('error', () => done(text));
        timers.push(
          setTimeout(() => {
            void app.inject({ method: 'POST', url: '/traffic/events', headers: { authorization: `Bearer ${token}` }, payload: { projectId, event: { method: 'GET', scheme: 'http', host: 'localhost', port: 5001, path: '/api/ping', response: { statusCode: 200 } } } });
          }, 50)
        );
        timers.push(
          setTimeout(() => {
            req.destroy();
            done(text);
          }, 3000)
        );
      });
      req.on('error', reject);
    });
    assert.ok(!frames.includes('/api/users/1'), 'no replay unless asked');
    assert.match(frames, /event: hello/);
    assert.match(frames, /event: traffic[\s\S]*\/api\/ping/);
    const unauthenticated = await new Promise<number>((resolve) => http.get({ host: '127.0.0.1', port, path: '/live/stream' }, (res) => resolve(res.statusCode!)));
    assert.equal(unauthenticated, 401);
  });
});

// ------------------------------------------------------------------ redirects through a proxy in front of a running copy (7 Oct 2026)

describe('T-RT-3g rewriting Location for a running copy', () => {
  test('an absolute redirect to the upstream itself is pointed at the proxy; everything else is left alone', () => {
    const upstream = new URL('http://localhost:5001');
    const proxy = 'http://127.0.0.1:61000';
    assert.equal(rewriteLocation('http://localhost:5001/Account/Login?ReturnUrl=%2F', upstream, proxy), 'http://127.0.0.1:61000/Account/Login?ReturnUrl=%2F');
    assert.equal(rewriteLocation('http://127.0.0.1:5001/home#top', upstream, proxy), 'http://127.0.0.1:61000/home#top', 'any loopback name on the same port is the upstream');
    assert.equal(rewriteLocation('/relative/path', upstream, proxy), '/relative/path');
    assert.equal(rewriteLocation('http://localhost:5002/other', upstream, proxy), 'http://localhost:5002/other', 'another port is another app');
    assert.equal(rewriteLocation('https://accounts.example.com/signin', upstream, proxy), 'https://accounts.example.com/signin');
    assert.equal(rewriteLocation('not a url', upstream, proxy), 'not a url');
  });

  test('the proxy rewrites only when asked', async () => {
    const upstream = http.createServer((req, res) => {
      res.writeHead(302, { location: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}/landed` });
      res.end();
    });
    await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', () => resolve()));
    const upstreamPort = (upstream.address() as AddressInfo).port;
    const follow = async (rewrite: boolean) => {
      const proxy = new ReverseProxy({ upstream: `http://127.0.0.1:${upstreamPort}`, onExchange: () => undefined, rewriteLocation: rewrite });
      const listen = await proxy.listen(0);
      try {
        return await new Promise<string>((resolve, reject) => {
          http.get({ host: listen.host, port: listen.port, path: '/go' }, (res) => {
            res.resume();
            res.on('end', () => resolve(String(res.headers.location)));
          }).on('error', reject);
        }).then((location) => ({ location, proxyPort: listen.port }));
      } finally {
        await proxy.close();
      }
    };
    try {
      const plain = await follow(false);
      assert.equal(plain.location, `http://127.0.0.1:${upstreamPort}/landed`, 'the observers pass redirects through');
      const rewritten = await follow(true);
      assert.equal(rewritten.location, `http://127.0.0.1:${rewritten.proxyPort}/landed`);
    } finally {
      upstream.closeAllConnections?.();
      await new Promise<void>((resolve) => upstream.close(() => resolve()));
    }
  });
});
