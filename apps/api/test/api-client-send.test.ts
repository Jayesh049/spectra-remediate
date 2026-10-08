/**
 * Sending a request from the API client (7 October 2026).
 *
 * Against a real local target: every method and body mode, timing and sizes, the 2 MB caps, decoding,
 * redirects checked hop by hop, refusal of a host nobody authorised (nothing sent, audited, kept in
 * history as refused), the tenant allow-list, variables and their precedence, masking of credentials
 * and secret values everywhere history keeps text, and the send landing in the traffic engine as
 * SPECTRA's own test traffic: on the map, in Live, never an outside hit.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo, LookupFunction } from 'node:net';
import zlib from 'node:zlib';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { ApiClientError } from '../src/services/apiClient/errors';
import { MASKED, maskRun } from '../src/services/apiClient/history';
import { SendFailure, buildRequest, captureBody, sendRequest, type SendResult } from '../src/services/apiClient/send';
import { assertTargetAllowed, normaliseHostEntry, type TargetScope } from '../src/services/apiClient/targets';
import { METHODS, parseRequestSpec, type RequestSpec } from '../src/services/apiClient/types';
import { placeholdersIn, resolveRequest } from '../src/services/apiClient/variables';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

const JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyIiwiZXhwIjo0MTAyNDQ0ODAwfQ.c2lnbmF0dXJlLXNpZ25hdHVyZS1zaWduYXR1cmU';
const MB = 1024 * 1024;

// ------------------------------------------------------------------ a local target

let server: http.Server;
let origin = '';
let port = 0;

before(async () => {
  server = http.createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://target');
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      switch (url.pathname) {
        case '/json':
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ ok: true, items: [{ id: 7 }] }));
        case '/echo':
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ method: req.method, url: req.url, headers: req.headers, body: body.toString('utf8') }));
        case '/big':
          res.writeHead(200, { 'content-type': 'text/plain' });
          return res.end(Buffer.alloc(3 * MB, 0x61));
        case '/slow':
          setTimeout(() => {
            res.writeHead(200);
            res.end('late');
          }, 1500);
          return;
        case '/redirect-local':
          res.writeHead(302, { location: '/json' });
          return res.end();
        case '/redirect-post':
          res.writeHead(303, { location: '/echo' });
          return res.end();
        case '/redirect-out':
          res.writeHead(302, { location: 'https://example.com/' });
          return res.end();
        case '/set-cookie':
          res.writeHead(200, { 'set-cookie': ['sid=secret-cookie-value-123; HttpOnly', 'theme=dark'], 'content-type': 'text/plain' });
          return res.end('cookies set');
        case '/gzip':
          res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip' });
          return res.end(zlib.gzipSync(JSON.stringify({ zipped: true })));
        case '/binary':
          res.writeHead(200, { 'content-type': 'application/octet-stream' });
          return res.end(Buffer.from([0, 1, 2, 3, 0, 255]));
        case '/login':
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ token: JWT }));
        default:
          res.writeHead(404, { 'content-type': 'text/plain' });
          return res.end('nope');
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  port = (server.address() as AddressInfo).port;
  origin = `http://127.0.0.1:${port}`;
});

after(async () => {
  server.closeAllConnections?.();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

const spec = (over: Partial<RequestSpec> = {}): RequestSpec => ({ method: 'GET', url: `${origin}/json`, query: [], headers: [], body: { mode: 'none' }, auth: { type: 'noauth' }, ...over });
const scope: TargetScope = { tenantHosts: [], appRuns: [] };
const text = (r: SendResult) => (r.body.kind === 'text' ? (r.body.text ?? '') : '');
const echoed = (r: SendResult) => JSON.parse(text(r)) as { method: string; url: string; headers: Record<string, string>; body: string };

/** Names resolve to the local target, whichever way Node asks. */
const lookup: LookupFunction = (_hostname, options, callback) => {
  if ((options as { all?: boolean }).all) (callback as unknown as (e: null, a: Array<{ address: string; family: number }>) => void)(null, [{ address: '127.0.0.1', family: 4 }]);
  else callback(null, '127.0.0.1', 4);
};

// ------------------------------------------------------------------ building

describe('building the request', () => {
  test('query rows, auth and defaults', () => {
    const bearer = buildRequest(spec({ url: `${origin}/echo?a=1`, query: [{ key: 'b', value: '2' }, { key: 'off', value: 'x', enabled: false }], auth: { type: 'bearer', token: 'tok' } }));
    assert.equal(bearer.url.search, '?a=1&b=2');
    assert.equal(bearer.headers.authorization, 'Bearer tok');
    assert.equal(bearer.headers['user-agent'], 'SPECTRA-API-client/1');
    assert.equal(bearer.headers.accept, '*/*');
    assert.equal(bearer.body, null);

    const basic = buildRequest(spec({ auth: { type: 'basic', username: 'u', password: 'p' } }));
    assert.equal(basic.headers.authorization, `Basic ${Buffer.from('u:p').toString('base64')}`);

    assert.equal(buildRequest(spec({ auth: { type: 'apikey', key: 'X-Api-Key', value: 'k', in: 'header' } })).headers['x-api-key'], 'k');
    assert.equal(buildRequest(spec({ auth: { type: 'apikey', key: 'api_key', value: 'k', in: 'query' } })).url.searchParams.get('api_key'), 'k');

    const inherited = buildRequest(spec({ auth: { type: 'inherit' } }), { type: 'bearer', token: 'from-collection' });
    assert.equal(inherited.headers.authorization, 'Bearer from-collection');
    assert.equal(buildRequest(spec({ auth: { type: 'inherit' } })).headers.authorization, undefined, 'inherit with nothing to inherit is no auth');

    const explicit = buildRequest(spec({ headers: [{ key: 'Authorization', value: 'Custom x' }], auth: { type: 'bearer', token: 'tok' } }));
    assert.equal(explicit.headers.authorization, 'Custom x', 'a typed header wins over the auth setting');

    const managed = buildRequest(spec({ headers: [{ key: 'Host', value: 'evil.example' }, { key: 'Content-Length', value: '1' }, { key: 'X-Keep', value: 'yes' }] }));
    assert.equal(managed.headers.host, undefined);
    assert.equal(managed.headers['content-length'], undefined);
    assert.equal(managed.headers['x-keep'], 'yes');
  });

  test('every body mode', () => {
    const raw = buildRequest(spec({ method: 'POST', body: { mode: 'raw', text: '{"a":1}', language: 'json' } }));
    assert.equal(raw.headers['content-type'], 'application/json; charset=utf-8');
    assert.equal(raw.headers['content-length'], '7');
    assert.equal(raw.body?.toString(), '{"a":1}');

    const typed = buildRequest(spec({ method: 'POST', headers: [{ key: 'Content-Type', value: 'application/vnd.x+json' }], body: { mode: 'raw', text: '{}' } }));
    assert.equal(typed.headers['content-type'], 'application/vnd.x+json');

    const form = buildRequest(spec({ method: 'POST', body: { mode: 'urlencoded', fields: [{ key: 'a', value: '1' }, { key: 'b', value: 'x y' }, { key: 'c', value: 'z', enabled: false }] } }));
    assert.equal(form.headers['content-type'], 'application/x-www-form-urlencoded; charset=utf-8');
    assert.equal(form.body?.toString(), 'a=1&b=x+y');

    const multi = buildRequest(spec({ method: 'POST', body: { mode: 'formdata', fields: [{ key: 'name', value: 'demo' }, { key: 'file', kind: 'file', value: Buffer.from('file-bytes').toString('base64'), fileName: 'a.txt', contentType: 'text/plain' }] } }));
    const boundary = /boundary=(----spectra[\w-]+)/.exec(String(multi.headers['content-type']))?.[1];
    assert.ok(boundary, String(multi.headers['content-type']));
    const body = multi.body!.toString('utf8');
    assert.ok(body.includes(`--${boundary}\r\nContent-Disposition: form-data; name="name"\r\n\r\ndemo\r\n`));
    assert.ok(body.includes('name="file"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\nfile-bytes\r\n'));
    assert.ok(body.endsWith(`--${boundary}--\r\n`));

    const binary = buildRequest(spec({ method: 'PUT', body: { mode: 'binary', base64: Buffer.from([1, 2, 3]).toString('base64') } }));
    assert.equal(binary.headers['content-type'], 'application/octet-stream');
    assert.deepEqual([...binary.body!], [1, 2, 3]);
  });

  test('a request that cannot be built is refused with a code', () => {
    assert.throws(() => buildRequest(spec({ url: 'not an address' })), (e: unknown) => e instanceof ApiClientError && e.code === 'INVALID_URL');
    assert.throws(() => buildRequest(spec({ method: 'POST', body: { mode: 'raw', text: 'x'.repeat(2 * MB + 1) } })), (e: unknown) => e instanceof ApiClientError && e.code === 'BODY_TOO_LARGE' && e.status === 400);
    assert.throws(() => parseRequestSpec({ method: 'BREW', url: 'http://localhost/' }), (e: unknown) => e instanceof ApiClientError && e.code === 'INVALID_REQUEST');
    assert.throws(() => parseRequestSpec({ url: 'http://localhost/', headers: 'nope' }), /headers must be a list/);
  });

  test('reading a body: text, binary, decoded, cut', () => {
    assert.equal(captureBody(Buffer.from('{"a":1}'), 7, 'application/json').kind, 'text');
    assert.equal(captureBody(Buffer.from([0, 1, 2]), 3, null).kind, 'base64');
    assert.equal(captureBody(Buffer.from('plain'), 5, null).kind, 'text', 'no content type and no NUL reads as text');
    assert.equal(captureBody(Buffer.from('plain'), 5, 'image/png').kind, 'base64', 'a binary content type is kept as bytes even when it reads as text');
    const gz = captureBody(zlib.gzipSync('hello'), 25, 'text/plain', 'gzip');
    assert.deepEqual([gz.kind, gz.text, gz.encoding], ['text', 'hello', 'gzip']);
    const cut = captureBody(Buffer.alloc(2 * MB, 0x61), 3 * MB, 'text/plain');
    assert.equal(cut.truncated, true);
    assert.match(cut.note ?? '', /cut at 2 MB; the whole body was 3145728 bytes/);
    assert.equal(captureBody(null, 0, null).kind, 'none');
  });
});

// ------------------------------------------------------------------ sending

describe('sending to a local target', () => {
  test('a GET answers with status, headers, body, timing and sizes', async () => {
    const r = await sendRequest(spec(), scope);
    assert.equal(r.status, 200);
    assert.equal(r.statusText, 'OK');
    assert.equal(JSON.parse(text(r)).ok, true);
    assert.ok(r.headers.some((h) => h.key.toLowerCase() === 'content-type' && h.value === 'application/json'));
    assert.ok(Number.isInteger(r.timing.totalMs) && r.timing.totalMs >= 0);
    assert.ok(Number.isInteger(r.timing.firstByteMs) && r.timing.firstByteMs <= r.timing.totalMs + 1);
    assert.ok(r.requestBytes > 50, String(r.requestBytes));
    assert.equal(r.body.bytes, Buffer.byteLength(JSON.stringify({ ok: true, items: [{ id: 7 }] })));
    assert.deepEqual(r.target, { kind: 'loopback' });
    assert.equal(r.finalUrl, `${origin}/json`);
    assert.deepEqual(r.redirects, []);
    assert.equal(r.sent.method, 'GET');
  });

  test('every method goes out; HEAD comes back without a body', async () => {
    for (const method of METHODS) {
      const r = await sendRequest(spec({ method, url: `${origin}/echo` }), scope);
      assert.equal(r.status, 200, method);
      if (method === 'HEAD') assert.equal(r.body.kind, 'none');
      else assert.equal(echoed(r).method, method);
    }
  });

  test('every body mode arrives as sent', async () => {
    const raw = await sendRequest(spec({ method: 'POST', url: `${origin}/echo`, body: { mode: 'raw', text: '{"hello":"world"}', language: 'json' } }), scope);
    assert.equal(echoed(raw).body, '{"hello":"world"}');
    assert.equal(echoed(raw).headers['content-type'], 'application/json; charset=utf-8');
    assert.equal(raw.sent.body.kind, 'text');

    const form = await sendRequest(spec({ method: 'POST', url: `${origin}/echo`, body: { mode: 'urlencoded', fields: [{ key: 'a', value: '1' }, { key: 'b', value: '2' }] } }), scope);
    assert.equal(echoed(form).body, 'a=1&b=2');

    const multi = await sendRequest(spec({ method: 'POST', url: `${origin}/echo`, body: { mode: 'formdata', fields: [{ key: 'n', value: 'v' }, { key: 'f', kind: 'file', value: Buffer.from('content').toString('base64'), fileName: 'f.txt' }] } }), scope);
    assert.match(echoed(multi).body, /name="f"; filename="f.txt"[\s\S]*content/);
    assert.match(echoed(multi).headers['content-type'], /^multipart\/form-data; boundary=----spectra/);

    const binary = await sendRequest(spec({ method: 'PUT', url: `${origin}/echo`, body: { mode: 'binary', base64: Buffer.from('bin').toString('base64'), contentType: 'application/x-thing' } }), scope);
    assert.equal(echoed(binary).body, 'bin');
    assert.equal(echoed(binary).headers['content-type'], 'application/x-thing');
  });

  test('a 3 MB answer is kept up to 2 MB and says it was cut', async () => {
    const r = await sendRequest(spec({ url: `${origin}/big` }), scope);
    assert.equal(r.status, 200);
    assert.equal(r.body.bytes, 3 * MB);
    assert.equal(r.body.truncated, true);
    assert.equal(text(r).length, 2 * MB);
    assert.match(r.body.note ?? '', /cut at 2 MB/);
  });

  test('a compressed answer is decoded; a binary one is kept as bytes; repeated headers are all kept', async () => {
    const gz = await sendRequest(spec({ url: `${origin}/gzip` }), scope);
    assert.equal(gz.body.encoding, 'gzip');
    assert.equal(text(gz), '{"zipped":true}');

    const bin = await sendRequest(spec({ url: `${origin}/binary` }), scope);
    assert.equal(bin.body.kind, 'base64');
    assert.deepEqual([...Buffer.from(bin.body.base64 ?? '', 'base64')], [0, 1, 2, 3, 0, 255]);

    const cookies = await sendRequest(spec({ url: `${origin}/set-cookie` }), scope);
    assert.deepEqual(
      cookies.headers.filter((h) => h.key.toLowerCase() === 'set-cookie').map((h) => h.value),
      ['sid=secret-cookie-value-123; HttpOnly', 'theme=dark']
    );
  });

  test('no answer in time is a timeout; a closed port is an error; both keep what was sent', async () => {
    await assert.rejects(sendRequest(spec({ url: `${origin}/slow` }), scope, { timeoutMs: 300 }), (e: unknown) => {
      assert.ok(e instanceof SendFailure);
      assert.equal(e.outcome, 'timeout');
      assert.match(e.message, /No answer within 300 ms/);
      assert.equal(e.partial.sent.url, `${origin}/slow`);
      assert.deepEqual(e.partial.target, { kind: 'loopback' });
      return true;
    });
    const closed = http.createServer();
    await new Promise<void>((resolve) => closed.listen(0, '127.0.0.1', () => resolve()));
    const closedPort = (closed.address() as AddressInfo).port;
    await new Promise<void>((resolve) => closed.close(() => resolve()));
    await assert.rejects(sendRequest(spec({ url: `http://127.0.0.1:${closedPort}/` }), scope), (e: unknown) => e instanceof SendFailure && e.outcome === 'error' && /ECONNREFUSED/.test(e.message));
  });

  test('redirects are left alone unless asked, then followed hop by hop and re-checked', async () => {
    const left = await sendRequest(spec({ url: `${origin}/redirect-local` }), scope);
    assert.equal(left.status, 302);
    assert.ok(left.headers.some((h) => h.key.toLowerCase() === 'location' && h.value === '/json'));
    assert.deepEqual(left.redirects, []);

    const followed = await sendRequest(spec({ url: `${origin}/redirect-local` }), scope, { followRedirects: true });
    assert.equal(followed.status, 200);
    assert.equal(JSON.parse(text(followed)).ok, true);
    assert.deepEqual(followed.redirects, [{ hop: 1, status: 302, from: `${origin}/redirect-local`, location: `${origin}/json` }]);
    assert.equal(followed.finalUrl, `${origin}/json`);

    const post = await sendRequest(spec({ method: 'POST', url: `${origin}/redirect-post`, body: { mode: 'raw', text: 'payload' } }), scope, { followRedirects: true });
    assert.equal(echoed(post).method, 'GET', 'a 303 turns the next hop into a GET');
    assert.equal(echoed(post).body, '');

    await assert.rejects(sendRequest(spec({ url: `${origin}/redirect-out` }), scope, { followRedirects: true }), (e: unknown) => {
      assert.ok(e instanceof SendFailure);
      assert.equal(e.outcome, 'refused');
      assert.equal(e.partial.hop, 1);
      assert.equal(e.partial.host, 'example.com');
      assert.equal(e.partial.redirects.length, 1);
      assert.match(e.message, /Redirect 1 points at example.com/);
      return true;
    });
  });

  test('a host nobody authorised is refused before anything is sent', async () => {
    await assert.rejects(sendRequest(spec({ url: 'https://example.com/anything' }), scope), (e: unknown) => {
      assert.ok(e instanceof SendFailure);
      assert.equal(e.outcome, 'refused');
      assert.equal(e.partial.hop, 0);
      assert.equal(e.partial.host, 'example.com');
      assert.equal(e.partial.target, undefined);
      assert.equal(e.partial.totalMs, 0);
      return true;
    });
  });

  test("the tenant's own hosts are allowed for it and refused without the entry; TRACE stays local", async () => {
    const tenantScope: TargetScope = { tenantHosts: [{ id: 'h1', host: 'api.lab.example', note: '', addedBy: 'u', addedAt: 'now' }, { id: 'h2', host: '*.wild.example', note: '', addedBy: 'u', addedAt: 'now' }], appRuns: [] };
    // The test target listens on 127.0.0.1, an internal address: a workspace-authorised name reaches it only through the test-only switch.
    await assert.rejects(sendRequest(spec({ url: `http://api.lab.example:${port}/json` }), tenantScope, {}, { lookup }), (e: unknown) => e instanceof SendFailure && e.outcome === 'refused' && e.partial.hop === 0 && e.partial.host === 'api.lab.example' && /^api\.lab\.example resolves to 127\.0\.0\.1, an internal address\./.test(e.message));
    const ok = await sendRequest(spec({ url: `http://api.lab.example:${port}/json` }), tenantScope, {}, { lookup, allowInternal: (address) => address === '127.0.0.1' });
    assert.equal(ok.status, 200);
    assert.deepEqual(ok.target, { kind: 'tenant_allowlist' });
    await assert.rejects(sendRequest(spec({ url: `http://api.lab.example:${port}/json` }), scope, {}, { lookup }), (e: unknown) => e instanceof SendFailure && e.outcome === 'refused' && e.partial.hop === 0);

    assert.equal(assertTargetAllowed('http://a.wild.example/', tenantScope).kind, 'tenant_allowlist');
    assert.throws(() => assertTargetAllowed('http://wild.example/', tenantScope), /^UnauthorizedTargetError: wild\.example is not a host this workspace may send to\. An owner or admin can authorise a host your organisation owns in the Targets panel\. Nothing was sent to it\.$/);
    assert.throws(() => assertTargetAllowed('http://notwild.example/', tenantScope));

    await assert.rejects(sendRequest(spec({ method: 'TRACE', url: `http://api.lab.example:${port}/echo` }), tenantScope, {}, { lookup }), (e: unknown) => e instanceof ApiClientError && e.code === 'METHOD_NOT_ALLOWED');
    const trace = await sendRequest(spec({ method: 'TRACE', url: `${origin}/echo` }), scope);
    assert.equal(echoed(trace).method, 'TRACE');
  });

  test('the gate knows every kind of permission and only http and https', () => {
    const run = { id: 'run1', projectId: 'p', origin: 'http://127.0.0.1:65000', proxyOrigin: 'http://127.0.0.1:65001' };
    assert.deepEqual(assertTargetAllowed('http://127.0.0.1:65001/index.php', { tenantHosts: [], appRuns: [run] }), { url: new URL('http://127.0.0.1:65001/index.php'), kind: 'app_run', appRun: run });
    assert.equal(assertTargetAllowed('http://localhost:4000/health', scope).kind, 'loopback');
    assert.equal(assertTargetAllowed('http://[::1]:4000/health', scope).kind, 'loopback');
    const before = process.env.SPECTRA_AUTHORIZED_HOSTS;
    process.env.SPECTRA_AUTHORIZED_HOSTS = 'env.lab.example, *.staging.example';
    try {
      assert.equal(assertTargetAllowed('https://env.lab.example/', scope).kind, 'env_allowlist');
      assert.equal(assertTargetAllowed('https://a.staging.example/', scope).kind, 'env_allowlist');
    } finally {
      if (before === undefined) delete process.env.SPECTRA_AUTHORIZED_HOSTS;
      else process.env.SPECTRA_AUTHORIZED_HOSTS = before;
    }
    assert.throws(() => assertTargetAllowed('ftp://localhost/', scope), (e: unknown) => e instanceof ApiClientError && e.code === 'INVALID_URL');
    assert.throws(() => assertTargetAllowed('nope', scope), (e: unknown) => e instanceof ApiClientError && e.code === 'INVALID_URL');
  });

  test('a host entry is made canonical or refused with the reason', () => {
    assert.equal(normaliseHostEntry(' API.Lab.Example. '), 'api.lab.example');
    assert.equal(normaliseHostEntry('*.lab.example'), '*.lab.example');
    assert.equal(normaliseHostEntry('8.8.8.8'), '8.8.8.8', 'a public address written as four numbers is kept');
    const refusals: Array<[unknown, RegExp, string]> = [
      ['http://a.example', /without http/, 'INVALID_HOST'],
      ['a.example/path', /without a path/, 'INVALID_HOST'],
      ['a.example:8080', /without a port/, 'INVALID_HOST'],
      ['*', /bare wildcard/, 'INVALID_HOST'],
      ['*.com', /whole top-level domain/, 'INVALID_HOST'],
      ['bad host', /not a valid host name/, 'INVALID_HOST'],
      ['localhost', /always allowed/, 'HOST_ALWAYS_ALLOWED'],
      ['127.0.0.1', /always allowed/, 'HOST_ALWAYS_ALLOWED'],
      ['app.localhost', /always allowed/, 'HOST_ALWAYS_ALLOWED'],
      ['10.0.0.5', /internal or reserved address/, 'INTERNAL_ADDRESS'],
      ['2001:db8::1', /IPv6 addresses cannot be authorised/, 'INVALID_HOST'],
      ['*.github.io', /every name anyone registers under github\.io/, 'INVALID_HOST'],
      [42, /as text/, 'INVALID_HOST'],
    ];
    for (const [input, message, code] of refusals) {
      assert.throws(() => normaliseHostEntry(input), (e: unknown) => e instanceof ApiClientError && e.status === 400 && e.code === code && message.test(e.message), String(input));
    }
  });
});

// ------------------------------------------------------------------ variables and masking

describe('variables', () => {
  test('precedence: secrets, then the environment, then the collection, then the session', () => {
    const request = spec({
      url: '{{base}}/users/{{id}}?k={{apiKey}}',
      headers: [{ key: 'X-{{hdr}}', value: '{{apiKey}}' }, { key: 'Off', value: '{{nothing}}', enabled: false }],
      body: { mode: 'raw', text: '{"token":"{{apiKey}}","env":"{{onlyEnv}}","nested":"{{outer}}"}' },
      auth: { type: 'bearer', token: '{{apiKey}}' },
    });
    const layers = {
      secrets: { apiKey: 'from-secrets' },
      environment: [{ key: 'apiKey', value: '', secret: true }, { key: 'base', value: 'http://localhost:1' }, { key: 'onlyEnv', value: 'E' }, { key: 'outer', value: 'has {{inner}}' }, { key: 'inner', value: 'depth' }, { key: 'base', value: 'ignored duplicate' }],
      collection: [{ key: 'base', value: 'http://collection' }, { key: 'id', value: '42' }, { key: 'hdr', value: 'Trace' }],
      session: { id: '7', appUrl: 'http://127.0.0.1:9' },
    };
    const r = resolveRequest(request, layers);
    assert.equal(r.request.url, 'http://localhost:1/users/42?k=from-secrets');
    assert.deepEqual(r.request.headers[0], { key: 'X-Trace', value: 'from-secrets' });
    assert.deepEqual(r.request.headers[1], { key: 'Off', value: '{{nothing}}', enabled: false }, 'a row switched off is left alone');
    assert.equal(r.request.body.mode === 'raw' && r.request.body.text, '{"token":"from-secrets","env":"E","nested":"has depth"}');
    assert.equal(r.request.auth.type === 'bearer' && r.request.auth.token, 'from-secrets');
    assert.deepEqual(r.unresolved, []);
    assert.deepEqual(r.secretValues, ['from-secrets']);
  });

  test('a secret the browser did not send is unresolved, never filled from below and never sent literally', () => {
    const r = resolveRequest(spec({ url: 'http://localhost/?k={{apiKey}}&m={{missing}}' }), { environment: [{ key: 'apiKey', value: '', secret: true }], collection: [{ key: 'apiKey', value: 'leak' }] });
    assert.deepEqual(r.unresolved, ['apiKey', 'missing']);
    assert.equal(r.request.url, 'http://localhost/?k={{apiKey}}&m={{missing}}');
    assert.deepEqual(placeholdersIn('{{a}} and {{ b }} and {{a}} but not {{1bad}}'), ['a', 'b']);
  });
});

describe('what history keeps', () => {
  test('credential headers, address credentials and secret values are masked; bodies are kept', () => {
    const result: SendResult = {
      status: 200,
      statusText: 'OK',
      headers: [{ key: 'Set-Cookie', value: 'sid=abc; HttpOnly' }, { key: 'X-Debug-Token', value: JWT }, { key: 'Content-Type', value: 'application/json' }],
      body: { kind: 'text', text: `{"token":"${JWT}","echo":"s3cret-value-xyz","enc":"s3cret-value-xyz"}`, bytes: 10, truncated: false, contentType: 'application/json' },
      timing: { totalMs: 5, firstByteMs: 2 },
      requestBytes: 100,
      redirects: [{ hop: 1, status: 302, from: 'http://localhost/a?k=s3cret-value-xyz', location: 'http://localhost/b' }],
      target: { kind: 'loopback' },
      finalUrl: 'http://localhost/b?k=s3cret-value-xyz',
      sent: {
        method: 'POST',
        url: 'http://user:pw@localhost/a?k=s3cret-value-xyz&enc=s3cret-value-xyz',
        headers: [{ key: 'authorization', value: 'Bearer live-token-abcdefghijklmnop' }, { key: 'cookie', value: 'sid=1' }, { key: 'x-api-key', value: 'k' }, { key: 'x-custom', value: 'carries Bearer abcdefghijklmnopqrstuvwxyz' }, { key: 'content-type', value: 'application/json' }],
        body: { kind: 'text', text: '{"k":"s3cret-value-xyz"}', bytes: 24, truncated: false, contentType: 'application/json' },
      },
    };
    const masked = maskRun({ projectId: 'p', targetKind: 'loopback', outcome: 'ok', sent: result.sent, result, secretValues: ['s3cret-value-xyz', 'ab'], error: 'failed with s3cret-value-xyz' });
    const all = JSON.stringify(masked);
    assert.ok(!all.includes('s3cret-value-xyz'), all);
    assert.ok(!all.includes('live-token'), all);
    assert.ok(!all.includes('user:pw'), all);
    assert.equal(masked.url, `http://localhost/a?k=${MASKED}&enc=${MASKED}`);
    assert.deepEqual(
      masked.request.headers.map((h) => h.value),
      [MASKED, MASKED, MASKED, `carries Bearer ${MASKED}`, 'application/json']
    );
    assert.equal(masked.request.body.text, `{"k":"${MASKED}"}`);
    assert.equal(masked.response?.headers[0].value, MASKED, 'set-cookie');
    assert.equal(masked.response?.headers[1].value, MASKED, 'a JWT in any header is masked');
    assert.ok(masked.response?.body.text?.includes(JWT), 'a token in a body stays: it is what the person wants to read');
    assert.equal(masked.response?.redirects[0].from, `http://localhost/a?k=${MASKED}`);
    assert.equal(masked.error, `failed with ${MASKED}`);
    assert.ok(all.includes('"cookie"'), 'header names are kept');
  });
});

// ------------------------------------------------------------------ the routes

describe('the routes', () => {
  type Pg = typeof import('../src/db/pg');
  let pg: Pg;
  let app: FastifyInstance;
  let tenant: TestTenant;
  let other: TestTenant;
  let token = '';
  let otherToken = '';
  let viewerToken = '';
  let projectId = '';
  const auth = (t: string) => ({ authorization: `Bearer ${t}` });
  const inTenant = <T>(fn: () => Promise<T>, who: TestTenant = tenant): Promise<T> => pg.withTenant(who.tenantId, who.userId, fn);

  before(async () => {
    await prepareDatabase();
    pg = await import('../src/db/pg');
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('apic');
    other = await createTenant('apic-other');
    for (const [t, set] of [[tenant, (v: string) => (token = v)], [other, (v: string) => (otherToken = v)]] as const) {
      const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
      assert.equal(res.statusCode, 200, res.body);
      set(JSON.parse(res.body).token);
    }
    const viewer = await app.inject({ method: 'POST', url: '/auth/tokens', headers: auth(token), payload: { name: 'read only', role: 'viewer' } });
    assert.equal(viewer.statusCode, 201, viewer.body);
    viewerToken = JSON.parse(viewer.body).token;
    projectId = `p-${tenant.slug}`;
    const now = new Date().toISOString();
    await inTenant(() =>
      pg.exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
         VALUES ($1, $2, 'lab', 'github', 'git_pr', 'node', 'react', 'main', $3, $3)`,
        [projectId, tenant.tenantId, now]
      )
    );
  });

  after(async () => {
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (other) await dropTenant(other.tenantId);
    await closeDatabase();
  });

  test('targets: this computer is always listed; an owner authorises a host, a viewer cannot, another tenant never sees it', async () => {
    const list = await app.inject({ method: 'GET', url: '/api-client/targets', headers: auth(token) });
    assert.equal(list.statusCode, 200, list.body);
    const targets = JSON.parse(list.body);
    assert.ok(targets.loopback.includes('localhost') && targets.loopback.includes('127.0.0.1'));
    assert.equal(targets.canAuthorize, true);
    assert.equal(targets.apiHost, undefined, "the server's machine name is not shown to a workspace");
    assert.deepEqual(targets.tenantHosts, []);

    const unconfirmed = await app.inject({ method: 'POST', url: '/api-client/targets', headers: auth(token), payload: { host: 'api.lab.example' } });
    assert.equal(unconfirmed.statusCode, 400);
    assert.equal(JSON.parse(unconfirmed.body).code, 'CONFIRMATION_REQUIRED');

    const forbidden = await app.inject({ method: 'POST', url: '/api-client/targets', headers: auth(viewerToken), payload: { host: 'api.lab.example', confirmOwnership: true } });
    assert.equal(forbidden.statusCode, 403);

    const created = await app.inject({ method: 'POST', url: '/api-client/targets', headers: auth(token), payload: { host: 'API.Lab.Example', note: 'staging', confirmOwnership: true } });
    assert.equal(created.statusCode, 201, created.body);
    const host = JSON.parse(created.body).host;
    assert.equal(host.host, 'api.lab.example');
    assert.equal(host.note, 'staging');

    const duplicate = await app.inject({ method: 'POST', url: '/api-client/targets', headers: auth(token), payload: { host: 'api.lab.example', confirmOwnership: true } });
    assert.equal(duplicate.statusCode, 409);

    const mine = JSON.parse((await app.inject({ method: 'GET', url: '/api-client/targets', headers: auth(token) })).body);
    assert.deepEqual(mine.tenantHosts.map((h: { host: string }) => h.host), ['api.lab.example']);
    const theirs = JSON.parse((await app.inject({ method: 'GET', url: '/api-client/targets', headers: auth(otherToken) })).body);
    assert.deepEqual(theirs.tenantHosts, []);

    const otherDelete = await app.inject({ method: 'DELETE', url: `/api-client/targets/${host.id}`, headers: auth(otherToken) });
    assert.equal(otherDelete.statusCode, 404);
    const malformed = await app.inject({ method: 'DELETE', url: '/api-client/targets/x', headers: auth(token) });
    assert.equal(malformed.statusCode, 404);
    const removed = await app.inject({ method: 'DELETE', url: `/api-client/targets/${host.id}`, headers: auth(token) });
    assert.equal(removed.statusCode, 200, removed.body);

    const audit = await inTenant(() => pg.q<{ action: string; details: { host: string } }>(`SELECT action, details FROM audit_log WHERE tenant_id = $1 AND action LIKE 'target.%' ORDER BY id`, [tenant.tenantId]));
    assert.deepEqual(audit.map((a) => [a.action, a.details.host]), [['target.host_authorized', 'api.lab.example'], ['target.host_revoked', 'api.lab.example']]);
  });

  test('a send answers in full, lands in history, and is traffic of SPECTRA\'s own', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api-client/send',
      headers: auth(token),
      payload: { projectId, request: { method: 'GET', url: `${origin}/json` }, checks: [{ id: 'shape', expect: { status: 200, jsonEquals: [{ path: 'items[0].id', value: 7 }] } }] },
    });
    assert.equal(res.statusCode, 200, res.body);
    const body = JSON.parse(res.body);
    assert.equal(body.response.status, 200);
    assert.ok(body.response.body.text.includes('"ok":true'));
    assert.equal(typeof body.response.timing.totalMs, 'number');
    assert.equal(body.run.outcome, 'ok');
    assert.equal(body.run.targetKind, 'loopback');
    assert.equal(body.run.statusCode, 200);
    assert.equal(body.run.checksPassed, 1);
    assert.equal(body.checks[0].status, 'passed');
    assert.ok(body.run.trafficEventId, 'the send was recorded as traffic');
    assert.equal(body.run.request, undefined, 'the run in the answer is a summary');

    const list = await app.inject({ method: 'GET', url: `/api-client/history?projectId=${projectId}`, headers: auth(token) });
    assert.equal(list.statusCode, 200, list.body);
    const runs = JSON.parse(list.body).runs;
    assert.equal(runs[0].id, body.run.id);
    assert.equal(runs[0].request, undefined);

    const one = await app.inject({ method: 'GET', url: `/api-client/history/${body.run.id}`, headers: auth(token) });
    assert.equal(one.statusCode, 200, one.body);
    const run = JSON.parse(one.body).run;
    assert.ok(run.response.body.text.includes('"ok":true'), 'history keeps the body');
    assert.equal(run.request.headers.find((h: { key: string }) => h.key === 'user-agent').value, 'SPECTRA-API-client/1');

    const foreign = await app.inject({ method: 'GET', url: `/api-client/history/${body.run.id}`, headers: auth(otherToken) });
    assert.equal(foreign.statusCode, 404);

    const event = await inTenant(() => pg.q1<{ source: string; test_traffic: number; request: Record<string, unknown>; response: Record<string, unknown> }>(`SELECT source, test_traffic, request, response FROM traffic_events WHERE tenant_id = $1 AND id = $2`, [tenant.tenantId, body.run.trafficEventId]));
    assert.ok(event, 'the traffic event exists');
    assert.equal(event!.source, 'probe');
    assert.equal(Number(event!.test_traffic), 1);
    assert.ok(!JSON.stringify(event!.response).includes('"ok":true'), 'the traffic store never holds the body');
    assert.equal(event!.request.testTraffic, true);

    const endpoint = await inTenant(() => pg.q1<{ hit_count: number; test_hit_count: number }>(`SELECT hit_count, test_hit_count FROM endpoints WHERE tenant_id = $1 AND project_id = $2 AND route_template = '/json'`, [tenant.tenantId, projectId]));
    assert.ok(endpoint, 'the endpoint is on the map');
    assert.equal(Number(endpoint!.hit_count), 0, 'a test send is not an outside hit');
    assert.equal(Number(endpoint!.test_hit_count), 1);

    const { getSseHub } = await import('../src/traffic/sseHub');
    const live = getSseHub().recent(tenant.tenantId, 50);
    assert.ok(live.some((e) => e.type === 'traffic' && e.summary.includes('GET /json') && e.summary.includes('(probe)')), JSON.stringify(live.map((e) => e.summary)));

    const summary = await app.inject({ method: 'GET', url: `/live/summary?projectId=${projectId}`, headers: auth(token) });
    assert.equal(JSON.parse(summary.body).testRequests, 1);
  });

  test('a host nobody authorised is refused with the allow-list, audited and kept as refused', async () => {
    const res = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, request: { method: 'GET', url: 'https://example.com/' } } });
    assert.equal(res.statusCode, 403, res.body);
    const body = JSON.parse(res.body);
    assert.equal(body.code, 'TARGET_NOT_AUTHORIZED');
    assert.equal(body.host, 'example.com');
    assert.ok(body.allowed.loopback.includes('localhost'));
    assert.equal(body.run.outcome, 'refused');
    assert.equal(body.run.targetKind, null);

    const run = JSON.parse((await app.inject({ method: 'GET', url: `/api-client/history/${body.run.id}`, headers: auth(token) })).body).run;
    assert.equal(run.outcome, 'refused');
    assert.equal(run.response, null);
    assert.equal(run.error, 'example.com is not a host this workspace may send to. An owner or admin can authorise a host your organisation owns in the Targets panel. Nothing was sent to it.');

    const audit = await inTenant(() => pg.q<{ details: { host: string; hop: number } }>(`SELECT details FROM audit_log WHERE tenant_id = $1 AND action = 'api_client.refused'`, [tenant.tenantId]));
    assert.equal(audit.length, 1);
    assert.equal(audit[0].details.host, 'example.com');
    assert.equal(audit[0].details.hop, 0);
  });

  test('secrets and credentials never reach the stored run; the live answer is whole', async () => {
    const secret = 's3cret-value-xyz';
    const res = await app.inject({
      method: 'POST',
      url: '/api-client/send',
      headers: auth(token),
      payload: {
        projectId,
        request: { method: 'POST', url: `${origin}/echo?key={{apiKey}}`, headers: [{ key: 'Authorization', value: 'Bearer live-token-abcdefghijklmnop' }], body: { mode: 'raw', text: '{"k":"{{apiKey}}"}', language: 'json' } },
        secrets: { apiKey: secret },
      },
    });
    assert.equal(res.statusCode, 200, res.body);
    const body = JSON.parse(res.body);
    assert.ok(body.response.body.text.includes(secret), 'the person sees the real answer');

    const stored = JSON.parse((await app.inject({ method: 'GET', url: `/api-client/history/${body.run.id}`, headers: auth(token) })).body).run;
    const all = JSON.stringify(stored);
    assert.ok(!all.includes(secret), all);
    assert.ok(!all.includes('live-token'), all);
    assert.ok(stored.url.includes(encodeURIComponent(MASKED)) || stored.url.includes(MASKED), stored.url);
    assert.equal(stored.request.headers.find((h: { key: string }) => h.key === 'authorization').value, MASKED);
    assert.equal(stored.request.body.text, `{"k":"${MASKED}"}`);

    const row = await inTenant(() => pg.q1<{ blob: string }>(`SELECT url || request::text || coalesce(response::text, '') AS blob FROM request_runs WHERE tenant_id = $1 AND id = $2`, [tenant.tenantId, body.run.id]));
    assert.ok(row && !row.blob.includes(secret) && !row.blob.includes('live-token'));
  });

  test('environments supply values; a secret without a value from the browser is unresolved', async () => {
    const environmentId = 'env-' + Math.random().toString(36).slice(2, 10) + 'xxxxxx';
    const now = new Date().toISOString();
    await inTenant(() =>
      pg.exec(
        `INSERT INTO request_environments (id, tenant_id, project_id, name, variables, created_by, created_at, updated_at) VALUES ($1,$2,$3,'local',$4::jsonb,$5,$6,$6)`,
        [environmentId, tenant.tenantId, projectId, JSON.stringify([{ key: 'base', value: origin, enabled: true }, { key: 'tok', value: '', secret: true, enabled: true }]), tenant.userId]
          .concat([now])
      )
    );
    const ok = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, environmentId, request: { method: 'GET', url: '{{base}}/json' } } });
    assert.equal(ok.statusCode, 200, ok.body);
    assert.equal(JSON.parse(ok.body).run.environmentId, environmentId);

    const missing = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, environmentId, request: { method: 'GET', url: '{{base}}/echo', headers: [{ key: 'X-Token', value: '{{tok}}' }] } } });
    assert.equal(missing.statusCode, 400, missing.body);
    assert.equal(JSON.parse(missing.body).code, 'UNRESOLVED_VARIABLES');
    assert.deepEqual(JSON.parse(missing.body).unresolved, ['tok']);

    const supplied = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, environmentId, secrets: { tok: 'abc' }, request: { method: 'GET', url: '{{base}}/echo', headers: [{ key: 'X-Token', value: '{{tok}}' }] } } });
    assert.equal(supplied.statusCode, 200, supplied.body);
    assert.equal(JSON.parse(JSON.parse(supplied.body).response.body.text).headers['x-token'], 'abc');

    const unknown = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, request: { method: 'GET', url: `${origin}/{{nowhere}}` } } });
    assert.equal(unknown.statusCode, 400);
    assert.deepEqual(JSON.parse(unknown.body).unresolved, ['nowhere']);
  });

  test('a 1.5 MB body goes through; a timeout answers 200 with the outcome in the run', async () => {
    const big = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, request: { method: 'POST', url: `${origin}/echo`, body: { mode: 'raw', text: 'x'.repeat(1.5 * MB) } } } });
    assert.equal(big.statusCode, 200, big.body.slice(0, 200));
    assert.ok(JSON.parse(big.body).run.requestBytes > 1.5 * MB);

    const slow = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, request: { method: 'GET', url: `${origin}/slow` }, options: { timeoutMs: 300 } } });
    assert.equal(slow.statusCode, 200, slow.body);
    const body = JSON.parse(slow.body);
    assert.equal(body.run.outcome, 'timeout');
    assert.equal(body.response, null);
    assert.match(body.run.error, /No answer within 300 ms/);
  });

  test('who may send: a viewer may not, another tenant finds no project, a bad request is told why', async () => {
    const viewer = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(viewerToken), payload: { projectId, request: { method: 'GET', url: `${origin}/json` } } });
    assert.equal(viewer.statusCode, 403);
    const foreign = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(otherToken), payload: { projectId, request: { method: 'GET', url: `${origin}/json` } } });
    assert.equal(foreign.statusCode, 404);
    const bad = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, request: { method: 'GET', url: `${origin}/json`, body: { mode: 'raw', text: 7 } } } });
    assert.equal(bad.statusCode, 400);
    assert.equal(JSON.parse(bad.body).code, 'INVALID_REQUEST');
    const noProject = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { request: { method: 'GET', url: `${origin}/json` } } });
    assert.equal(noProject.statusCode, 400);
    const viewerReads = await app.inject({ method: 'GET', url: `/api-client/history?projectId=${projectId}`, headers: auth(viewerToken) });
    assert.equal(viewerReads.statusCode, 200, 'a viewer may read history');
  });

  // Found by the Playwright QA pass of 8 October 2026: each of these answered 500.
  test('input the database cannot hold is refused with a reason, never a 500', async () => {
    const nulUrl = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, request: { method: 'GET', url: `${origin}/json?x=\u0000` } } });
    assert.equal(nulUrl.statusCode, 400, nulUrl.body);
    assert.match(JSON.parse(nulUrl.body).error, /NUL character/);
    const nulHeader = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, request: { method: 'GET', url: `${origin}/json`, headers: [{ key: 'X-A', value: 'a\u0000b' }] } } });
    assert.equal(nulHeader.statusCode, 400);
    const nulSecret = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, request: { method: 'GET', url: `${origin}/json?k={{s}}` }, secrets: { s: 'a\u0000' } } });
    assert.equal(nulSecret.statusCode, 400);

    // A raw body may carry a NUL: it goes out as sent and history keeps it as bytes.
    const nulBody = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, request: { method: 'POST', url: `${origin}/echo`, body: { mode: 'raw', text: 'a\u0000b' } } } });
    assert.equal(nulBody.statusCode, 200, nulBody.body);
    const stored = JSON.parse((await app.inject({ method: 'GET', url: `/api-client/history/${JSON.parse(nulBody.body).run.id}`, headers: auth(token) })).body).run;
    assert.equal(stored.request.body.kind, 'base64');
    assert.equal(Buffer.from(stored.request.body.base64, 'base64').toString('latin1'), 'a\u0000b');

    for (const url of ['/api-client/history?projectId=%00', '/api-client/collections?projectId=%00', '/api-client/environments?projectId=%00', '/api-client/app-runs/plan?projectId=..%2F..']) {
      const res = await app.inject({ method: 'GET', url, headers: auth(token) });
      assert.equal(res.statusCode, 404, `${url}: ${res.body}`);
    }
    const badProject = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId: 'x\u0000', request: { method: 'GET', url: `${origin}/json` } } });
    assert.equal(badProject.statusCode, 404);
  });

  test("a saved request that is not this project's is refused before sending; a link deleted mid-send leaves history whole", async () => {
    const foreign = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, savedRequestId: 'does-not-exist-123', request: { method: 'GET', url: `${origin}/json` } } });
    assert.equal(foreign.statusCode, 404, foreign.body);
    assert.equal(JSON.parse(foreign.body).code, 'SAVED_REQUEST_NOT_FOUND');

    // An environment deleted while the send waits for a slow answer: the answer arrives and history keeps it, unlinked.
    const environmentId = `env-mid-${Math.random().toString(36).slice(2, 10)}`;
    const now = new Date().toISOString();
    await inTenant(() =>
      pg.exec(`INSERT INTO request_environments (id, tenant_id, project_id, name, variables, created_by, created_at, updated_at) VALUES ($1,$2,$3,$4,'[]'::jsonb,$5,$6,$6)`, [environmentId, tenant.tenantId, projectId, environmentId, tenant.userId, now])
    );
    const sending = app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId, environmentId, request: { method: 'GET', url: `${origin}/slow` } } });
    await new Promise((r) => setTimeout(r, 400));
    await inTenant(() => pg.exec('DELETE FROM request_environments WHERE tenant_id = $1 AND id = $2', [tenant.tenantId, environmentId]));
    const res = await sending;
    assert.equal(res.statusCode, 200, res.body);
    const body = JSON.parse(res.body);
    assert.equal(body.response.status, 200);
    assert.equal(body.run.environmentId, null, 'the vanished environment is not linked');
    assert.equal(body.historyError, undefined);
  });

  test('positions and names the columns cannot hold are refused, not a 500', async () => {
    const collection = JSON.parse((await app.inject({ method: 'POST', url: '/api-client/collections', headers: auth(token), payload: { projectId, name: 'Bounds' } })).body).collection;
    for (const [url, payload] of [
      [`/api-client/collections/${collection.id}/folders`, { name: 'f', position: 99999999999 }],
      [`/api-client/collections/${collection.id}/requests`, { name: 'r', method: 'GET', url: 'http://localhost/', position: 3000000000 }],
      [`/api-client/collections/${collection.id}/folders`, { name: 'bad\u0000name' }],
      ['/api-client/collections', { projectId, name: 'nul\u0000' }],
    ] as const) {
      const res = await app.inject({ method: 'POST', url, headers: auth(token), payload });
      assert.equal(res.statusCode, 400, `${url} ${JSON.stringify(payload)}: ${res.body}`);
    }
  });
});
