/**
 * Reading a tester's request from Burp, Postman or a browser, and taking the credentials out
 * (5 Oct 2026). Every value here is made up when the test runs.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { parseRequests, redactRequest, REDACTED, requestText, type ParsedRequest } from '../src/services/reports/requestParse';

const secret = () => `s${Math.random().toString(36).slice(2)}`;

function only(text: string): ParsedRequest {
  const result = parseRequests(text);
  assert.ok(!('error' in result), 'error' in result ? result.error : '');
  assert.equal(result.requests.length, 1);
  return result.requests[0];
}

describe('reading the request a tester sent', () => {
  test('a raw request copied from Burp', () => {
    const cookie = secret();
    const r = only(`TRACE / HTTP/1.1\r\nUser-Agent: PostmanRuntime/7.48.1\r\nAccept: */*\r\nHost: app.example.test\r\nCookie: session=${cookie}\r\nConnection: keep-alive\r\n\r\n`);
    assert.equal(r.method, 'TRACE');
    assert.equal(r.path, '/');
    assert.equal(r.host, 'app.example.test');
    assert.equal(r.url, 'https://app.example.test/');
    assert.equal(r.headers.find((h) => h.name === 'Cookie')?.value, `session=${cookie}`);
  });

  test('a request line naming a path with odd characters, as the error-handling probe does', () => {
    const r = only('GET /|~.aspx HTTP/1.1\nHost: app.example.test');
    assert.equal(r.path, '/|~.aspx');
  });

  test('a cURL command from Postman, with continuation lines and quoted values', () => {
    const token = secret();
    const r = only(`curl --location 'https://api.example.test/api/Readings/push?x=1' \\\n--header 'Content-Type: application/json' \\\n--header "Authorization: Bearer ${token}" \\\n--data '{"vendorId": 7, "accessCode": "${secret()}"}'`);
    assert.equal(r.method, 'POST', 'a body without -X means POST');
    assert.equal(r.path, '/api/Readings/push?x=1');
    assert.equal(r.host, 'api.example.test');
    assert.ok(r.body?.includes('vendorId'));
  });

  test('a HAR file saved from the browser, without HTTP/2 pseudo-headers', () => {
    const har = { log: { entries: [{ request: { method: 'GET', url: 'https://app.example.test/home?q=1', headers: [{ name: ':authority', value: 'app.example.test' }, { name: 'Accept', value: 'text/html' }] } }, { request: { method: 'OPTIONS', url: 'https://app.example.test/api', headers: [] } }] } };
    const result = parseRequests(JSON.stringify(har));
    assert.ok(!('error' in result));
    assert.equal(result.format, 'har');
    assert.deepEqual(result.requests.map((r) => `${r.method} ${r.path}`), ['GET /home?q=1', 'OPTIONS /api']);
    assert.deepEqual(result.requests[0].headers.map((h) => h.name), ['Accept']);
  });

  test('a Postman collection, folders included, disabled headers left out', () => {
    const collection = {
      info: { schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json' },
      item: [
        { request: { method: 'GET', url: { raw: '{{baseUrl}}/api/status' }, header: [{ key: 'X-Off', value: '1', disabled: true }] } },
        { item: [{ request: { method: 'POST', url: 'https://api.example.test/api/push', body: { mode: 'raw', raw: '{"a":1}' } } }] },
      ],
    };
    const result = parseRequests(JSON.stringify(collection));
    assert.ok(!('error' in result));
    assert.deepEqual(result.requests.map((r) => `${r.method} ${r.path}`), ['GET /api/status', 'POST /api/push']);
    assert.deepEqual(result.requests[0].headers, []);
  });

  test('text that is no request at all is refused with a reason', () => {
    for (const text of ['', 'hello there', '{"not": "a har"}', '{broken json']) {
      const result = parseRequests(text);
      assert.ok('error' in result, text);
    }
  });
});

describe('taking the credentials out before anything is stored', () => {
  test('cookies, authorization, Postman tokens and any header named like a secret', () => {
    const r = redactRequest(only(`GET / HTTP/1.1\nHost: app.example.test\nCookie: a=${secret()}\nAuthorization: Basic ${secret()}\nPostman-Token: ${secret()}\nX-Api-Key: ${secret()}\nX-Session-Id: ${secret()}\nAccept: */*`));
    for (const name of ['Cookie', 'Authorization', 'Postman-Token', 'X-Api-Key', 'X-Session-Id']) assert.equal(r.headers.find((h) => h.name === name)?.value, REDACTED, name);
    assert.equal(r.headers.find((h) => h.name === 'Accept')?.value, '*/*', 'ordinary headers are kept');
  });

  test('query parameters and body fields named like a secret, including nested JSON', () => {
    const pass = secret();
    const r = redactRequest(only(`curl 'https://app.example.test/login?user=ann&password=${pass}&page=2' --data '{"user":{"name":"ann","password":"${pass}"},"accessCode":"${secret()}","items":[1,2]}'`));
    assert.equal(r.path, `/login?user=ann&password=${REDACTED}&page=2`);
    assert.ok(!r.url?.includes(pass));
    const body = JSON.parse(r.body!);
    assert.equal(body.user.password, REDACTED);
    assert.equal(body.user.name, 'ann');
    assert.equal(body.accessCode, REDACTED);
    assert.deepEqual(body.items, [1, 2]);
  });

  test('a form body, and curl -u, lose their secrets too', () => {
    const pass = secret();
    const form = redactRequest(only(`curl https://app.example.test/login -d "user=ann&pwd=${pass}"`));
    assert.equal(form.body, `user=ann&pwd=${REDACTED}`);
    const basic = redactRequest(only(`curl -u ann:${pass} https://app.example.test/`));
    assert.ok(!JSON.stringify(basic).includes(pass));
  });

  test('the stored text never holds a value that was taken out', () => {
    const cookie = secret();
    const text = requestText(redactRequest(only(`GET /a?token=${cookie} HTTP/1.1\nHost: app.example.test\nCookie: s=${cookie}`)));
    assert.ok(!text.includes(cookie), text);
    assert.match(text, /^GET \/a\?token=<redacted> HTTP\/1\.1\nHost: app\.example\.test\nCookie: <redacted>$/);
  });
});
