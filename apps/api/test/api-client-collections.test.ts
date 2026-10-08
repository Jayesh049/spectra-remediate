/**
 * Collections, folders, saved requests, environments, import and export (7 October 2026).
 *
 * The workspace keeps what a tester saves and never a credential: a literal token is refused on save
 * and turned into a secret variable on import. A Postman export comes in with its structure and goes
 * out again the same. cURL and HAR come in through the report reader. Everything stays in its tenant.
 */
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { ApiClientError } from '../src/services/apiClient/errors';
import { readImport, variableNameFor, writePostmanCollection } from '../src/services/apiClient/postman';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

const RICH = readFileSync(path.join(__dirname, 'fixtures/apiClient/rich.postman_collection.json'), 'utf8');
const DEMO = readFileSync(path.resolve(__dirname, '../../../samples/newman/demo.postman_collection.json'), 'utf8');
const LITERALS = ['eyJhbGciOiJIUzI1NiJ9', 'live-key-123456', 'abc123def456', 'hunter2-literal', 'literal-token-0123456789abcdef'];

const CURL = `curl -X POST 'http://localhost:3000/login' -H 'Content-Type: application/json' -H 'Cookie: sid=abc123' --data-raw '{"user":"demo"}'`;
const HAR = JSON.stringify({
  log: {
    version: '1.2',
    entries: [
      { request: { method: 'GET', url: 'https://shop.example/api/items?x=1', headers: [{ name: ':authority', value: 'shop.example' }, { name: 'Authorization', value: 'Bearer har-token-abcdefghijkl' }, { name: 'Accept', value: '*/*' }] } },
      { request: { method: 'POST', url: 'https://shop.example/api/items', headers: [{ name: 'Content-Type', value: 'application/json' }], postData: { text: '{"a":1}' } } },
    ],
  },
});

describe('reading a Postman export', () => {
  test('the rich fixture: structure, order, disabled rows, bodies, auth, variables, scripts, and the credential rule', () => {
    const c = readImport(RICH);
    assert.equal(c.name, 'Rich shop API');
    assert.match(c.description, /Everything a Postman export can carry/);
    assert.deepEqual(c.auth, { type: 'bearer', token: '{{bearerToken}}' }, 'the literal collection token became a variable');
    assert.deepEqual(c.variables, [{ key: 'baseUrl', value: 'http://localhost:3000' }, { key: 'pageSize', value: '20' }], 'the secret variable left the collection');
    assert.deepEqual(c.secretVariables, ['apiKey', 'bearerToken', 'cookie', 'basicPassword', 'authorization']);
    assert.deepEqual(c.summary.credentialsReplaced, c.secretVariables);
    assert.equal(c.summary.scriptsIgnored, 2);
    assert.equal(c.summary.requests, 7);
    assert.equal(c.summary.folders, 3);
    assert.equal(c.summary.variables, 2);
    assert.ok(c.summary.warnings.some((w) => /avatar.png/.test(w)));
    assert.ok(c.summary.warnings.some((w) => /localhost:3000\/legacy had no scheme/.test(w)));

    assert.deepEqual(c.requests.map((r) => [r.name, r.position]), [['Health', 0]]);
    assert.deepEqual(c.folders.map((f) => [f.name, f.position]), [['Catalogue', 1], ['Account', 2]], 'folders and requests share one order, as the export listed them');
    const catalogue = c.folders[0];
    assert.equal(catalogue.description, 'Public listing');
    assert.deepEqual(catalogue.requests.map((r) => r.name), ['List items']);
    assert.deepEqual(catalogue.folders.map((f) => f.name), ['Admin']);
    assert.deepEqual(catalogue.folders[0].requests.map((r) => r.name), ['Create item', 'Delete item']);

    const list = catalogue.requests[0].request;
    assert.equal(list.url, '{{baseUrl}}/api/items', 'the query left the address when rows were given');
    assert.deepEqual(list.query, [{ key: 'page', value: '1' }, { key: 'size', value: '{{pageSize}}' }, { key: 'verbose', value: 'true', enabled: false }]);
    assert.deepEqual(list.headers, [{ key: 'Accept', value: 'application/json' }, { key: 'X-Debug', value: '1', enabled: false }]);
    assert.deepEqual(list.auth, { type: 'inherit' });

    const create = catalogue.folders[0].requests[0].request;
    assert.deepEqual(create.auth, { type: 'apikey', key: 'X-API-Key', value: '{{apiKey}}', in: 'header' }, 'a templated value is left alone');
    assert.deepEqual(create.body, { mode: 'raw', text: '{"name":"Lamp","price":12.5}', language: 'json' });
    const del = catalogue.folders[0].requests[1].request;
    assert.deepEqual(del.headers, [{ key: 'Cookie', value: '{{cookie}}' }]);

    const account = c.folders[1];
    const [signIn, upload, legacy] = account.requests.map((r) => r.request);
    assert.deepEqual(signIn.auth, { type: 'noauth' });
    assert.deepEqual(signIn.body, { mode: 'urlencoded', fields: [{ key: 'user', value: 'demo' }, { key: 'password', value: 'demo-pass' }, { key: 'remember', value: '1', enabled: false }] }, 'a form body is the request, not a stored credential');
    assert.deepEqual(upload.auth, { type: 'basic', username: 'demo', password: '{{basicPassword}}' });
    assert.deepEqual(upload.body, { mode: 'formdata', fields: [{ key: 'caption', value: 'me' }, { key: 'file', value: '', kind: 'file', fileName: 'avatar.png' }] });
    assert.deepEqual(legacy.headers, [{ key: 'Authorization', value: '{{authorization}}' }]);
    assert.equal(legacy.url, 'http://localhost:3000/legacy');

    const everything = JSON.stringify(c);
    for (const literal of LITERALS) assert.ok(!everything.includes(literal), `${literal} must not survive the import`);
  });

  test('cURL, HAR and raw HTTP come in through the report reader; garbage is refused', () => {
    const curl = readImport(CURL);
    assert.equal(curl.summary.format, 'curl');
    assert.equal(curl.name, 'cURL import');
    assert.equal(curl.requests.length, 1);
    const r = curl.requests[0].request;
    assert.equal(r.method, 'POST');
    assert.equal(r.url, 'http://localhost:3000/login');
    assert.deepEqual(r.headers, [{ key: 'Content-Type', value: 'application/json' }, { key: 'Cookie', value: '{{cookie}}' }]);
    assert.deepEqual(r.body, { mode: 'raw', text: '{"user":"demo"}', language: 'json' });
    assert.deepEqual(curl.secretVariables, ['cookie']);

    const har = readImport(HAR, { name: 'Browser session' });
    assert.equal(har.summary.format, 'har');
    assert.equal(har.name, 'Browser session');
    assert.deepEqual(har.requests.map((x) => x.name), ['GET /api/items', 'POST /api/items']);
    assert.deepEqual(har.requests[0].request.headers, [{ key: 'Authorization', value: '{{authorization}}' }, { key: 'Accept', value: '*/*' }], 'pseudo headers are dropped, credentials become variables');
    assert.equal(har.requests[0].request.url, 'https://shop.example/api/items?x=1');
    assert.deepEqual(har.requests[1].request.body, { mode: 'raw', text: '{"a":1}', language: 'json' });

    const raw = readImport('GET /health HTTP/1.1\nHost: localhost:4000\nAccept: application/json\n');
    assert.equal(raw.summary.format, 'raw');
    assert.equal(raw.requests[0].request.url, 'http://localhost:4000/health', 'a raw request to this computer is taken as plain http');
    assert.deepEqual(raw.summary.warnings, ['GET /health: a raw request does not say http or https; http was assumed for this computer']);
    const rawPublic = readImport('GET /health HTTP/1.1\nHost: api.example.com\n');
    assert.equal(rawPublic.requests[0].request.url, 'https://api.example.com/health', 'any other host is taken as https');
    assert.deepEqual(rawPublic.summary.warnings, ['GET /health: a raw request does not say http or https; https was assumed']);
    // A raw request whose target is a full address keeps the scheme it names, with no guess to warn about.
    for (const [text, url] of [
      ['GET https://localhost/x HTTP/1.1\n', 'https://localhost/x'],
      ['GET http://localhost:3000/abs HTTP/1.1\n', 'http://localhost:3000/abs'],
      ['GET http://api.example.com/abs HTTP/1.1\n', 'http://api.example.com/abs'],
    ]) {
      const absolute = readImport(text);
      assert.equal(absolute.requests[0].request.url, url, text);
      assert.deepEqual(absolute.summary.warnings, [], text);
    }

    for (const [text, expected] of [
      ['', /nothing to import/],
      ['{ not json', /cannot be read as JSON/],
      ['{"hello":"world"}', /not a Postman collection, a Postman environment or a HAR file/],
      ['hello world', /first line is not a request line/],
    ] as const) {
      assert.throws(() => readImport(text), (e: unknown) => e instanceof ApiClientError && e.status === 400 && e.code === 'INVALID_IMPORT' && expected.test(e.message), text);
    }
    assert.equal(variableNameFor('X-API-Key'), 'xApiKey');
    assert.equal(variableNameFor('Cookie'), 'cookie');
  });

  test('writing then reading gives the same collection back', () => {
    const first = readImport(RICH);
    const folders: Array<{ id: string; parentId: string | null; name: string; description: string; position: number; auth: typeof first.auth }> = [];
    const requests: Array<{ id: string; folderId: string | null; name: string; description: string; position: number } & typeof first.requests[number]['request']> = [];
    const walk = (parentId: string | null, f: typeof first.folders, r: typeof first.requests) => {
      for (const folder of f) {
        const id = `f${folders.length + 1}`;
        folders.push({ id, parentId, name: folder.name, description: folder.description, position: folder.position, auth: folder.auth });
        walk(id, folder.folders, folder.requests);
      }
      for (const request of r) requests.push({ id: `r${requests.length + 1}`, folderId: parentId, name: request.name, description: request.description, position: request.position, ...request.request });
    };
    walk(null, first.folders, first.requests);
    const exported = writePostmanCollection({ id: 'c1', name: first.name, description: first.description, variables: first.variables, auth: first.auth }, folders, requests);
    const again = readImport(JSON.stringify(exported));
    const shape = (c: typeof first) => ({ name: c.name, description: c.description, variables: c.variables, auth: c.auth, folders: c.folders, requests: c.requests });
    assert.deepEqual(shape(again), shape(first));
    assert.deepEqual(again.secretVariables, [], 'the export carries variables, never the credentials');
  });
});

describe('the workspace routes', () => {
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
  const json = (res: { body: string }) => JSON.parse(res.body);

  before(async () => {
    await prepareDatabase();
    pg = await import('../src/db/pg');
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('apicol');
    other = await createTenant('apicol-other');
    for (const [t, set] of [[tenant, (v: string) => (token = v)], [other, (v: string) => (otherToken = v)]] as const) {
      const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
      assert.equal(res.statusCode, 200, res.body);
      set(json(res).token);
    }
    const viewer = await app.inject({ method: 'POST', url: '/auth/tokens', headers: auth(token), payload: { name: 'read only', role: 'viewer' } });
    viewerToken = json(viewer).token;
    projectId = `p-${tenant.slug}`;
    const now = new Date().toISOString();
    await inTenant(() =>
      pg.exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
         VALUES ($1, $2, 'shop', 'github', 'git_pr', 'node', 'react', 'main', $3, $3)`,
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

  test('a collection with folders and saved requests, never a credential', async () => {
    const created = await app.inject({ method: 'POST', url: '/api-client/collections', headers: auth(token), payload: { projectId, name: 'Shop', variables: [{ key: 'baseUrl', value: 'http://localhost:3000' }], auth: { type: 'bearer', token: '{{token}}' } } });
    assert.equal(created.statusCode, 201, created.body);
    const collection = json(created).collection;
    assert.equal(collection.name, 'Shop');
    assert.deepEqual(collection.auth, { type: 'bearer', token: '{{token}}' });
    assert.equal(collection.sourceFormat, 'manual');

    const literalToken = await app.inject({ method: 'POST', url: '/api-client/collections', headers: auth(token), payload: { projectId, name: 'Bad', auth: { type: 'bearer', token: 'abcdefghijklmnop' } } });
    assert.equal(literalToken.statusCode, 400);
    assert.match(json(literalToken).error, /bearer token is written out/);
    const literalVariable = await app.inject({ method: 'POST', url: '/api-client/collections', headers: auth(token), payload: { projectId, name: 'Bad', variables: [{ key: 'auth', value: 'Bearer abcdefghij123456' }] } });
    assert.equal(literalVariable.statusCode, 400);
    assert.equal(json(literalVariable).code, 'INVALID_COLLECTION');
    assert.equal((await app.inject({ method: 'POST', url: '/api-client/collections', headers: auth(token), payload: { projectId } })).statusCode, 400);
    assert.equal((await app.inject({ method: 'POST', url: '/api-client/collections', headers: auth(otherToken), payload: { projectId, name: 'Theirs' } })).statusCode, 404);
    assert.equal((await app.inject({ method: 'POST', url: '/api-client/collections', headers: auth(viewerToken), payload: { projectId, name: 'Nope' } })).statusCode, 403);

    const users = json(await app.inject({ method: 'POST', url: `/api-client/collections/${collection.id}/folders`, headers: auth(token), payload: { name: 'Users' } })).folder;
    assert.equal(users.position, 0);
    const admin = json(await app.inject({ method: 'POST', url: `/api-client/collections/${collection.id}/folders`, headers: auth(token), payload: { name: 'Admin', parentId: users.id } })).folder;
    assert.equal(admin.parentId, users.id);
    const cycle = await app.inject({ method: 'PATCH', url: `/api-client/folders/${users.id}`, headers: auth(token), payload: { parentId: admin.id } });
    assert.equal(cycle.statusCode, 400);
    assert.match(json(cycle).error, /inside itself/);

    const saved = await app.inject({
      method: 'POST',
      url: `/api-client/collections/${collection.id}/requests`,
      headers: auth(token),
      payload: { name: 'List', folderId: users.id, method: 'GET', url: '{{baseUrl}}/users', query: [{ key: 'page', value: '1' }], headers: [{ key: 'Accept', value: 'application/json' }, { key: 'Cookie', value: '{{cookie}}' }], checks: [{ expect: { status: 200 } }] },
    });
    assert.equal(saved.statusCode, 201, saved.body);
    const request = json(saved).request;
    assert.equal(request.folderId, users.id);
    assert.deepEqual(request.checks, [{ id: 'check-1', title: '', expect: { status: [200] } }], 'an untitled check is stored without a title and named from its expectations when judged');

    const literalCookie = await app.inject({ method: 'POST', url: `/api-client/collections/${collection.id}/requests`, headers: auth(token), payload: { name: 'Bad', method: 'GET', url: 'http://localhost/', headers: [{ key: 'Cookie', value: 'sid=abc' }] } });
    assert.equal(literalCookie.statusCode, 400);
    assert.equal(json(literalCookie).code, 'INVALID_SAVED_REQUEST');
    assert.match(json(literalCookie).error, /Cookie header is written out/);
    const foreignFolder = await app.inject({ method: 'POST', url: `/api-client/collections/${collection.id}/requests`, headers: auth(token), payload: { name: 'Bad', method: 'GET', url: 'http://localhost/', folderId: 'not-in-this-collection' } });
    assert.equal(foreignFolder.statusCode, 400);

    const patched = await app.inject({ method: 'PATCH', url: `/api-client/requests/${request.id}`, headers: auth(token), payload: { name: 'List users', body: { mode: 'raw', text: '{}', language: 'json' } } });
    assert.equal(patched.statusCode, 200, patched.body);
    assert.equal(json(patched).request.method, 'GET', 'what was not sent is kept');
    assert.deepEqual(json(patched).request.body, { mode: 'raw', text: '{}', language: 'json' });

    const full = json(await app.inject({ method: 'GET', url: `/api-client/collections/${collection.id}`, headers: auth(token) }));
    assert.deepEqual(full.folders.map((f: { name: string }) => f.name).sort(), ['Admin', 'Users']);
    assert.deepEqual(full.requests.map((r: { name: string }) => r.name), ['List users']);
    const listed = json(await app.inject({ method: 'GET', url: `/api-client/collections?projectId=${projectId}`, headers: auth(token) })).collections;
    assert.deepEqual(listed.map((c: { name: string; requests: number; folders: number }) => [c.name, c.requests, c.folders]), [['Shop', 1, 2]]);

    assert.equal((await app.inject({ method: 'GET', url: `/api-client/collections/${collection.id}`, headers: auth(otherToken) })).statusCode, 404);
    assert.equal((await app.inject({ method: 'PATCH', url: `/api-client/collections/${collection.id}`, headers: auth(otherToken), payload: { name: 'Mine now' } })).statusCode, 404);
    assert.equal((await app.inject({ method: 'PATCH', url: `/api-client/requests/${request.id}`, headers: auth(viewerToken), payload: { name: 'x' } })).statusCode, 403);

    assert.equal((await app.inject({ method: 'DELETE', url: `/api-client/folders/${admin.id}`, headers: auth(token) })).statusCode, 200);
    const unconfirmed = await app.inject({ method: 'DELETE', url: `/api-client/collections/${collection.id}`, headers: auth(token), payload: {} });
    assert.equal(unconfirmed.statusCode, 400);
    assert.equal((await app.inject({ method: 'DELETE', url: `/api-client/collections/${collection.id}`, headers: auth(token), payload: { confirm: true } })).statusCode, 200);
    assert.equal((await app.inject({ method: 'GET', url: `/api-client/collections/${collection.id}`, headers: auth(token) })).statusCode, 404);
    const audit = await inTenant(() => pg.q<{ details: { requests: number; folders: number } }>(`SELECT details FROM audit_log WHERE tenant_id = $1 AND action = 'api_client.collection_deleted'`, [tenant.tenantId]));
    assert.equal(audit.length, 1);
    assert.deepEqual([audit[0].details.requests, audit[0].details.folders], [1, 1]);
  });

  test('environments keep a secret\'s name and never its value', async () => {
    const created = await app.inject({ method: 'POST', url: '/api-client/environments', headers: auth(token), payload: { projectId, name: 'local', variables: [{ key: 'baseUrl', value: 'http://localhost:3000' }, { key: 'token', value: 'should-not-be-stored', secret: true }] } });
    assert.equal(created.statusCode, 201, created.body);
    const environment = json(created).environment;
    assert.deepEqual(environment.variables, [{ key: 'baseUrl', value: 'http://localhost:3000' }, { key: 'token', value: '', secret: true }]);
    const row = await inTenant(() => pg.q1<{ text: string }>(`SELECT variables::text AS text FROM request_environments WHERE tenant_id = $1 AND id = $2`, [tenant.tenantId, environment.id]));
    assert.ok(row && !row.text.includes('should-not-be-stored'));

    assert.equal((await app.inject({ method: 'POST', url: '/api-client/environments', headers: auth(token), payload: { projectId, name: 'local', variables: [] } })).statusCode, 409);
    const credential = await app.inject({ method: 'POST', url: '/api-client/environments', headers: auth(token), payload: { projectId, name: 'bad', variables: [{ key: 'auth', value: 'Bearer abcdefghij123456' }] } });
    assert.equal(credential.statusCode, 400);
    assert.match(json(credential).error, /Mark it secret/);

    const renamed = await app.inject({ method: 'PATCH', url: `/api-client/environments/${environment.id}`, headers: auth(token), payload: { name: 'laptop' } });
    assert.equal(renamed.statusCode, 200, renamed.body);
    assert.equal(json(renamed).environment.variables.length, 2, 'variables are kept when not sent');
    const listed = json(await app.inject({ method: 'GET', url: `/api-client/environments?projectId=${projectId}`, headers: auth(token) })).environments;
    assert.deepEqual(listed.map((e: { name: string }) => e.name), ['laptop']);

    const exported = await app.inject({ method: 'GET', url: `/api-client/environments/${environment.id}/export`, headers: auth(token) });
    assert.equal(exported.statusCode, 200, exported.body);
    assert.match(exported.headers['content-disposition'] as string, /attachment; filename="laptop.postman_environment.json"/);
    const doc = json(exported);
    assert.equal(doc._postman_variable_scope, 'environment');
    assert.deepEqual(doc.values.map((v: { key: string; value: string; type: string }) => [v.key, v.value, v.type]), [['baseUrl', 'http://localhost:3000', 'default'], ['token', '', 'secret']]);

    assert.equal((await app.inject({ method: 'GET', url: `/api-client/environments/${environment.id}/export`, headers: auth(otherToken) })).statusCode, 404);
    assert.equal((await app.inject({ method: 'PATCH', url: `/api-client/environments/${environment.id}`, headers: auth(viewerToken), payload: { name: 'x' } })).statusCode, 403);
    assert.equal((await app.inject({ method: 'DELETE', url: `/api-client/environments/${environment.id}`, headers: auth(token) })).statusCode, 200);
    assert.equal((await app.inject({ method: 'GET', url: `/api-client/environments/${environment.id}/export`, headers: auth(token) })).statusCode, 404);
  });

  test('importing the sample collection, the rich fixture, a cURL command and a HAR file', async () => {
    const demo = await app.inject({ method: 'POST', url: '/api-client/collections/import', headers: auth(token), payload: { projectId, text: DEMO } });
    assert.equal(demo.statusCode, 201, demo.body);
    assert.deepEqual([json(demo).summary.format, json(demo).summary.requests, json(demo).summary.folders, json(demo).environment], ['postman', 3, 0, null]);
    assert.equal(json(demo).collection.name, 'AISecurity demo API smoke');
    const demoFull = json(await app.inject({ method: 'GET', url: `/api-client/collections/${json(demo).collection.id}`, headers: auth(token) }));
    assert.deepEqual(demoFull.requests.map((r: { name: string; url: string }) => [r.name, r.url]), [
      ['Health', '{{baseUrl}}/api/health'],
      ['List users (safe)', '{{baseUrl}}/api/users?name=alice'],
      ['NoSQLi probe (should not crash fixed app)', '{{baseUrl}}/api/users?name[$ne]=1'],
    ]);

    const rich = await app.inject({ method: 'POST', url: '/api-client/collections/import', headers: auth(token), payload: { projectId, text: RICH } });
    assert.equal(rich.statusCode, 201, rich.body);
    const result = json(rich);
    assert.equal(result.collection.sourceFormat, 'postman');
    assert.equal(result.summary.scriptsIgnored, 2);
    assert.deepEqual(result.summary.credentialsReplaced, ['apiKey', 'bearerToken', 'cookie', 'basicPassword', 'authorization']);
    assert.equal(result.environment.name, 'Rich shop API');
    assert.deepEqual(result.environment.variables.map((v: { key: string; value: string; secret: boolean }) => [v.key, v.value, v.secret]), [['apiKey', '', true], ['bearerToken', '', true], ['cookie', '', true], ['basicPassword', '', true], ['authorization', '', true]]);

    const full = json(await app.inject({ method: 'GET', url: `/api-client/collections/${result.collection.id}`, headers: auth(token) }));
    assert.equal(full.folders.length, 3);
    assert.equal(full.requests.length, 7);
    const byName = Object.fromEntries(full.requests.map((r: { name: string }) => [r.name, r]));
    const folderByName = Object.fromEntries(full.folders.map((f: { name: string }) => [f.name, f]));
    assert.equal(folderByName.Admin.parentId, folderByName.Catalogue.id);
    assert.equal(byName['Create item'].folderId, folderByName.Admin.id);
    assert.equal(byName.Health.folderId, null);
    assert.deepEqual(byName['Delete item'].headers, [{ key: 'Cookie', value: '{{cookie}}' }]);
    assert.deepEqual(full.requests.filter((r: { folderId: string | null }) => r.folderId === folderByName.Account.id).map((r: { name: string; position: number }) => [r.name, r.position]), [['Sign in', 0], ['Upload avatar', 1], ['Legacy token', 2]]);

    const stored = await inTenant(() =>
      pg.q1<{ blob: string }>(
        `SELECT (SELECT coalesce(string_agg(c::text, ' '), '') FROM request_collections c WHERE c.tenant_id = $1 AND c.id = $2)
             || (SELECT coalesce(string_agg(f::text, ' '), '') FROM request_folders f WHERE f.tenant_id = $1 AND f.collection_id = $2)
             || (SELECT coalesce(string_agg(r::text, ' '), '') FROM saved_requests r WHERE r.tenant_id = $1 AND r.collection_id = $2)
             || (SELECT coalesce(string_agg(e::text, ' '), '') FROM request_environments e WHERE e.tenant_id = $1 AND e.project_id = $3) AS blob`,
        [tenant.tenantId, result.collection.id, projectId]
      )
    );
    assert.ok(stored && stored.blob.length > 1000);
    for (const literal of LITERALS) assert.ok(!stored!.blob.includes(literal), `${literal} is in a stored row`);

    const again = await app.inject({ method: 'POST', url: '/api-client/collections/import', headers: auth(token), payload: { projectId, text: RICH } });
    assert.equal(again.statusCode, 201, again.body);
    assert.equal(json(again).environment.name, 'Rich shop API (2)', 'a second import does not collide with the first environment');

    const curl = await app.inject({ method: 'POST', url: '/api-client/collections/import', headers: auth(token), payload: { projectId, text: CURL, name: 'Login call' } });
    assert.equal(curl.statusCode, 201, curl.body);
    assert.deepEqual([json(curl).summary.format, json(curl).collection.name, json(curl).collection.sourceFormat, json(curl).environment.variables.map((v: { key: string }) => v.key)], ['curl', 'Login call', 'curl', ['cookie']]);

    const har = await app.inject({ method: 'POST', url: '/api-client/collections/import', headers: auth(token), payload: { projectId, text: HAR } });
    assert.equal(har.statusCode, 201, har.body);
    assert.deepEqual([json(har).summary.format, json(har).summary.requests, json(har).summary.credentialsReplaced], ['har', 2, ['authorization']]);

    const garbage = await app.inject({ method: 'POST', url: '/api-client/collections/import', headers: auth(token), payload: { projectId, text: 'not a request' } });
    assert.equal(garbage.statusCode, 400);
    assert.equal(json(garbage).code, 'INVALID_IMPORT');
    assert.equal((await app.inject({ method: 'POST', url: '/api-client/collections/import', headers: auth(viewerToken), payload: { projectId, text: DEMO } })).statusCode, 403);
    assert.equal((await app.inject({ method: 'POST', url: '/api-client/collections/import', headers: auth(otherToken), payload: { projectId, text: DEMO } })).statusCode, 404);
  });

  test('export is a v2.1 collection that imports back the same', async () => {
    const first = json(await app.inject({ method: 'POST', url: '/api-client/collections/import', headers: auth(token), payload: { projectId, text: RICH, name: 'Round trip' } }));
    const exported = await app.inject({ method: 'GET', url: `/api-client/collections/${first.collection.id}/export`, headers: auth(token) });
    assert.equal(exported.statusCode, 200, exported.body);
    assert.match(exported.headers['content-disposition'] as string, /attachment; filename="Round trip.postman_collection.json"/);
    const doc = json(exported);
    assert.equal(doc.info.schema, 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json');
    assert.equal(doc.info.name, 'Round trip');
    assert.deepEqual(doc.item.map((i: { name: string }) => i.name), ['Health', 'Catalogue', 'Account']);
    assert.deepEqual(doc.variable.map((v: { key: string }) => v.key), ['baseUrl', 'pageSize']);
    assert.ok(!JSON.stringify(doc).includes('live-key'));

    const second = json(await app.inject({ method: 'POST', url: '/api-client/collections/import', headers: auth(token), payload: { projectId, text: exported.body, name: 'Round trip 2' } }));
    assert.equal(second.environment, null, 'nothing left to replace');
    const shape = async (id: string) => {
      const full = json(await app.inject({ method: 'GET', url: `/api-client/collections/${id}`, headers: auth(token) }));
      type F = { id: string; parentId: string | null; name: string; description: string; position: number; auth: unknown };
      type R = { folderId: string | null; name: string; description: string; position: number; method: string; url: string; query: unknown; headers: unknown; body: unknown; auth: unknown; checks: unknown };
      const tree = (parentId: string | null): unknown[] => [
        ...(full.folders as F[]).filter((f) => f.parentId === parentId).sort((a, b) => a.position - b.position).map((f) => ({ folder: f.name, description: f.description, auth: f.auth, items: tree(f.id) })),
        ...(full.requests as R[]).filter((r) => r.folderId === parentId).sort((a, b) => a.position - b.position).map(({ name, description, method, url, query, headers, body, auth: a, checks }) => ({ name, description, method, url, query, headers, body, auth: a, checks })),
      ];
      return { description: full.collection.description, variables: full.collection.variables, auth: full.collection.auth, items: tree(null) };
    };
    assert.deepEqual(await shape(second.collection.id), await shape(first.collection.id));
    assert.equal((await app.inject({ method: 'GET', url: `/api-client/collections/${first.collection.id}/export`, headers: auth(otherToken) })).statusCode, 404);
  });
});
