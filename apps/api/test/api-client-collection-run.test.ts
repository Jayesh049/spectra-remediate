/**
 * Running a whole collection (7 October 2026): items go out in tree order, each kept in history and
 * judged by its checks; passing, failing and erroring items are told apart; stopping leaves the rest
 * skipped; the row matches the job and outlives the job's memory.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { collectionRunJobs, inheritedAuthFor, orderedRequests, type CollectionRunView } from '../src/services/apiClient/collectionRun';
import type { FolderRecord, SavedRequestRecord } from '../src/services/apiClient/collections';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

const folder = (id: string, parentId: string | null, position: number, auth: FolderRecord['auth'] = { type: 'inherit' }): FolderRecord => ({ id, collectionId: 'c', parentId, name: id, description: '', position, auth, createdAt: '', updatedAt: '' });
const request = (id: string, folderId: string | null, position: number): SavedRequestRecord => ({ id, collectionId: 'c', folderId, name: id, position, description: '', method: 'GET', url: 'http://x/', query: [], headers: [], body: { mode: 'none' }, auth: { type: 'inherit' }, checks: [], createdBy: '', createdAt: '', updatedAt: '' });

describe('the order and the inherited auth', () => {
  test('requests go out as the tree shows them, folders and requests interleaved by position', () => {
    const folders = [folder('A', null, 1), folder('B', null, 3), folder('A1', 'A', 0)];
    const requests = [request('root-first', null, 0), request('root-last', null, 2), request('a-req', 'A', 1), request('a1-req', 'A1', 0), request('b-req', 'B', 0)];
    const ordered = orderedRequests(folders, requests);
    assert.deepEqual(ordered.map((o) => [o.request.id, o.path]), [
      ['root-first', ''],
      ['a1-req', 'A / A1'],
      ['a-req', 'A'],
      ['root-last', ''],
      ['b-req', 'B'],
    ]);
  });

  test('the nearest folder that says wins, then the collection, and inherit at the top means none', () => {
    const chain = [folder('A', null, 0, { type: 'bearer', token: '{{a}}' }), folder('A1', 'A', 0)];
    assert.deepEqual(inheritedAuthFor(chain, { type: 'noauth' }), { type: 'bearer', token: '{{a}}' });
    assert.deepEqual(inheritedAuthFor([folder('A', null, 0)], { type: 'basic', username: 'u', password: '{{p}}' }), { type: 'basic', username: 'u', password: '{{p}}' });
    assert.deepEqual(inheritedAuthFor([], { type: 'inherit' }), { type: 'noauth' });
  });
});

describe('running a collection through the routes', () => {
  type Pg = typeof import('../src/db/pg');
  let pg: Pg;
  let app: FastifyInstance;
  let tenant: TestTenant;
  let other: TestTenant;
  let token = '';
  let otherToken = '';
  let viewerToken = '';
  let projectId = '';
  let server: http.Server;
  let origin = '';
  let closedPort = 0;
  const auth = (t: string) => ({ authorization: `Bearer ${t}` });
  const json = (res: { body: string }) => JSON.parse(res.body);
  const inTenant = <T>(fn: () => Promise<T>): Promise<T> => pg.withTenant(tenant.tenantId, tenant.userId, fn);

  async function waitForJob(id: string, who = token, timeoutMs = 20_000): Promise<CollectionRunView> {
    const started = Date.now();
    for (;;) {
      const res = await app.inject({ method: 'GET', url: `/api-client/collection-runs/${id}`, headers: auth(who) });
      assert.equal(res.statusCode, 200, res.body);
      const job = json(res).job as CollectionRunView;
      if (job.status !== 'running') return job;
      if (Date.now() - started > timeoutMs) throw new Error(`run ${id} still running after ${timeoutMs} ms: ${JSON.stringify(job.progress)}`);
      await new Promise((r) => setTimeout(r, 50));
    }
  }

  before(async () => {
    server = http.createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://target');
      if (url.pathname === '/json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, who: req.headers.authorization ?? null }));
      }
      if (url.pathname === '/slow') {
        setTimeout(() => {
          res.writeHead(200, { 'content-type': 'text/plain' });
          res.end('late');
        }, 700);
        return;
      }
      res.writeHead(404);
      res.end('nope');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const closed = http.createServer();
    await new Promise<void>((resolve) => closed.listen(0, '127.0.0.1', () => resolve()));
    closedPort = (closed.address() as AddressInfo).port;
    await new Promise<void>((resolve) => closed.close(() => resolve()));

    await prepareDatabase();
    pg = await import('../src/db/pg');
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('apirun');
    other = await createTenant('apirun-other');
    for (const [t, set] of [[tenant, (v: string) => (token = v)], [other, (v: string) => (otherToken = v)]] as const) {
      const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
      assert.equal(res.statusCode, 200, res.body);
      set(json(res).token);
    }
    viewerToken = json(await app.inject({ method: 'POST', url: '/auth/tokens', headers: auth(token), payload: { name: 'read only', role: 'viewer' } })).token;
    projectId = `p-${tenant.slug}`;
    const now = new Date().toISOString();
    await inTenant(() =>
      pg.exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
         VALUES ($1, $2, 'runs', 'github', 'git_pr', 'node', 'react', 'main', $3, $3)`,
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

  async function makeCollection(name: string, items: Array<{ name: string; url: string; checks?: unknown[]; folderId?: string | null }>, variables: Array<{ key: string; value: string }> = []): Promise<{ id: string; folderId: string }> {
    const created = await app.inject({ method: 'POST', url: '/api-client/collections', headers: auth(token), payload: { projectId, name, variables, auth: { type: 'bearer', token: '{{token}}' } } });
    assert.equal(created.statusCode, 201, created.body);
    const id = json(created).collection.id as string;
    const folder = json(await app.inject({ method: 'POST', url: `/api-client/collections/${id}/folders`, headers: auth(token), payload: { name: 'Group' } })).folder;
    for (const item of items) {
      const res = await app.inject({ method: 'POST', url: `/api-client/collections/${id}/requests`, headers: auth(token), payload: { name: item.name, method: 'GET', url: item.url, checks: item.checks ?? [], folderId: item.folderId === undefined ? null : item.folderId } });
      assert.equal(res.statusCode, 201, res.body);
    }
    return { id, folderId: folder.id };
  }

  test('a run tells passing, failing and erroring items apart, keeps every send, and its row matches the job', async () => {
    const { id } = await makeCollection(
      'Smoke',
      [
        { name: 'passes', url: '{{base}}/json', checks: [{ id: 'ok', expect: { status: 200, jsonEquals: [{ path: 'ok', value: true }] } }] },
        { name: 'fails', url: '{{base}}/json', checks: [{ id: 'strict', expect: { status: 201 } }] },
        { name: 'errors', url: `http://127.0.0.1:${closedPort}/` },
        { name: 'needs-a-value', url: '{{base}}/{{missing}}' },
      ],
      [{ key: 'base', value: origin }]
    );
    const started = await app.inject({ method: 'POST', url: `/api-client/collections/${id}/run`, headers: auth(token), payload: { secrets: { token: 'run-secret-token-value' } } });
    assert.equal(started.statusCode, 202, started.body);
    const job = json(started).job as CollectionRunView;
    assert.equal(job.status, 'running');
    assert.equal(job.progress?.total, 4);

    const done = await waitForJob(job.id);
    assert.equal(done.status, 'done', JSON.stringify(done));
    const result = done.result!;
    assert.deepEqual(result.totals, { items: 4, passed: 1, failed: 1, errors: 2, skipped: 0 });
    assert.deepEqual(result.items.map((i) => [i.name, i.status]), [['passes', 'passed'], ['fails', 'failed'], ['errors', 'error'], ['needs-a-value', 'error']]);
    assert.equal(result.items[0].statusCode, 200);
    assert.equal(result.items[0].checks[0].status, 'passed');
    assert.match(result.items[1].checks[0].detail, /answered 200, expected 201/);
    assert.match(result.items[2].error ?? '', /ECONNREFUSED/);
    assert.match(result.items[3].error ?? '', /No value for \{\{missing\}\}/);
    assert.ok(result.items[0].runId && result.items[1].runId && result.items[2].runId, 'every send that went out is in history');
    assert.equal(result.items[3].runId, null, 'a request that never went out has no history row');

    const history = json(await app.inject({ method: 'GET', url: `/api-client/history?projectId=${projectId}`, headers: auth(token) })).runs as Array<{ id: string; outcome: string; collectionId: string | null }>;
    assert.equal(history.filter((r) => r.collectionId === id).length, 3);
    const first = json(await app.inject({ method: 'GET', url: `/api-client/history/${result.items[0].runId}`, headers: auth(token) })).run;
    assert.equal(first.request.headers.find((h: { key: string }) => h.key === 'authorization').value, '<masked>', 'the inherited bearer token is masked in history');
    assert.ok(!JSON.stringify(first).includes('run-secret-token-value'));
    assert.ok(JSON.parse(first.response.body.text).who === '<masked>' || !JSON.stringify(first).includes('run-secret-token-value'), 'the echoed token is masked too');

    const row = await inTenant(() => pg.q1<{ status: string; totals: unknown; items: unknown[]; finished_at: string | null }>('SELECT status, totals, items, finished_at FROM collection_runs WHERE tenant_id = $1 AND id = $2', [tenant.tenantId, job.id]));
    assert.equal(row?.status, 'done');
    assert.deepEqual(row?.totals, result.totals);
    assert.equal(row?.items.length, 4);
    assert.ok(row?.finished_at);
    const linked = await inTenant(() => pg.q<{ n: string }>(`SELECT count(*)::text AS n FROM request_runs WHERE tenant_id = $1 AND collection_run_id = $2`, [tenant.tenantId, job.id]));
    assert.equal(Number(linked[0].n), 3);

    collectionRunJobs.forget(job.id);
    const fromRow = json(await app.inject({ method: 'GET', url: `/api-client/collection-runs/${job.id}`, headers: auth(token) })).job as CollectionRunView;
    assert.equal(fromRow.status, 'done');
    assert.deepEqual(fromRow.result?.totals, result.totals);
    assert.equal(fromRow.progress, null);

    const listed = json(await app.inject({ method: 'GET', url: `/api-client/collections/${id}/runs`, headers: auth(token) })).runs;
    assert.equal(listed[0].id, job.id);
    const audit = await inTenant(() => pg.q<{ details: { runId: string; status: string } }>(`SELECT details FROM audit_log WHERE tenant_id = $1 AND action = 'api_client.collection_run'`, [tenant.tenantId]));
    assert.ok(audit.some((a) => a.details.runId === job.id && a.details.status === 'done'));
  });

  test('stopping leaves the rest skipped; an empty collection, a viewer and another tenant are refused', async () => {
    const { id } = await makeCollection('Slow', [
      { name: 'slow', url: `${origin}/slow` },
      { name: 'after', url: `${origin}/json` },
      { name: 'last', url: `${origin}/json` },
    ]);
    const started = await app.inject({ method: 'POST', url: `/api-client/collections/${id}/run`, headers: auth(token), payload: { secrets: { token: 'stop-run-secret-token' } } });
    assert.equal(started.statusCode, 202, started.body);
    const job = json(started).job as CollectionRunView;
    const stopped = await app.inject({ method: 'POST', url: `/api-client/collection-runs/${job.id}/stop`, headers: auth(token) });
    assert.equal(stopped.statusCode, 200, stopped.body);
    const done = await waitForJob(job.id);
    assert.equal(done.status, 'done');
    assert.equal(done.result?.status, 'stopped');
    assert.deepEqual(done.result?.items.map((i) => i.status), ['passed', 'skipped', 'skipped']);
    assert.deepEqual(done.result?.totals, { items: 3, passed: 1, failed: 0, errors: 0, skipped: 2 });

    const empty = json(await app.inject({ method: 'POST', url: '/api-client/collections', headers: auth(token), payload: { projectId, name: 'Empty' } })).collection;
    const refused = await app.inject({ method: 'POST', url: `/api-client/collections/${empty.id}/run`, headers: auth(token), payload: {} });
    assert.equal(refused.statusCode, 400);
    assert.equal(json(refused).code, 'EMPTY_COLLECTION');

    assert.equal((await app.inject({ method: 'POST', url: `/api-client/collections/${id}/run`, headers: auth(viewerToken), payload: {} })).statusCode, 403);
    assert.equal((await app.inject({ method: 'POST', url: `/api-client/collections/${id}/run`, headers: auth(otherToken), payload: {} })).statusCode, 404);
    assert.equal((await app.inject({ method: 'GET', url: `/api-client/collection-runs/${job.id}`, headers: auth(otherToken) })).statusCode, 404);
    assert.equal((await app.inject({ method: 'GET', url: '/api-client/collection-runs/nope', headers: auth(token) })).statusCode, 404);
  });
});
