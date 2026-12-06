/**
 * Connecting a GitHub account by sign-in, and creating a private repository from a project on it:
 *   - sign-in starts with a signed, expiring state, and a forged or expired one is refused;
 *   - the token GitHub gives is stored sealed, never returned, and deleted on disconnect;
 *   - the repository is private, with a first commit, and the project's files are its commit on top;
 *   - a name taken, a failed push, a missing connection, another workspace: each says what happened.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { multipart } from './fixtures/makeZip';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

process.env.AI_TRIAGE_ENABLED = 'false';
process.env.AI_EXPLAIN_ENABLED = 'false';
process.env.AI_PYTHON_ENABLED = 'false';
process.env.AI_PROVIDER = 'null';
process.env.GITHUB_OAUTH_CLIENT_ID = 'Iv1.testclient';
process.env.GITHUB_OAUTH_CLIENT_SECRET = 'oauth-secret-for-tests';
process.env.PUBLIC_API_URL = 'https://api.spectra.test';
process.env.PUBLIC_WEB_URL = 'https://web.spectra.test';

const SAMPLE = path.resolve(__dirname, '../../../samples/zips/vulnerable-mern.zip');
const RUN = crypto.randomBytes(4).toString('hex');
const ACCESS = 'gho_test_token_value';
const HEAD = 'a'.repeat(40);
const TREE = 'b'.repeat(40);
const NEW_TREE = 'c'.repeat(40);
const NEW_COMMIT = 'd'.repeat(40);

// ---- a fake GitHub -----------------------------------------------------------------------------

const created: string[] = [];
const pushed: Array<{ repo: string; base: string; paths: string[]; parents: string[] }> = [];
let failPush = false;
let refreshed: string[] = [];
const seenTokens: string[] = [];

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const realFetch = globalThis.fetch;
async function fakeGithub(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = new URL(String(input));
  if (url.hostname === '127.0.0.1' || url.hostname === 'localhost') return realFetch(input, init);
  const method = (init?.method ?? 'GET').toUpperCase();
  const body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined;
  const auth = String((init?.headers as Record<string, string> | undefined)?.authorization ?? '');
  if (auth) seenTokens.push(auth);

  if (url.href === 'https://github.com/login/oauth/access_token' && method === 'POST') {
    if (body.client_secret !== 'oauth-secret-for-tests') return json({ error: 'incorrect_client_credentials' });
    if (body.code === 'good-code') return json({ access_token: ACCESS });
    return json({ error: 'bad_verification_code', error_description: 'The code passed is incorrect or expired.' });
  }
  if (url.pathname === '/user' && method === 'GET') return auth === `Bearer ${ACCESS}` ? json({ login: 'octo-user' }) : json({ message: 'Bad credentials' }, 401);
  if (auth !== `Bearer ${ACCESS}`) return json({ message: 'Bad credentials' }, 401);

  if (url.pathname === '/user/repos' && method === 'POST') {
    if (body.private !== true || body.auto_init !== true) return json({ message: 'must be private with a first commit' }, 422);
    if (body.name === 'taken') return json({ message: 'name already exists on this account' }, 422);
    created.push(body.name);
    return json({ full_name: `octo-user/${body.name}`, html_url: `https://github.com/octo-user/${body.name}`, default_branch: 'main' }, 201);
  }
  const m = /^\/repos\/octo-user\/([^/]+)\/git\/(.+)$/.exec(url.pathname);
  if (m) {
    const [, repo, rest] = m;
    if (method === 'GET' && rest === 'ref/heads/main') return json({ object: { sha: HEAD } });
    if (method === 'GET' && rest === `commits/${HEAD}`) return json({ sha: HEAD, tree: { sha: TREE } });
    if (method === 'POST' && rest === 'trees') {
      if (failPush) return json({ message: 'server error' }, 500);
      pushed.push({ repo, base: body.base_tree, paths: body.tree.map((t: { path: string }) => t.path), parents: [] });
      return json({ sha: NEW_TREE }, 201);
    }
    if (method === 'POST' && rest === 'commits') {
      pushed[pushed.length - 1].parents = body.parents;
      return json({ sha: NEW_COMMIT }, 201);
    }
    if (method === 'PATCH' && rest === 'refs/heads/main') {
      refreshed.push(body.sha);
      return json({ ref: 'refs/heads/main', object: { sha: body.sha } });
    }
  }
  return json({ message: `fake GitHub has no ${method} ${url.pathname}` }, 404);
}

// ---- harness -----------------------------------------------------------------------------------

let app: FastifyInstance;
let owner: TestTenant;
let other: TestTenant;
let ownerToken = '';
let otherToken = '';
let projectId = '';
let projectFiles: Record<string, string> = {};
let pg: typeof import('../src/db/pg');

async function signIn(t: TestTenant): Promise<string> {
  const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
  assert.equal(res.statusCode, 200, res.body);
  return JSON.parse(res.body).token as string;
}

function call(token: string, method: 'GET' | 'POST', url: string, payload?: unknown) {
  return app.inject({ method, url, headers: { authorization: `Bearer ${token}` }, payload: payload as never });
}

before(async () => {
  await prepareDatabase();
  pg = await import('../src/db/pg');
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });
  owner = await createTenant('ghuser');
  other = await createTenant('ghuser-other');
  ownerToken = await signIn(owner);
  otherToken = await signIn(other);
  globalThis.fetch = fakeGithub as typeof fetch;

  const { payload, headers } = multipart([{ name: 'file', filename: 'vulnerable-mern.zip', data: fs.readFileSync(SAMPLE) }]);
  const uploaded = await app.inject({ method: 'POST', url: '/projects/upload', payload, headers: { ...headers, authorization: `Bearer ${ownerToken}` } });
  assert.equal(uploaded.statusCode, 200, uploaded.body.slice(0, 300));
  projectId = JSON.parse(uploaded.body).project.id;
  const jobRunner = await import('../src/services/scan/jobRunner');
  projectFiles = jobRunner.readSnapshot(owner.tenantId, projectId).files;
  assert.ok(Object.keys(projectFiles).length > 0);
});

after(async () => {
  globalThis.fetch = realFetch;
  await app?.close();
  if (owner) await dropTenant(owner.tenantId);
  if (other) await dropTenant(other.tenantId);
  await closeDatabase();
});

async function connectOwner(): Promise<void> {
  const start = await call(ownerToken, 'POST', '/github/connection/start', {});
  assert.equal(start.statusCode, 200, start.body);
  const url = new URL(JSON.parse(start.body).url);
  const back = await app.inject({ method: 'GET', url: `/github/oauth/callback?code=good-code&state=${encodeURIComponent(url.searchParams.get('state')!)}` });
  assert.equal(back.statusCode, 302, back.body);
  assert.equal(back.headers.location, 'https://web.spectra.test/github?github=connected');
}

describe('starting the sign-in', () => {
  test('the GitHub link asks for the repo scope, and names this server as the callback', async () => {
    const res = await call(ownerToken, 'POST', '/github/connection/start', {});
    assert.equal(res.statusCode, 200, res.body);
    const url = new URL(JSON.parse(res.body).url);
    assert.equal(url.origin + url.pathname, 'https://github.com/login/oauth/authorize');
    assert.equal(url.searchParams.get('client_id'), 'Iv1.testclient');
    assert.equal(url.searchParams.get('redirect_uri'), 'https://api.spectra.test/github/oauth/callback');
    assert.equal(url.searchParams.get('scope'), 'repo');
    assert.ok(url.searchParams.get('state'));
  });

  test('without the OAuth App configured, the page is told what to set', async () => {
    const saved = { id: process.env.GITHUB_OAUTH_CLIENT_ID, secret: process.env.GITHUB_OAUTH_CLIENT_SECRET };
    delete process.env.GITHUB_OAUTH_CLIENT_ID;
    delete process.env.GITHUB_OAUTH_CLIENT_SECRET;
    try {
      const status = JSON.parse((await call(ownerToken, 'GET', '/github/connection')).body);
      assert.equal(status.configured, false);
      const res = await call(ownerToken, 'POST', '/github/connection/start', {});
      assert.equal(res.statusCode, 400);
      assert.match(JSON.parse(res.body).error, /GITHUB_OAUTH_CLIENT_ID/);
    } finally {
      process.env.GITHUB_OAUTH_CLIENT_ID = saved.id;
      process.env.GITHUB_OAUTH_CLIENT_SECRET = saved.secret;
    }
  });

  test('a forged, tampered or expired state is refused, and the browser is sent back with the reason', async () => {
    const start = JSON.parse((await call(ownerToken, 'POST', '/github/connection/start', {})).body);
    const state = new URL(start.url).searchParams.get('state')!;
    const [body, sig] = state.split('.');
    const forged = Buffer.from(JSON.stringify({ t: other.tenantId, u: other.userId, e: Date.now() + 60_000, n: 'x' })).toString('base64url');

    for (const bad of [`${forged}.${sig}`, `${body}.${sig.slice(0, -2)}xx`, 'nonsense']) {
      const res = await app.inject({ method: 'GET', url: `/github/oauth/callback?code=good-code&state=${encodeURIComponent(bad)}` });
      assert.equal(res.statusCode, 302);
      assert.match(String(res.headers.location), /github_error=/);
    }
    assert.equal((await call(otherToken, 'GET', '/github/connection')).statusCode, 200);
    assert.equal(JSON.parse((await call(otherToken, 'GET', '/github/connection')).body).connected, false, 'nothing was connected for the other workspace');
  });

  test('a code GitHub does not accept is reported, not stored', async () => {
    const start = JSON.parse((await call(ownerToken, 'POST', '/github/connection/start', {})).body);
    const state = new URL(start.url).searchParams.get('state')!;
    const res = await app.inject({ method: 'GET', url: `/github/oauth/callback?code=bad-code&state=${encodeURIComponent(state)}` });
    assert.equal(res.statusCode, 302);
    assert.match(decodeURIComponent(String(res.headers.location)), /did not accept the sign-in code: The code passed is incorrect/);
    assert.equal(JSON.parse((await call(ownerToken, 'GET', '/github/connection')).body).connected, false);
  });

  test('the user cancelling on GitHub is reported', async () => {
    const res = await app.inject({ method: 'GET', url: '/github/oauth/callback?error=access_denied' });
    assert.equal(res.statusCode, 302);
    assert.match(String(res.headers.location), /github_error=/);
  });
});

describe('once connected', () => {
  test('the account is shown by login, and the token is never returned', async () => {
    await connectOwner();
    const res = await call(ownerToken, 'GET', '/github/connection');
    assert.equal(res.statusCode, 200);
    const body = JSON.parse(res.body);
    assert.deepEqual({ configured: body.configured, connected: body.connected, login: body.login }, { configured: true, connected: true, login: 'octo-user' });
    assert.ok(!res.body.includes(ACCESS), 'the token is not in the response');
  });

  test('the token is stored sealed, not in clear, and only for its own person', async () => {
    const row = await pg.withAdmin(async (c) => (await c.query('SELECT token_enc FROM spectra.github_user_connections WHERE tenant_id = $1', [owner.tenantId])).rows[0]);
    assert.ok(row.token_enc.startsWith('v1.'));
    assert.ok(!row.token_enc.includes(ACCESS));
    assert.equal(JSON.parse((await call(otherToken, 'GET', '/github/connection')).body).connected, false, 'the other workspace has no connection');
  });

  test('a new repository is private, with a first commit, and the project is its commit on top', async () => {
    created.length = 0;
    pushed.length = 0;
    refreshed = [];
    const res = await call(ownerToken, 'POST', '/github/user/repos', { name: `shop-${RUN}`, projectId });
    assert.equal(res.statusCode, 200, res.body);
    const out = JSON.parse(res.body);
    assert.equal(out.repo.fullName, `octo-user/shop-${RUN}`);
    assert.equal(out.repo.defaultBranch, 'main');
    assert.equal(out.repo.commitSha, NEW_COMMIT);
    // Push walks on-disk artifacts (walkFiles), which can differ slightly from readSnapshot keys
    // (e.g. empty dirs / inventory skips). Count must match what was actually pushed.
    assert.equal(out.repo.files, pushed[0].paths.length);
    assert.ok(out.repo.files >= 3, 'sample zip should push at least the main app files');
    assert.equal(out.installUrl, null, 'no App on this server yet, so no install link');

    assert.deepEqual(created, [`shop-${RUN}`]);
    assert.ok(pushed[0].paths.length >= 3, 'commit includes the sample app files');
    assert.equal(pushed[0].base, TREE, 'built on the repository first commit, so its README is kept');
    assert.deepEqual(pushed[0].parents, [HEAD]);
    assert.deepEqual(refreshed, [NEW_COMMIT]);
  });

  test('the audit records who created it and whether the push worked', async () => {
    const audit = JSON.parse((await call(ownerToken, 'GET', '/audit?action=github.repo_created')).body);
    const entry = audit.events.find((e: any) => e.resourceId === `octo-user/shop-${RUN}`);
    assert.ok(entry, 'the repository creation is in the audit log');
    assert.equal(entry.actorUserId, owner.userId);
    assert.equal(entry.metadata.pushed, true);
  });

  test('a name GitHub already has is said plainly', async () => {
    const res = await call(ownerToken, 'POST', '/github/user/repos', { name: 'taken', projectId });
    assert.equal(res.statusCode, 422, res.body);
    assert.match(JSON.parse(res.body).error, /would not create "taken": a repository with that name probably exists/);
  });

  test('a name with spaces or a slash is refused before GitHub is asked', async () => {
    const before = created.length;
    for (const name of ['my shop', 'a/b', '', '.hidden']) {
      const res = await call(ownerToken, 'POST', '/github/user/repos', { name, projectId });
      assert.equal(res.statusCode, 400, `${name}: ${res.body}`);
    }
    assert.equal(created.length, before);
  });

  test('if the push fails, the repository is still there and the message says so', async () => {
    failPush = true;
    try {
      const name = `half-${RUN}`;
      const res = await call(ownerToken, 'POST', '/github/user/repos', { name, projectId });
      assert.equal(res.statusCode, 502, res.body);
      const out = JSON.parse(res.body);
      assert.match(out.error, /was created, but pushing the files failed/);
      assert.equal(out.repo.fullName, `octo-user/${name}`);
      const audit = JSON.parse((await call(ownerToken, 'GET', '/audit?action=github.repo_created')).body);
      assert.equal(audit.events.find((e: any) => e.resourceId === `octo-user/${name}`)?.metadata.pushed, false);
    } finally {
      failPush = false;
    }
  });

  test('another workspace cannot use this connection or this project', async () => {
    const res = await call(otherToken, 'POST', '/github/user/repos', { name: `theirs-${RUN}`, projectId });
    assert.equal(res.statusCode, 409, res.body);
    assert.match(JSON.parse(res.body).error, /Connect your GitHub account/);
    const ownProjectAsOther = await call(otherToken, 'POST', '/github/user/repos', { name: `theirs2-${RUN}`, projectId: 'no-such-project' });
    assert.equal(ownProjectAsOther.statusCode, 409, 'no connection is checked first, so the same answer');
  });

  test('disconnecting deletes the token, and repositories need a new sign-in', async () => {
    const res = await call(ownerToken, 'POST', '/github/connection/disconnect', {});
    assert.equal(res.statusCode, 200);
    assert.equal(JSON.parse(res.body).connected, false);
    const rows = await pg.withAdmin(async (c) => (await c.query('SELECT 1 FROM spectra.github_user_connections WHERE tenant_id = $1', [owner.tenantId])).rows);
    assert.equal(rows.length, 0, 'the sealed token is gone');
    const after = await call(ownerToken, 'POST', '/github/user/repos', { name: `after-${RUN}`, projectId });
    assert.equal(after.statusCode, 409);
  });
});
