/**
 * The GitHub App from the console to a merged fix (30 November 2026):
 *   - the App is created from a manifest and its keys are stored sealed, never returned;
 *   - an installation is connected only after GitHub confirms the person can reach it;
 *   - a connected repository is downloaded, analysed, fixed with approval, and delivered;
 *   - the delivery becomes one pull request on an aise/fix/ branch, never the default branch, never merged by us;
 *   - GitHub saying it was merged is what the merge rate counts.
 * GitHub is a fake that records every call. Local PostgreSQL only.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import zlib from 'node:zlib';
import { after, before, describe, test } from 'node:test';
import AdmZip from 'adm-zip';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

const RUN = crypto.randomBytes(4).toString('hex');
process.env.PUBLIC_API_URL = `https://spectra-test-${RUN}.example`;
process.env.PUBLIC_WEB_URL = `https://console-${RUN}.example`;
delete process.env.GITHUB_APP_ID;
delete process.env.GITHUB_APP_PRIVATE_KEY;
delete process.env.GITHUB_WEBHOOK_SECRET;

const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const PEM = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
const INSTALLATION = String(900_000_000 + crypto.randomInt(0, 99_999_999));
const OTHER_INSTALLATION = String(Number(INSTALLATION) + 1);
const REPO = `acme-${RUN}/shop`;
const BASE_SHA = 'b'.repeat(40);
const WEBHOOK_SECRET = `whsec-${RUN}`;
const PR_NUMBER = 41;

// ---- a fake GitHub ---------------------------------------------------------------------------

function tarEntry(name: string, body: Buffer): Buffer {
  const header = Buffer.alloc(512);
  header.write(name, 0, 100, 'utf8');
  header.write('0000644\0', 100);
  header.write('0000000\0', 108);
  header.write('0000000\0', 116);
  header.write(body.length.toString(8).padStart(11, '0') + '\0', 124);
  header.write('00000000000\0', 136);
  header.write('        ', 148);
  header.write('0', 156);
  header.write('ustar\0', 257);
  header.write('00', 263);
  let sum = 0;
  for (const b of header) sum += b;
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  return Buffer.concat([header, body, Buffer.alloc((512 - (body.length % 512)) % 512)]);
}

/** The vulnerable sample as GitHub would send it: one wrapper folder around the repository. */
function sampleTarball(): Buffer {
  const zip = new AdmZip(path.resolve(__dirname, '../../../samples/zips/vulnerable-mern.zip'));
  const entries = zip.getEntries().filter((e) => !e.isDirectory);
  const names = entries.map((e) => e.entryName.replace(/\\/g, '/'));
  const tops = new Set(names.map((n) => n.split('/')[0]));
  const strip = tops.size === 1 && names.every((n) => n.includes('/')) ? `${[...tops][0]}/` : '';
  const parts = entries.map((e, i) => tarEntry(`acme-shop-bbbbbbb/${names[i].slice(strip.length)}`, e.getData()));
  return zlib.gzipSync(Buffer.concat([...parts, Buffer.alloc(1024)]));
}

type Call = { method: string; url: string; body: any; auth: string | null };
const calls: Call[] = [];
const prs: Array<{ number: number; head: string; sha: string; state: string; merged: boolean }> = [];
const refs = new Map<string, string>();
let archive: Buffer;

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const realFetch = globalThis.fetch;
async function fakeGithub(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = new URL(String(input));
  const method = (init?.method ?? 'GET').toUpperCase();
  const rawBody = typeof init?.body === 'string' ? init.body : undefined;
  const body = rawBody ? JSON.parse(rawBody) : undefined;
  const h = (init?.headers ?? {}) as Record<string, string>;
  calls.push({ method, url: `${url.pathname}${url.search}`, body, auth: h.authorization ?? null });
  const p = url.pathname;
  const repo = `/repos/${REPO}`;

  if (url.host === 'github.com' && p === '/login/oauth/access_token') {
    return body?.code === 'good-oauth-code' ? json({ access_token: 'ghu_user' }) : json({ error: 'bad_verification_code' });
  }
  if (method === 'POST' && p === '/app-manifests/manifest-code-123/conversions') {
    return json({ id: 4242, slug: `spectra-test-${RUN}`, name: `SPECTRA test ${RUN}`, owner: { login: 'acme' }, client_id: 'Iv1.test', client_secret: 'client-secret-xyz', webhook_secret: WEBHOOK_SECRET, pem: PEM, html_url: `https://github.com/apps/spectra-test-${RUN}` }, 201);
  }
  if (method === 'POST' && p.startsWith('/app-manifests/')) return json({ message: 'Not Found' }, 404);
  if (p === '/user/installations') return json({ installations: [{ id: Number(INSTALLATION), account: { login: 'acme', type: 'Organization' } }] });
  if (method === 'DELETE' && p === '/applications/Iv1.test/token') return new Response(null, { status: 204 });
  if (method === 'POST' && /^\/app\/installations\/\d+\/access_tokens$/.test(p)) return json({ token: `ghs_${body?.permissions?.contents ?? 'meta'}` }, 201);
  if (p === '/installation/repositories') return json({ repositories: [{ full_name: REPO, private: true, default_branch: 'main', html_url: `https://github.com/${REPO}` }] });
  if (p === `${repo}/commits/main`) return json({ sha: BASE_SHA });
  if (p === `${repo}/tarball/${BASE_SHA}`) return new Response(archive, { status: 200, headers: { 'content-length': String(archive.length) } });
  if (method === 'GET' && p === `${repo}/pulls`) {
    const head = url.searchParams.get('head')?.split(':')[1];
    return json(prs.filter((x) => x.head === head).map(rawPr));
  }
  if (method === 'GET' && p.startsWith(`${repo}/git/ref/heads/`)) {
    const sha = refs.get(p.slice(`${repo}/git/ref/heads/`.length));
    return sha ? json({ object: { sha } }) : json({ message: 'Not Found' }, 404);
  }
  if (method === 'GET' && p === `${repo}/git/commits/${BASE_SHA}`) return json({ sha: BASE_SHA, tree: { sha: 't'.repeat(40) } });
  if (method === 'POST' && p === `${repo}/git/trees`) return json({ sha: 'e'.repeat(40) }, 201);
  if (method === 'POST' && p === `${repo}/git/commits`) return json({ sha: 'c'.repeat(40) }, 201);
  if (method === 'POST' && p === `${repo}/git/refs`) {
    refs.set(String(body.ref).replace('refs/heads/', ''), body.sha);
    return json({ ref: body.ref, object: { sha: body.sha } }, 201);
  }
  if (method === 'POST' && p === `${repo}/pulls`) {
    const pr = { number: PR_NUMBER, head: body.head, sha: refs.get(body.head)!, state: 'open', merged: false };
    prs.push(pr);
    return json(rawPr(pr), 201);
  }
  if (method === 'GET' && p === `${repo}/pulls/${PR_NUMBER}`) return json(rawPr(prs[0]));
  return json({ message: `fake GitHub has no ${method} ${p}` }, 404);
}

function rawPr(pr: { number: number; head: string; sha: string; state: string; merged: boolean }) {
  return {
    number: pr.number,
    html_url: `https://github.com/${REPO}/pull/${pr.number}`,
    state: pr.state,
    merged: pr.merged,
    merged_at: pr.merged ? '2026-11-30T12:00:00Z' : null,
    closed_at: pr.state === 'closed' ? '2026-11-30T12:00:00Z' : null,
    head: { ref: pr.head, sha: pr.sha },
    base: { ref: 'main' },
  };
}

// ---- harness ----------------------------------------------------------------------------------

let app: FastifyInstance;
let owner: TestTenant;
let other: TestTenant;
let ownerToken = '';
let otherToken = '';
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
  archive = sampleTarball();
  await prepareDatabase();
  pg = await import('../src/db/pg');
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });
  owner = await createTenant('ghapp');
  other = await createTenant('ghapp-other');
  ownerToken = await signIn(owner);
  otherToken = await signIn(other);
  globalThis.fetch = fakeGithub as typeof fetch;
});

after(async () => {
  globalThis.fetch = realFetch;
  await app?.close();
  await pg.withAdmin(async (c) => {
    await c.query('DELETE FROM spectra.github_app_config WHERE api_base_url = $1', [process.env.PUBLIC_API_URL]);
    await c.query('DELETE FROM spectra.webhook_deliveries WHERE delivery_id LIKE $1', [`${RUN}-%`]);
  });
  if (owner) await dropTenant(owner.tenantId);
  if (other) await dropTenant(other.tenantId);
  await closeDatabase();
});

// ---- tests ------------------------------------------------------------------------------------

describe('the sealing box', () => {
  test('a sealed value opens with its key, and with no other; a changed byte is refused', async () => {
    const box = await import('../src/services/secrets/box');
    const key = crypto.randomBytes(32);
    const sealed = box.seal('-----BEGIN RSA PRIVATE KEY-----', key);
    assert.doesNotMatch(sealed, /BEGIN/);
    assert.equal(box.open(sealed, key), '-----BEGIN RSA PRIVATE KEY-----');
    assert.throws(() => box.open(sealed, crypto.randomBytes(32)), /does not open/);
    const parts = sealed.split('.');
    parts[3] = Buffer.from('tampered').toString('base64url');
    assert.throws(() => box.open(parts.join('.'), key), /does not open/);
    assert.notEqual(box.seal('same', key), box.seal('same', key), 'a fresh IV every time');
  });
});

describe('the manifest and its state', () => {
  test('the manifest asks for contents write, pull requests write, metadata read, and nothing else', async () => {
    const { buildManifest } = await import('../src/services/github/manifest');
    const manifest = buildManifest({ name: 'x' });
    assert.deepEqual(manifest.default_permissions, { contents: 'write', metadata: 'read', pull_requests: 'write' });
    assert.deepEqual(manifest.default_events, ['push', 'pull_request']);
    assert.equal(manifest.public, false);
    assert.equal(manifest.request_oauth_on_install, true);
    assert.equal(manifest.hook_attributes.url, `${process.env.PUBLIC_API_URL}/webhooks/github`);
    assert.equal(manifest.hook_attributes.active, true);
    assert.equal(manifest.redirect_url, `${process.env.PUBLIC_WEB_URL}/github/app-created`);
    const local = buildManifest({ env: { PUBLIC_API_URL: 'http://localhost:4000', PUBLIC_WEB_URL: 'http://localhost:3000' } });
    assert.equal(local.hook_attributes.active, false, 'GitHub cannot reach a laptop, so the webhook starts switched off');
    assert.ok(!/localhost|127\.0\.0\.1/.test(local.hook_attributes.url), 'GitHub rejects a webhook address on localhost, even a switched-off one');
    assert.match(local.hook_attributes.url, /^https:\/\//, 'GitHub will not accept a blank hook address');
    const onRender = buildManifest({ env: { RENDER_EXTERNAL_URL: 'https://api-x.onrender.com/', CORS_ORIGIN: 'https://web-x.onrender.com' } });
    assert.equal(onRender.hook_attributes?.url, 'https://api-x.onrender.com/webhooks/github', 'Render tells the service its own address');
    assert.equal(onRender.redirect_url, 'https://web-x.onrender.com/github/app-created');
    const pinned = buildManifest({ env: { PUBLIC_API_URL: 'https://api.example.com', RENDER_EXTERNAL_URL: 'https://api-x.onrender.com' } });
    assert.equal(pinned.hook_attributes?.url, 'https://api.example.com/webhooks/github', 'PUBLIC_API_URL wins when it is set');
  });

  test('a state from someone else, a changed state and an expired state are all refused', async () => {
    const { signState, verifyState } = await import('../src/services/github/manifest');
    const state = signState('t1', 'u1');
    assert.doesNotThrow(() => verifyState(state, 't1', 'u1'));
    assert.throws(() => verifyState(state, 't2', 'u1'), /someone else/);
    assert.throws(() => verifyState(`${state.slice(0, -2)}xx`, 't1', 'u1'), /not issued by this server/);
    assert.throws(() => verifyState(signState('t1', 'u1', Date.now() - 11 * 60_000), 't1', 'u1'), /expired/);
  });
});

describe('from no App to a merged fix pull request', () => {
  let projectId = '';
  let sessionId = '';
  let deliveryId = '';
  let pullRequestId = '';

  test('with no App, the console offers to create one, and only an owner may', async () => {
    const info = JSON.parse((await call(ownerToken, 'GET', '/github/onboarding')).body);
    assert.equal(info.configured, false);
    assert.equal(info.canCreateApp, true);

    const minted = await call(ownerToken, 'POST', '/auth/tokens', { name: 'admin', role: 'admin' });
    assert.equal(minted.statusCode, 201, minted.body);
    const admin = await call(JSON.parse(minted.body).token, 'POST', '/github/app/manifest', {});
    assert.equal(admin.statusCode, 403, 'creating the App is for the owner');

    const created = await call(ownerToken, 'POST', '/github/app/manifest', { name: 'SPECTRA test' });
    assert.equal(created.statusCode, 200, created.body);
    const body = JSON.parse(created.body);
    assert.match(body.postUrl, /^https:\/\/github\.com\/settings\/apps\/new\?state=/);
    assert.equal(body.manifest.name, 'SPECTRA test');

    const org = JSON.parse((await call(ownerToken, 'POST', '/github/app/manifest', { organization: 'acme' })).body);
    assert.match(org.postUrl, /^https:\/\/github\.com\/organizations\/acme\/settings\/apps\/new\?state=/);
  });

  test('the code GitHub sends back becomes the App; its keys are stored sealed and never returned', async () => {
    const { signState } = await import('../src/services/github/manifest');
    const wrong = await call(ownerToken, 'POST', '/github/app/manifest/convert', { code: 'manifest-code-123', state: signState(other.tenantId, other.userId) });
    assert.equal(wrong.statusCode, 400, 'a state for someone else is refused before GitHub is asked');

    const state = signState(owner.tenantId, owner.userId);
    const res = await call(ownerToken, 'POST', '/github/app/manifest/convert', { code: 'manifest-code-123', state });
    assert.equal(res.statusCode, 200, res.body);
    assert.doesNotMatch(res.body, /BEGIN RSA|client-secret-xyz|whsec-/, 'no secret leaves the server');
    assert.equal(JSON.parse(res.body).app.slug, `spectra-test-${RUN}`);

    const row = await pg.withAdmin(async (c) => (await c.query('SELECT * FROM spectra.github_app_config WHERE api_base_url = $1', [process.env.PUBLIC_API_URL])).rows[0]);
    assert.equal(row.app_id, '4242');
    for (const col of ['private_key_enc', 'client_secret_enc', 'webhook_secret_enc']) {
      assert.match(row[col], /^v1\./, `${col} is sealed`);
      assert.doesNotMatch(row[col], /BEGIN|client-secret|whsec/);
    }

    const again = await call(ownerToken, 'POST', '/github/app/manifest', {});
    assert.equal(again.statusCode, 409, 'a second App is refused');
    const info = JSON.parse((await call(ownerToken, 'GET', '/github/onboarding')).body);
    assert.equal(info.configured, true);
    assert.equal(info.source, 'database');
    assert.equal(info.installUrl, `https://github.com/apps/spectra-test-${RUN}/installations/new`);
  });

  test('an installation is connected only when GitHub says the person can reach it', async () => {
    const forged = await call(ownerToken, 'POST', '/github/installations/claim', { code: 'good-oauth-code', installationId: OTHER_INSTALLATION });
    assert.equal(forged.statusCode, 403, forged.body);
    const badCode = await call(ownerToken, 'POST', '/github/installations/claim', { code: 'bad-oauth-code', installationId: INSTALLATION });
    assert.equal(badCode.statusCode, 403, badCode.body);

    const typed = await call(ownerToken, 'POST', '/github/installations', { installationId: INSTALLATION });
    assert.equal(typed.statusCode, 409, 'an App that can check who installed it does not take typed ids');

    const res = await call(ownerToken, 'POST', '/github/installations/claim', { code: 'good-oauth-code', installationId: INSTALLATION });
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(JSON.parse(res.body).installation.accountLogin, 'acme');
    assert.ok(calls.some((c) => c.method === 'DELETE' && c.url === '/applications/Iv1.test/token'), 'the user token is revoked after the check');

    const theirs = await call(otherToken, 'POST', '/github/installations/claim', { code: 'good-oauth-code', installationId: INSTALLATION });
    assert.equal(theirs.statusCode, 409, 'an installation belongs to one workspace');
  });

  test('the installation lists its repositories for its own workspace only', async () => {
    const res = await call(ownerToken, 'GET', `/github/installations/${INSTALLATION}/repositories`);
    assert.equal(res.statusCode, 200, res.body);
    assert.deepEqual(JSON.parse(res.body).repositories.map((r: { fullName: string }) => r.fullName), [REPO]);
    assert.equal((await call(otherToken, 'GET', `/github/installations/${INSTALLATION}/repositories`)).statusCode, 404);
    assert.equal((await call(otherToken, 'POST', '/github/repos', { repoFullName: REPO, installationId: INSTALLATION })).statusCode, 404, 'another workspace cannot point a project at it');
  });

  test('connecting downloads the repository at its newest commit', async () => {
    const connected = await call(ownerToken, 'POST', '/github/repos', { repoFullName: REPO, installationId: INSTALLATION, defaultBranch: 'main' });
    assert.equal(connected.statusCode, 200, connected.body);
    projectId = JSON.parse(connected.body).project.id;
    const again = await call(ownerToken, 'POST', '/github/repos', { repoFullName: REPO, installationId: INSTALLATION });
    assert.equal(JSON.parse(again.body).project.id, projectId, 'connecting again reuses the project');

    const sync = await call(ownerToken, 'POST', `/github/projects/${projectId}/sync`, {});
    assert.equal(sync.statusCode, 200, sync.body);
    assert.equal(JSON.parse(sync.body).commitSha, BASE_SHA);
    const tokenCall = calls.find((c) => c.url === `/app/installations/${INSTALLATION}/access_tokens` && c.body?.repositories);
    assert.deepEqual(tokenCall?.body.permissions, { contents: 'read', metadata: 'read' }, 'downloading needs read only');
  });

  test('analyse, approve, generate and deliver the GitHub project', async () => {
    const analysed = await call(ownerToken, 'POST', '/remediation/sessions', { projectId });
    assert.equal(analysed.statusCode, 201, analysed.body);
    const session = JSON.parse(analysed.body).session;
    sessionId = session.id;
    assert.equal(session.isGithubProject, true);
    assert.ok(session.findings.length > 0);

    const early = await call(ownerToken, 'POST', `/remediation/sessions/${sessionId}/pull-request`, {});
    assert.equal(early.statusCode, 409, 'nothing is opened before it is delivered');

    assert.equal((await call(ownerToken, 'POST', `/remediation/sessions/${sessionId}/approve`, {})).statusCode, 200);
    const generated = await call(ownerToken, 'POST', `/remediation/sessions/${sessionId}/fixes`, {});
    assert.equal(generated.statusCode, 200, generated.body);
    const delivered = await call(ownerToken, 'POST', `/remediation/sessions/${sessionId}/deliver`, { confirm: true });
    assert.equal(delivered.statusCode, 200, delivered.body);
    deliveryId = JSON.parse(delivered.body).delivery.deliveryId;
  });

  test('the delivery becomes one pull request on an aise/fix branch made on the downloaded commit', async () => {
    const before = calls.length;
    assert.equal((await call(otherToken, 'POST', `/remediation/sessions/${sessionId}/pull-request`, {})).statusCode, 404, 'not for another workspace');

    const res = await call(ownerToken, 'POST', `/remediation/sessions/${sessionId}/pull-request`, { deliveryId });
    assert.equal(res.statusCode, 201, res.body);
    const pr = JSON.parse(res.body).pullRequest;
    pullRequestId = pr.id;
    assert.equal(pr.number, PR_NUMBER);
    assert.equal(pr.branch, `aise/fix/${deliveryId.slice(0, 8)}`);
    assert.equal(pr.state, 'open');

    const made = calls.slice(before);
    const token = made.find((c) => c.url.endsWith('/access_tokens'));
    assert.deepEqual(token?.body.permissions, { contents: 'write', pull_requests: 'write', metadata: 'read' });
    assert.deepEqual(token?.body.repositories, ['shop']);
    const commit = made.find((c) => c.method === 'POST' && c.url.endsWith('/git/commits'));
    assert.deepEqual(commit?.body.parents, [BASE_SHA], 'the fix is one commit on the commit that was analysed');
    const tree = made.find((c) => c.method === 'POST' && c.url.endsWith('/git/trees'));
    assert.ok(tree?.body.tree.length > 0 && tree.body.tree.every((t: { path: string; content: string }) => !t.path.startsWith('/') && t.content.length > 0));
    const ref = made.find((c) => c.method === 'POST' && c.url.endsWith('/git/refs'));
    assert.equal(ref?.body.ref, `refs/heads/${pr.branch}`);
    const opened = made.find((c) => c.method === 'POST' && c.url.endsWith('/pulls'));
    assert.equal(opened?.body.base, 'main');
    assert.match(opened?.body.body, /approved before it was generated/);
    assert.ok(!made.some((c) => /\/merge$/.test(c.url) || c.method === 'PUT'), 'nothing is ever merged');
    assert.ok(!made.some((c) => c.method === 'PATCH' && c.url.includes('/git/refs/heads/main')), 'the default branch is never written');

    const twice = await call(ownerToken, 'POST', `/remediation/sessions/${sessionId}/pull-request`, {});
    assert.equal(twice.statusCode, 200);
    assert.equal(JSON.parse(twice.body).pullRequest.id, pullRequestId, 'opening it again returns the same pull request');
  });

  test('the client refuses the default branch and any branch outside aise/fix/', async () => {
    const { GitHubPrClient } = await import('../src/services/github/pr');
    const client = new GitHubPrClient({ appId: '4242', privateKey: PEM }, fakeGithub as typeof fetch);
    const base = { repoFullName: REPO, installationId: INSTALLATION, baseSha: BASE_SHA, title: 't', body: 'b', commitMessage: 'm', files: [{ path: 'a.js', content: 'x' }] };
    await assert.rejects(client.open({ ...base, baseBranch: 'main', branch: 'main' }), /aise\/fix/);
    await assert.rejects(client.open({ ...base, baseBranch: 'aise/fix/abcd', branch: 'aise/fix/abcd' }), /default branch/);
    await assert.rejects(client.open({ ...base, baseBranch: 'main', branch: 'aise/fix/abcd', files: [{ path: '../x', content: 'x' }] }), /refusing to write/);
  });

  test('a refresh reads the state from GitHub; a signed merged event marks it merged and counts it', async () => {
    const refreshed = await call(ownerToken, 'POST', `/remediation/pull-requests/${pullRequestId}/refresh`, {});
    assert.equal(refreshed.statusCode, 200, refreshed.body);
    assert.equal(JSON.parse(refreshed.body).pullRequest.state, 'open');
    assert.equal((await call(otherToken, 'POST', `/remediation/pull-requests/${pullRequestId}/refresh`, {})).statusCode, 404);

    const { signPayload } = await import('../src/services/github/webhook');
    const payload = JSON.stringify({
      action: 'closed',
      number: PR_NUMBER,
      pull_request: { merged: true, merged_at: '2026-11-30T15:00:00Z', closed_at: '2026-11-30T15:00:00Z', head: { ref: 'x', sha: 'c'.repeat(40) }, base: { ref: 'main' } },
      repository: { full_name: REPO, default_branch: 'main' },
      installation: { id: Number(INSTALLATION) },
    });
    const hook = await app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: { 'content-type': 'application/json', 'x-github-event': 'pull_request', 'x-github-delivery': `${RUN}-merged`, 'x-hub-signature-256': signPayload(payload, WEBHOOK_SECRET) },
      payload,
    });
    assert.equal(hook.statusCode, 200, hook.body);
    assert.match(hook.body, /fix pull request merged/, 'the webhook secret came from the stored App');

    const metrics = JSON.parse((await call(ownerToken, 'GET', `/remediation/metrics/pull-requests?projectId=${projectId}`)).body);
    assert.equal(metrics.opened, 1);
    assert.equal(metrics.merged, 1);
    assert.equal(metrics.mergeRate, 1);
    assert.equal(metrics.pullRequests[0].state, 'merged');
    const theirs = JSON.parse((await call(otherToken, 'GET', '/remediation/metrics/pull-requests')).body);
    assert.equal(theirs.opened, 0, 'another workspace counts only its own');

    const audit = await pg.withTenant(owner.tenantId, null, () => pg.q<{ action: string }>("SELECT action FROM audit_log WHERE action LIKE 'remediation.pr_%' OR action = 'github.app_created'"));
    assert.deepEqual(audit.map((a) => a.action).sort(), ['github.app_created', 'remediation.pr_merged', 'remediation.pr_opened']);
  });
});

describe('the merge rate', () => {
  test('merged over resolved, with the median time to merge; open ones do not count against it', async () => {
    const { computeMetrics } = await import('../src/services/remediation/pullRequests');
    const t = (h: number) => new Date(Date.UTC(2026, 10, 30) + h * 3_600_000).toISOString();
    const m = computeMetrics([
      { state: 'merged', openedAt: t(0), mergedAt: t(2) },
      { state: 'merged', openedAt: t(0), mergedAt: t(4) },
      { state: 'merged', openedAt: t(0), mergedAt: t(9) },
      { state: 'closed', openedAt: t(0), mergedAt: null },
      { state: 'open', openedAt: t(0), mergedAt: null },
    ]);
    assert.deepEqual(m, {
      opened: 5,
      open: 1,
      merged: 3,
      closedUnmerged: 1,
      mergeRate: 0.75,
      medianHoursToMerge: 4,
      medianMinutesDetectToPr: null,
      mergedWithoutEdits: 0,
      mergedWithEdits: 0,
      uneditedMergeRate: null,
    });
    const withDetect = computeMetrics([
      { state: 'open', detectedAt: '2026-11-30T10:00:00Z', openedAt: '2026-11-30T10:01:30Z', mergedAt: null },
      { state: 'merged', detectedAt: '2026-11-30T10:00:00Z', openedAt: '2026-11-30T10:03:00Z', mergedAt: '2026-11-30T11:00:00Z' },
      { state: 'open', detectedAt: '2026-11-30T10:00:00Z', openedAt: '2026-11-30T10:09:00Z', mergedAt: null },
    ]);
    assert.equal(withDetect.medianMinutesDetectToPr, 3);
    assert.equal(computeMetrics([]).mergeRate, null, 'no number until one is resolved');
  });
});
