/**
 * A scan of the default branch, on its own:
 *   - every vulnerability in the commit that no finding tracks yet becomes a finding;
 *   - the fixable ones are opened as one pull request per file, on an aise/fix/ branch, never merged;
 *   - a second scan of the same commit adds nothing and opens nothing;
 *   - a vulnerability whose pull request was merged and that comes back is a new finding;
 *   - the per-finding pull request button returns the pull request the scan already opened.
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

const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
process.env.GITHUB_APP_ID = '4343';
process.env.GITHUB_APP_PRIVATE_KEY = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

const RUN = crypto.randomBytes(4).toString('hex');
const REPO = `acme-${RUN}/auto`;
const INSTALLATION = String(900_000_000 + crypto.randomInt(0, 99_999_999));
const BASE_SHA = 'd'.repeat(40);
const SAMPLE = path.resolve(__dirname, '../../../samples/zips/vulnerable-mern.zip');
const FIX_BRANCH = /^aise\/fix\/[A-Za-z0-9_-]{4,64}$/;

// ---- a fake GitHub -----------------------------------------------------------------------------

type FakePr = { number: number; head: string; sha: string };
const prs: FakePr[] = [];
const refs = new Map<string, string>();
const calls: Array<{ method: string; path: string }> = [];

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function rawPr(pr: FakePr) {
  return {
    number: pr.number,
    html_url: `https://github.com/${REPO}/pull/${pr.number}`,
    state: 'open',
    merged: false,
    merged_at: null,
    closed_at: null,
    head: { ref: pr.head, sha: pr.sha },
    base: { ref: 'main' },
  };
}

const realFetch = globalThis.fetch;
async function fakeGithub(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const url = new URL(String(input));
  if (url.hostname === '127.0.0.1' || url.hostname === 'localhost') return realFetch(input, init);
  const method = (init?.method ?? 'GET').toUpperCase();
  const body = typeof init?.body === 'string' ? JSON.parse(init.body) : undefined;
  const p = url.pathname;
  const repo = `/repos/${REPO}`;
  calls.push({ method, path: p });

  if (method === 'POST' && /^\/app\/installations\/\d+\/access_tokens$/.test(p)) return json({ token: 'ghs_test' }, 201);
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
    const pr = { number: prs.length + 1, head: body.head, sha: refs.get(body.head)! };
    prs.push(pr);
    return json(rawPr(pr), 201);
  }
  return json({ message: `fake GitHub has no ${method} ${p}` }, 404);
}

// ---- harness -----------------------------------------------------------------------------------

let app: FastifyInstance;
let owner: TestTenant;
let ownerToken = '';
let projectId = '';
let pg: typeof import('../src/db/pg');
let dbClient: typeof import('../src/db/client');
let remediate: typeof import('../src/services/remediate');
let files: Record<string, string> = {};

async function signIn(t: TestTenant): Promise<string> {
  const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
  assert.equal(res.statusCode, 200, res.body);
  return JSON.parse(res.body).token as string;
}

function call(method: 'GET' | 'POST', url: string, payload?: unknown) {
  return app.inject({ method, url, headers: { authorization: `Bearer ${ownerToken}` }, payload: payload as never });
}

function autoScan(fileMap: Record<string, string>, fetcher = fakeGithub) {
  return dbClient.withTenant(owner.tenantId, null, () =>
    remediate.openAutomaticPullRequests({
      tenantId: owner.tenantId,
      projectId,
      files: fileMap,
      repoFullName: REPO,
      installationId: INSTALLATION,
      baseSha: BASE_SHA,
      baseBranch: 'main',
      fetcher,
    })
  );
}

async function findingRows(): Promise<any[]> {
  return pg.withAdmin(async (c) => (await c.query('SELECT id, file, type, status, pr_url FROM spectra.findings WHERE project_id = $1', [projectId])).rows);
}

before(async () => {
  await prepareDatabase();
  pg = await import('../src/db/pg');
  dbClient = await import('../src/db/client');
  remediate = await import('../src/services/remediate');
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });
  owner = await createTenant('autopr');
  // Auto PR / per-finding PR require team plan entitlement for fix_pr.
  const { withTenant } = await import('../src/db/client');
  const { setBillingPlan } = await import('../src/services/billing/accounts');
  await withTenant(owner.tenantId, owner.userId, () => setBillingPlan(owner.tenantId, 'team'));
  ownerToken = await signIn(owner);
  globalThis.fetch = fakeGithub as typeof fetch;

  const { payload, headers } = multipart([{ name: 'file', filename: 'vulnerable-mern.zip', data: fs.readFileSync(SAMPLE) }]);
  const uploaded = await app.inject({ method: 'POST', url: '/projects/upload', payload, headers: { ...headers, authorization: `Bearer ${ownerToken}` } });
  assert.equal(uploaded.statusCode, 200, uploaded.body.slice(0, 300));
  projectId = JSON.parse(uploaded.body).project.id;
  await pg.withAdmin((c) =>
    c.query(
      `UPDATE spectra.projects SET source = 'github', github_repo_full_name = $1, github_installation_id = $2, default_branch = 'main', github_synced_commit = $3 WHERE id = $4`,
      [REPO, INSTALLATION, BASE_SHA, projectId]
    )
  );
  const jobRunner = await import('../src/services/scan/jobRunner');
  files = jobRunner.readSnapshot(owner.tenantId, projectId).files;
  assert.ok(Object.keys(files).length > 0, 'the uploaded sample has files');
});

after(async () => {
  globalThis.fetch = realFetch;
  await app?.close();
  if (owner) await dropTenant(owner.tenantId);
  await closeDatabase();
});

describe('a scan of the default branch opens its fixes', () => {
  let first: Awaited<ReturnType<typeof autoScan>>;

  test('each vulnerability becomes a finding, and each file with fixes gets one pull request', async () => {
    first = await autoScan(files);
    assert.ok(first.findingsAdded >= 3, `the sample has findings (${first.findingsAdded})`);
    assert.ok(first.pullRequests.length >= 1);
    const files2 = first.pullRequests.map((p) => p.file);
    assert.equal(new Set(files2).size, files2.length, 'one pull request per file');
    for (const pr of first.pullRequests) {
      assert.equal(pr.error, undefined, pr.error);
      assert.match(pr.branch, FIX_BRANCH);
      assert.match(pr.url!, new RegExp(`^https://github.com/${REPO.replace('/', '\\/')}/pull/\\d+$`));
    }
    assert.ok(!calls.some((c) => /merge/.test(c.path)), 'nothing was merged');
  });

  test('the findings the pull requests fix are linked to them, and the rest stay open', async () => {
    const rows = await findingRows();
    for (const pr of first.pullRequests) {
      for (const id of pr.findingIds) {
        const row = rows.find((r) => r.id === id)!;
        assert.equal(row.status, 'pr_opened');
        assert.equal(row.pr_url, pr.url);
      }
    }
    assert.equal(rows.filter((r) => r.status === 'pr_opened').length, first.pullRequests.reduce((n, p) => n + p.findingIds.length, 0));
    assert.equal(rows.filter((r) => r.status === 'open').length, first.unfixable);
  });

  test('the pull requests are in the pull request list for the project', async () => {
    const listed = JSON.parse((await call('GET', `/remediation/metrics/pull-requests?projectId=${projectId}`)).body);
    const urls = listed.pullRequests.map((p: any) => p.url);
    for (const pr of first.pullRequests) assert.ok(urls.includes(pr.url), `${pr.url} is listed`);
  });

  test('a second scan of the same commit adds nothing and opens nothing', async () => {
    const before = prs.length;
    const again = await autoScan(files);
    assert.equal(again.findingsAdded, 0);
    assert.equal(again.pullRequests.length, 0);
    assert.equal(prs.length, before, 'no new pull request on GitHub');
  });

  test('the per-finding button returns the pull request the scan already opened', async () => {
    const linked = (await findingRows()).find((r) => r.pr_url)!;
    const before = prs.length;
    const res = await call('POST', `/findings/${linked.id}/pull-request`, {});
    assert.equal(res.statusCode, 200, res.body);
    const out = JSON.parse(res.body);
    assert.equal(out.mode, 'pull_request');
    assert.equal(out.reused, true);
    assert.equal(out.pullRequest.url, linked.pr_url);
    assert.equal(prs.length, before, 'no second pull request was opened');
  });

  test('after its pull request is merged, the same vulnerability coming back is a new finding', async () => {
    const target = first.pullRequests[0];
    await pg.withAdmin((c) => c.query(`UPDATE spectra.fix_pull_requests SET state = 'merged', merged_at = $1 WHERE tenant_id = $2 AND url = $3`, [new Date().toISOString(), owner.tenantId, target.url]));
    const before = prs.length;
    const back = await autoScan(files);
    const reopened = back.pullRequests.find((p) => p.file === target.file);
    assert.ok(reopened, 'a new pull request for that file');
    assert.notEqual(reopened!.url, target.url);
    assert.ok(back.findingsAdded >= target.findingIds.length);
    assert.equal(prs.length, before + back.pullRequests.length);
  });

  test('if an open SPECTRA PR already exists for the same file, a new push to main reuses/skips it without opening a duplicate', async () => {
    const openRows = await pg.withAdmin(async (c) =>
      (await c.query(
        `SELECT pr.url, pr.number, pr.branch
           FROM spectra.fix_pull_requests pr
          WHERE pr.tenant_id = $1 AND pr.project_id = $2 AND pr.state = 'open'
            AND EXISTS (SELECT 1 FROM spectra.findings f WHERE f.pr_url = pr.url AND f.file = 'server.js')
          ORDER BY pr.opened_at DESC`,
        [owner.tenantId, projectId]
      )).rows
    );
    const target = openRows[0];
    assert.ok(target, 'an open PR exists for server.js');
    const before = prs.length;
    const callsBefore = calls.length;
    // Simulate a new commit on main that introduces another fixable vulnerability in the exact same file
    const updatedFiles = {
      ...files,
      'server.js': files['server.js'].replace(
        "app.get('/api/health', (_req, res) => res.json({ ok: true }));",
        "app.get('/api/extra', async (req, res) => { const extra = await mongoose.connection.db.collection('users').find(req.query).toArray(); res.json(extra); });\napp.get('/api/health', (_req, res) => res.json({ ok: true }));"
      ),
    };
    const pushed = await autoScan(updatedFiles);
    const entry = pushed.pullRequests.find((p) => p.file === 'server.js');
    assert.ok(entry, 'existing open PR entry should be returned');
    assert.equal(entry!.reused, true, 'should reuse/skip instead of opening a duplicate PR');
    assert.equal(entry!.url, target.url);
    assert.equal(entry!.number, Number(target.number));
    assert.equal(prs.length, before, 'must not open a duplicate pull request on GitHub');
    assert.equal(
      calls.slice(callsBefore).some((c) => c.method === 'POST' && c.path.endsWith('/pulls')),
      false,
      'must not call GitHub POST /pulls when an open PR already exists for the file'
    );
  });

  test('a scan of a project with no fixable finding opens nothing and says so', async () => {
    const clean = await autoScan({ 'src/readme.md': '# nothing to see here\n' });
    assert.deepEqual(clean, { findingsAdded: 0, unfixable: 0, pullRequests: [] });
  });
});
