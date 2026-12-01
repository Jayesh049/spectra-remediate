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
const WEBHOOK_SECRET = 'whsec-acceptance-tracking';
process.env.GITHUB_APP_ID = '4344';
process.env.GITHUB_APP_PRIVATE_KEY = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
process.env.GITHUB_WEBHOOK_SECRET = WEBHOOK_SECRET;

const RUN = crypto.randomBytes(4).toString('hex');
const REPO = `acme-${RUN}/acceptance`;
const INSTALLATION = String(800_000_000 + crypto.randomInt(0, 99_999_999));
const BASE_SHA = 'e'.repeat(40);
const SAMPLE = path.resolve(__dirname, '../../../samples/zips/vulnerable-mern.zip');

let app: FastifyInstance;
let pg: typeof import('../src/db/pg');
let dbClient: typeof import('../src/db/client');
let signPayload: typeof import('../src/services/github/webhook').signPayload;
let openAutomaticPullRequests: typeof import('../src/services/remediate').openAutomaticPullRequests;
let owner: TestTenant;
let ownerToken = '';
let projectId = '';
let files: Record<string, string> = {};

const prs: Array<{ number: number; branch: string; sha: string }> = [];
const refs = new Map<string, string>();

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

const fetcher = async (input: string | URL, init?: RequestInit): Promise<Response> => {
  const url = String(input);
  const method = (init?.method ?? 'GET').toUpperCase();
  const body = init?.body ? JSON.parse(String(init.body)) : null;

  if (method === 'POST' && url.endsWith('/access_tokens')) return json({ token: 'ghs_accept', expires_at: new Date(Date.now() + 3600_000).toISOString() }, 201);
  if (method === 'GET' && url.endsWith(`/repos/${REPO}`)) return json({ default_branch: 'main' });
  if (method === 'GET' && url.includes('/pulls?')) return json([]);
  if (method === 'GET' && url.includes('/git/ref/heads/')) return json({ message: 'Not Found' }, 404);
  if (method === 'GET' && url.includes('/git/commits/')) return json({ sha: BASE_SHA, tree: { sha: 't'.repeat(40) } });
  if (method === 'POST' && url.endsWith('/git/trees')) return json({ sha: 'u'.repeat(40) }, 201);
  if (method === 'POST' && url.endsWith('/git/commits')) return json({ sha: `f${String(prs.length + 1).padStart(39, '0')}` }, 201);
  if (method === 'POST' && url.endsWith('/git/refs')) {
    refs.set(String(body.ref).replace('refs/heads/', ''), body.sha);
    return json({ ref: body.ref, object: { sha: body.sha } }, 201);
  }
  if (method === 'POST' && url.endsWith('/pulls')) {
    const pr = { number: prs.length + 1, branch: body.head, sha: refs.get(body.head)! };
    prs.push(pr);
    return json({ number: pr.number, html_url: `https://github.com/${REPO}/pull/${pr.number}`, state: 'open', merged_at: null, closed_at: null, head: { ref: pr.branch, sha: pr.sha }, base: { ref: 'main' } }, 201);
  }
  return json({ error: `unexpected ${method} ${url}` }, 500);
};

async function postWebhook(deliveryId: string, body: unknown) {
  const raw = Buffer.from(JSON.stringify(body), 'utf8');
  return app.inject({
    method: 'POST',
    url: '/webhooks/github',
    headers: {
      'content-type': 'application/json',
      'x-github-event': 'pull_request',
      'x-github-delivery': deliveryId,
      'x-hub-signature-256': signPayload(raw, WEBHOOK_SECRET),
    },
    payload: raw,
  });
}

before(async () => {
  await prepareDatabase();
  const { buildApp } = await import('../src/app');
  pg = await import('../src/db/pg');
  dbClient = await import('../src/db/client');
  ({ signPayload } = await import('../src/services/github/webhook'));
  ({ openAutomaticPullRequests } = await import('../src/services/remediate'));
  app = await buildApp({ logger: false });

  owner = await createTenant('acceptance');
  const login = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: owner.email, password: owner.password } });
  assert.equal(login.statusCode, 200, login.body);
  ownerToken = JSON.parse(login.body).token;

  const { payload, headers } = multipart([{ name: 'file', filename: 'vulnerable-mern.zip', data: fs.readFileSync(SAMPLE) }]);
  const upload = await app.inject({ method: 'POST', url: '/projects/upload', headers: { ...headers, authorization: `Bearer ${ownerToken}` }, payload });
  assert.equal(upload.statusCode, 200, upload.body);
  projectId = JSON.parse(upload.body).project.id;

  await pg.withAdmin(async (c) => {
    await c.query(
      `INSERT INTO spectra.github_installations (id, tenant_id, installation_id, account_login, account_type, created_at)
       VALUES ($1, $2, $3, $4, 'User', $5)`,
      [`inst-${RUN}`, owner.tenantId, INSTALLATION, 'acme', new Date().toISOString()]
    );
    await c.query(
      `UPDATE spectra.projects SET source = 'github', github_repo_full_name = $1, github_installation_id = $2, default_branch = 'main', github_synced_commit = $3 WHERE id = $4 AND tenant_id = $5`,
      [REPO, INSTALLATION, BASE_SHA, projectId, owner.tenantId]
    );
  });
  const jobRunner = await import('../src/services/scan/jobRunner');
  files = jobRunner.readSnapshot(owner.tenantId, projectId).files;
  assert.ok(Object.keys(files).length > 0);
});

after(async () => {
  if (app) await app.close();
  if (owner) await dropTenant(owner.tenantId);
  await closeDatabase();
});

describe('PR acceptance tracking via closed pull_request webhooks', () => {
  test('distinguishes unedited merges (same head_sha) from edited merges (changed head_sha)', async () => {
    const opened = await dbClient.withTenant(owner.tenantId, null, () =>
      openAutomaticPullRequests({
        tenantId: owner.tenantId,
        projectId,
        files,
        repoFullName: REPO,
        installationId: INSTALLATION,
        baseSha: BASE_SHA,
        baseBranch: 'main',
        fetcher,
      })
    );
    assert.equal(opened.pullRequests.length, 2, 'vulnerable-mern opens PRs for server.js and Comment.jsx');
    const [pr1, pr2] = prs;

    // PR 1 merged with exact head_sha pushed by SPECTRA -> acceptedWithoutEdits = true
    const hook1 = await postWebhook(`${RUN}-pr1`, {
      action: 'closed',
      number: pr1.number,
      pull_request: { merged: true, merged_at: new Date().toISOString(), closed_at: new Date().toISOString(), head: { sha: pr1.sha, ref: pr1.branch } },
      repository: { full_name: REPO },
      installation: { id: Number(INSTALLATION) },
    });
    assert.equal(hook1.statusCode, 200, hook1.body);

    // PR 2 merged after human push changed head.sha -> acceptedWithoutEdits = false
    const editedSha = '9'.repeat(40);
    const hook2 = await postWebhook(`${RUN}-pr2`, {
      action: 'closed',
      number: pr2.number,
      pull_request: { merged: true, merged_at: new Date().toISOString(), closed_at: new Date().toISOString(), head: { sha: editedSha, ref: pr2.branch } },
      repository: { full_name: REPO },
      installation: { id: Number(INSTALLATION) },
    });
    assert.equal(hook2.statusCode, 200, hook2.body);

    const res = await app.inject({
      method: 'GET',
      url: `/remediation/metrics/pull-requests?projectId=${projectId}`,
      headers: { authorization: `Bearer ${ownerToken}` },
    });
    assert.equal(res.statusCode, 200, res.body);
    const metrics = JSON.parse(res.body);
    assert.equal(metrics.merged, 2);
    assert.equal(metrics.mergedWithoutEdits, 1);
    assert.equal(metrics.mergedWithEdits, 1);
    assert.equal(metrics.uneditedMergeRate, 0.5);
    assert.equal(typeof metrics.medianMinutesDetectToPr, 'number');
    assert.ok((metrics.medianMinutesDetectToPr ?? -1) >= 0);

    const byNumber = new Map<number, { acceptedWithoutEdits: boolean | null }>(
      metrics.pullRequests.map((p: { number: number; acceptedWithoutEdits: boolean | null }) => [p.number, p])
    );
    assert.equal(byNumber.get(pr1.number)?.acceptedWithoutEdits, true);
    assert.equal(byNumber.get(pr2.number)?.acceptedWithoutEdits, false);
  });
});
