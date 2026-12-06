/**
 * The Findings detail actions and the audit search behind them:
 *   - Generate fix bundle fixes the finding asked for, even one already handled, and says why when no fix applies;
 *   - the pull request button opens a real pull request for a project connected from GitHub, and for an
 *     uploaded one only describes it: no link is made up and the finding keeps its status;
 *   - "Not a problem" needs a reason, writes it to the audit chain, and can be reopened with another reason;
 *   - the audit search filters by action, resource, text and date, stays inside the tenant, and treats
 *     the text it is given as text.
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
process.env.GITHUB_APP_ID = '4242';
process.env.GITHUB_APP_PRIVATE_KEY = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

const RUN = crypto.randomBytes(4).toString('hex');
const REPO = `acme-${RUN}/shop`;
const INSTALLATION = String(800_000_000 + crypto.randomInt(0, 99_999_999));
const BASE_SHA = 'b'.repeat(40);
const SAMPLE = path.resolve(__dirname, '../../../samples/zips/vulnerable-mern.zip');

// ---- a fake GitHub, enough to open one pull request ----------------------------------------------

type Pr = { number: number; head: string; sha: string };
const prs: Pr[] = [];
const refs = new Map<string, string>();
const calls: Array<{ method: string; path: string }> = [];

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function rawPr(pr: Pr) {
  return { number: pr.number, html_url: `https://github.com/${REPO}/pull/${pr.number}`, state: 'open', merged: false, merged_at: null, closed_at: null, head: { ref: pr.head, sha: pr.sha }, base: { ref: 'main' } };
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
    const pr = { number: 7, head: body.head, sha: refs.get(body.head)! };
    prs.push(pr);
    return json(rawPr(pr), 201);
  }
  return json({ message: `fake GitHub has no ${method} ${p}` }, 404);
}

// ---- harness ------------------------------------------------------------------------------------

let app: FastifyInstance;
let owner: TestTenant;
let other: TestTenant;
let ownerToken = '';
let otherToken = '';
let viewerToken = '';
let projectId = '';
let findings: any[] = [];
let pg: typeof import('../src/db/pg');

async function signIn(t: TestTenant): Promise<string> {
  const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
  assert.equal(res.statusCode, 200, res.body);
  return JSON.parse(res.body).token as string;
}

function call(token: string, method: 'GET' | 'POST', url: string, payload?: unknown) {
  return app.inject({ method, url, headers: { authorization: `Bearer ${token}` }, payload: payload as never });
}

async function finding(id: string): Promise<any> {
  const res = await call(ownerToken, 'GET', `/findings/${id}`);
  assert.equal(res.statusCode, 200, res.body);
  return JSON.parse(res.body).finding;
}

before(async () => {
  await prepareDatabase();
  pg = await import('../src/db/pg');
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });
  owner = await createTenant('factions');
  other = await createTenant('factions-other');
  // fix_pr is a team entitlement — free plan correctly returns 402.
  const { withTenant } = await import('../src/db/client');
  const { setBillingPlan } = await import('../src/services/billing/accounts');
  await withTenant(owner.tenantId, owner.userId, () => setBillingPlan(owner.tenantId, 'team'));
  // Other tenant also on team so cross-tenant PR attempt is 404 (not free-plan 402).
  await withTenant(other.tenantId, other.userId, () => setBillingPlan(other.tenantId, 'team'));
  ownerToken = await signIn(owner);
  otherToken = await signIn(other);
  const minted = await call(ownerToken, 'POST', '/auth/tokens', { name: 'read only', role: 'viewer' });
  assert.equal(minted.statusCode, 201, minted.body);
  viewerToken = JSON.parse(minted.body).token;
  globalThis.fetch = fakeGithub as typeof fetch;

  const { payload, headers } = multipart([{ name: 'file', filename: 'vulnerable-mern.zip', data: fs.readFileSync(SAMPLE) }]);
  const uploaded = await app.inject({ method: 'POST', url: '/projects/upload', payload, headers: { ...headers, authorization: `Bearer ${ownerToken}` } });
  assert.equal(uploaded.statusCode, 200, uploaded.body.slice(0, 300));
  projectId = JSON.parse(uploaded.body).project.id;
  const scanned = await call(ownerToken, 'POST', `/projects/${projectId}/scan`);
  assert.equal(scanned.statusCode, 200, scanned.body.slice(0, 300));
  const listed = await call(ownerToken, 'GET', `/findings?projectId=${projectId}`);
  findings = JSON.parse(listed.body).findings;
  assert.ok(findings.length >= 3, 'the sample has findings to act on');
});

after(async () => {
  globalThis.fetch = realFetch;
  await app?.close();
  if (owner) await dropTenant(owner.tenantId);
  if (other) await dropTenant(other.tenantId);
  await closeDatabase();
});

// ---- tests --------------------------------------------------------------------------------------

describe('the findings queue filters', () => {
  test('severity and status take a comma list', async () => {
    const severities = [...new Set(findings.map((f) => f.severity))];
    const one = severities[0];
    const res = await call(ownerToken, 'GET', `/findings?projectId=${projectId}&severity=${one}`);
    const rows = JSON.parse(res.body).findings as any[];
    assert.ok(rows.length > 0 && rows.every((f) => f.severity === one));
    const both = await call(ownerToken, 'GET', `/findings?projectId=${projectId}&status=open,dismissed`);
    assert.equal(JSON.parse(both.body).findings.length, findings.length);
  });
});

describe('Generate fix bundle and the pull request button', () => {
  let fixable = '';

  test('a bundle is made for the finding asked for, even when it is already handled', async () => {
    const all = await call(ownerToken, 'POST', `/projects/${projectId}/remediate/bundle`, {});
    assert.equal(all.statusCode, 200, all.body);
    const bundled = JSON.parse(all.body).bundle;
    fixable = bundled.filesChanged[0].findingIds[0];
    assert.equal((await finding(fixable)).status, 'bundle_ready');

    const again = await call(ownerToken, 'POST', `/projects/${projectId}/remediate/bundle`, { findingIds: [fixable] });
    assert.equal(again.statusCode, 200, again.body);
    const files = JSON.parse(again.body).bundle.filesChanged as any[];
    assert.ok(files.length >= 1 && files.every((f) => f.findingIds.includes(fixable)), 'only the asked-for finding is in it');
  });

  test('when no fix applies, the reason comes back as a 422', async () => {
    const target = findings.find((f) => f.id !== fixable)!;
    await pg.withAdmin((c) => c.query('UPDATE spectra.findings SET file = $1 WHERE id = $2', ['does/not/exist.js', target.id]));
    const res = await call(ownerToken, 'POST', `/projects/${projectId}/remediate/bundle`, { findingIds: [target.id] });
    assert.equal(res.statusCode, 422, res.body);
    assert.match(JSON.parse(res.body).error, /No fix was generated/);
    assert.equal((await call(otherToken, 'POST', `/projects/${projectId}/remediate/bundle`, { findingIds: [fixable] })).statusCode, 404);
  });

  test('an uploaded project gets a descriptor to copy; no link is made up and the status stays', async () => {
    const res = await call(ownerToken, 'POST', `/findings/${fixable}/pull-request`, {});
    assert.equal(res.statusCode, 200, res.body);
    const out = JSON.parse(res.body);
    assert.equal(out.mode, 'descriptor');
    assert.match(out.descriptor.branch, /^aise\/fix\/f-[A-Za-z0-9_-]{4,64}$/);
    assert.match(out.descriptor.diff, /^(---|\+\+\+|@@|diff)/m);
    assert.match(out.descriptor.body, /SPECTRA never merges/);
    const after = await finding(fixable);
    assert.equal(after.status, 'bundle_ready');
    assert.equal(after.prUrl ?? null, null);
    assert.equal(calls.length, 0, 'GitHub was not called');
  });

  test('a project connected from GitHub gets a real pull request on an aise/fix branch, once', async () => {
    await pg.withAdmin((c) =>
      c.query(
        `UPDATE spectra.projects SET source = 'github', github_repo_full_name = $1, github_installation_id = $2, default_branch = 'main', github_synced_commit = $3 WHERE id = $4`,
        [REPO, INSTALLATION, BASE_SHA, projectId]
      )
    );
    assert.equal((await call(viewerToken, 'POST', `/findings/${fixable}/pull-request`, {})).statusCode, 403, 'a viewer cannot open one');
    assert.equal((await call(otherToken, 'POST', `/findings/${fixable}/pull-request`, {})).statusCode, 404);

    const res = await call(ownerToken, 'POST', `/findings/${fixable}/pull-request`, {});
    assert.equal(res.statusCode, 201, res.body);
    const out = JSON.parse(res.body);
    assert.equal(out.mode, 'pull_request');
    assert.equal(out.pullRequest.url, `https://github.com/${REPO}/pull/7`);
    assert.equal(out.pullRequest.findingId, fixable);
    assert.ok(out.pullRequest.branch.startsWith('aise/fix/'));
    assert.ok(!calls.some((c) => /merge/.test(c.path)), 'nothing was merged');
    const after = await finding(fixable);
    assert.equal(after.status, 'pr_opened');
    assert.equal(after.prUrl, out.pullRequest.url);

    const again = await call(ownerToken, 'POST', `/findings/${fixable}/pull-request`, {});
    assert.equal(again.statusCode, 200, again.body);
    assert.equal(JSON.parse(again.body).reused, true);
    assert.equal(prs.length, 1, 'the second click reused the first pull request');
  });
});

describe('Not a problem, with a reason in the audit chain', () => {
  const REASON = `Checked ${RUN}: the input is a constant from config, never user controlled.`;
  let target = '';

  test('a reason is required, a viewer cannot decide, and another tenant cannot see the finding', async () => {
    target = findings[findings.length - 1].id;
    const short = await call(ownerToken, 'POST', `/findings/${target}/decision`, { decision: 'not_a_problem', reason: 'nope' });
    assert.equal(short.statusCode, 400, short.body);
    const bad = await call(ownerToken, 'POST', `/findings/${target}/decision`, { decision: 'whatever', reason: REASON });
    assert.equal(bad.statusCode, 400, bad.body);
    assert.equal((await call(viewerToken, 'POST', `/findings/${target}/decision`, { decision: 'not_a_problem', reason: REASON })).statusCode, 403);
    assert.equal((await call(otherToken, 'POST', `/findings/${target}/decision`, { decision: 'not_a_problem', reason: REASON })).statusCode, 404);
  });

  test('the decision dismisses the finding and records who, why and what it was', async () => {
    const before = await finding(target);
    const res = await call(ownerToken, 'POST', `/findings/${target}/decision`, { decision: 'not_a_problem', reason: REASON });
    assert.equal(res.statusCode, 200, res.body);
    const decided = JSON.parse(res.body).finding;
    assert.equal(decided.status, 'dismissed');
    assert.equal(decided.decision.decision, 'not_a_problem');
    assert.equal(decided.decision.reason, REASON);
    assert.equal(decided.decision.decidedBy, owner.userId);

    assert.equal((await call(ownerToken, 'POST', `/findings/${target}/decision`, { decision: 'accepted_risk', reason: REASON })).statusCode, 409);
    assert.equal((await call(ownerToken, 'POST', `/projects/${projectId}/remediate/bundle`, { findingIds: [target] })).statusCode, 409, 'a dismissed finding is not fixed');

    const audit = JSON.parse((await call(ownerToken, 'GET', `/audit?action=finding.dismissed&resourceType=finding`)).body);
    const entry = audit.events.find((e: any) => e.resourceId === target);
    assert.ok(entry, 'the decision is in the audit log');
    assert.equal(entry.metadata.reason, REASON);
    assert.equal(entry.metadata.previousStatus, before.status);
    assert.equal(entry.actorUserId, owner.userId);
  });

  test('reopening needs a reason too, and puts the finding back where it was', async () => {
    assert.equal((await call(ownerToken, 'POST', `/findings/${target}/reopen`, { reason: 'x' })).statusCode, 400);
    const res = await call(ownerToken, 'POST', `/findings/${target}/reopen`, { reason: 'A new route now passes user input here.' });
    assert.equal(res.statusCode, 200, res.body);
    const reopened = JSON.parse(res.body).finding;
    assert.notEqual(reopened.status, 'dismissed');
    assert.equal(reopened.decision, null);
    assert.equal((await call(ownerToken, 'POST', `/findings/${target}/reopen`, { reason: 'A new route now passes user input here.' })).statusCode, 409);
    const audit = JSON.parse((await call(ownerToken, 'GET', `/audit?action=finding.reopened`)).body);
    assert.ok(audit.events.some((e: any) => e.resourceId === target && /new route/.test(e.metadata.reason)));
  });
});

describe('the audit search', () => {
  test('text matches the details, and the facets list what can be filtered on', async () => {
    const res = await call(ownerToken, 'GET', `/audit?q=${encodeURIComponent(`checked ${RUN}`)}`);
    assert.equal(res.statusCode, 200, res.body);
    const page = JSON.parse(res.body);
    assert.ok(page.total >= 1 && page.events.every((e: any) => JSON.stringify(e).toLowerCase().includes(`checked ${RUN}`)));
    assert.ok(page.facets.actions.includes('finding.dismissed'));
    assert.ok(page.facets.resourceTypes.includes('finding'));
  });

  test('another tenant finds nothing of it', async () => {
    const res = await call(otherToken, 'GET', `/audit?q=${encodeURIComponent(RUN)}`);
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(JSON.parse(res.body).total, 0);
  });

  test('the text is text: quotes and wildcards match nothing extra', async () => {
    for (const q of ["' OR 1=1 --", 'fi%ing', 'f_nding.dismissed', "'); DROP TABLE spectra.audit_log; --"]) {
      const res = await call(ownerToken, 'GET', `/audit?q=${encodeURIComponent(q)}`);
      assert.equal(res.statusCode, 200, res.body);
      assert.equal(JSON.parse(res.body).total, 0, `${q} matched as a pattern`);
    }
    assert.ok(JSON.parse((await call(ownerToken, 'GET', '/audit')).body).total > 0, 'the log is still there');
  });

  test('sort, dates, paging and bad input', async () => {
    const asc = JSON.parse((await call(ownerToken, 'GET', '/audit?sort=asc&limit=500')).body).events as any[];
    const desc = JSON.parse((await call(ownerToken, 'GET', '/audit?sort=desc&limit=500')).body).events as any[];
    assert.deepEqual(asc.map((e) => e.id), desc.map((e) => e.id).reverse());
    const page2 = JSON.parse((await call(ownerToken, 'GET', '/audit?sort=asc&limit=2&offset=2')).body).events as any[];
    assert.deepEqual(page2.map((e) => e.id), asc.slice(2, 4).map((e) => e.id));

    const today = new Date().toISOString().slice(0, 10);
    assert.ok(JSON.parse((await call(ownerToken, 'GET', `/audit?from=${today}&to=${today}`)).body).total > 0, 'to includes the whole day');
    assert.equal(JSON.parse((await call(ownerToken, 'GET', '/audit?to=2000-01-01')).body).total, 0);
    assert.equal(JSON.parse((await call(ownerToken, 'GET', `/audit?actor=${owner.userId}&action=finding.dismissed`)).body).total, 1);

    assert.equal((await call(ownerToken, 'GET', '/audit?sort=sideways')).statusCode, 400);
    assert.equal((await call(ownerToken, 'GET', '/audit?from=not-a-date')).statusCode, 400);
    assert.equal((await call(viewerToken, 'GET', '/audit')).statusCode, 403, 'a viewer has no audit.read');
  });
});
