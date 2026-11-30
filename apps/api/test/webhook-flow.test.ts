/**
 * The loop a push actually takes: a signed webhook becomes a queued scan, the scan runs, and the
 * findings appear for that tenant and nobody else.
 *
 * GitHub itself is not involved: the event is signed with the same secret the receiver checks, and
 * the repository content is the snapshot on disk, which is what a fetched tarball becomes anyway.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { artifactsDir, closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

type Mods = {
  pg: typeof import('../src/db/pg');
  webhook: typeof import('../src/services/github/webhook');
  runner: typeof import('../src/services/scan/jobRunner');
  store: typeof import('../src/services/scan/store');
};

let m: Mods;
let app: FastifyInstance;
let tenant: TestTenant;
let projectId = '';
const SECRET = 'webhook-secret-for-the-flow-test';
/** Delivery ids are remembered for ever, on purpose, so each run needs its own. */
const RUN = Math.random().toString(36).slice(2, 10);
const delivery = (name: string) => `${RUN}-${name}`;
const REPO = 'acme/shop';
const COMMIT = 'a'.repeat(40);

const VULNERABLE = `
const express = require('express');
const app = express();

app.get('/users', (req, res) => {
  const id = req.query.id;
  db.query('SELECT * FROM users WHERE id = ' + id, (err, rows) => res.json(rows));
});
`;

async function post(payload: unknown, event: string, deliveryId: string) {
  const raw = JSON.stringify(payload);
  return app.inject({
    method: 'POST',
    url: '/webhooks/github',
    headers: {
      'content-type': 'application/json',
      'x-github-event': event,
      'x-github-delivery': deliveryId,
      'x-hub-signature-256': m.webhook.signPayload(raw, SECRET),
    },
    payload: raw,
  });
}

before(async () => {
  process.env.GITHUB_WEBHOOK_SECRET = SECRET;
  await prepareDatabase();
  m = {
    pg: await import('../src/db/pg'),
    webhook: await import('../src/services/github/webhook'),
    runner: await import('../src/services/scan/jobRunner'),
    store: await import('../src/services/scan/store'),
  };
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });

  tenant = await createTenant('webhook');
  projectId = `p-${tenant.slug}`;
  const installationId = `inst-${tenant.slug}`;
  const now = new Date().toISOString();

  await m.pg.withTenant(tenant.tenantId, tenant.userId, async () => {
    await m.pg.exec(
      `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend,
                             github_repo_full_name, installation_id, default_branch, created_at, updated_at)
       VALUES ($1, $2, 'shop', 'github', 'git_pr', 'node', 'react', $3, $4, 'main', $5, $5)`,
      [projectId, tenant.tenantId, REPO, installationId, now]
    );
    await m.pg.exec(
      `INSERT INTO github_installations (id, tenant_id, installation_id, account_login, account_type, created_at)
       VALUES ($1, $2, $3, 'acme', 'Organization', $4)`,
      [`gi-${tenant.slug}`, tenant.tenantId, installationId, now]
    );
  });

  // The snapshot a fetch would have produced.
  const source = path.join(artifactsDir, tenant.tenantId, projectId, 'src');
  fs.mkdirSync(path.join(source, 'src'), { recursive: true });
  fs.writeFileSync(path.join(source, 'src', 'server.js'), VULNERABLE);
  fs.writeFileSync(path.join(source, 'package.json'), '{"name":"shop","version":"1.0.0"}');
});

after(async () => {
  await app?.close();
  // Delivery ids are global by design; this run cleans up after itself.
  await m.pg.withoutTenant(null, () => m.pg.exec('DELETE FROM webhook_deliveries WHERE delivery_id LIKE $1', [`${RUN}-%`]));
  if (tenant) await dropTenant(tenant.tenantId);
  await closeDatabase();
  delete process.env.GITHUB_WEBHOOK_SECRET;
});

describe('a push, from webhook to findings', () => {
  test('an unsigned event is refused before anything happens', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: { 'content-type': 'application/json', 'x-github-event': 'push', 'x-github-delivery': delivery('unsigned') },
      payload: JSON.stringify({ after: COMMIT }),
    });
    assert.equal(res.statusCode, 401);

    const queued = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.pg.q('SELECT id FROM jobs WHERE tenant_id = $1', [tenant.tenantId])
    );
    assert.deepEqual(queued, [], 'nothing was queued');
  });

  test('a signed push queues exactly one scan, and a redelivery queues none', async () => {
    const payload = {
      after: COMMIT,
      ref: 'refs/heads/main',
      repository: { full_name: REPO, default_branch: 'main' },
      installation: { id: `inst-${tenant.slug}` },
    };

    const first = await post(payload, 'push', delivery('push'));
    assert.equal(first.statusCode, 200, first.body);
    assert.equal(JSON.parse(first.body).queued, true);

    const again = await post(payload, 'push', delivery('push'));
    assert.equal(again.statusCode, 200);
    assert.match(JSON.parse(again.body).note ?? '', /already handled/);

    const jobs = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.pg.q<{ id: string; type: string; status: string }>('SELECT id, type, status FROM jobs WHERE tenant_id = $1', [
        tenant.tenantId,
      ])
    );
    assert.equal(jobs.length, 1, 'one job for one push, however many times it is delivered');
    assert.equal(jobs[0].type, 'scan');
    assert.equal(jobs[0].status, 'queued');
  });

  test('the queued scan runs, and its findings belong to that tenant', async () => {
    const done = (await m.runner.drainScanJobs(10)).filter((r) => r.tenantId === tenant.tenantId);
    assert.equal(done.length, 1);
    assert.equal(done[0].handled, true, done[0].reason ?? '');
    assert.ok(done[0].scanId);

    const findings = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.store.listFindings(tenant.tenantId, { projectId })
    );
    assert.ok(findings.some((f) => f.ruleId === 'aise.javascript.sqli.tainted-sql-string'), 'the injection was found');
    assert.ok(findings.every((f) => f.status === 'open'));

    const scan = await m.pg.withTenant(tenant.tenantId, tenant.userId, () => m.store.getScan(tenant.tenantId, done[0].scanId!));
    assert.equal(scan!.status, 'completed');
    assert.equal(scan!.commitSha, COMMIT);
    assert.equal(scan!.trigger, 'push');
    assert.equal(scan!.isDefaultBranch, true);

    const jobs = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.pg.q<{ status: string }>('SELECT status FROM jobs WHERE tenant_id = $1', [tenant.tenantId])
    );
    assert.equal(jobs[0].status, 'completed');
  });

  test('an event for an installation nobody has connected is accepted and ignored', async () => {
    const res = await post(
      {
        after: 'b'.repeat(40),
        ref: 'refs/heads/main',
        repository: { full_name: 'someone/else', default_branch: 'main' },
        installation: { id: 'inst-unknown' },
      },
      'push',
      delivery('unknown')
    );

    assert.equal(res.statusCode, 202);
    assert.match(JSON.parse(res.body).note, /not connected to a tenant/);
  });

  test('a pull request event queues a scan that is not on the default branch', async () => {
    const res = await post(
      {
        action: 'synchronize',
        number: 12,
        pull_request: { head: { sha: 'c'.repeat(40), ref: 'feature' }, base: { ref: 'main' } },
        repository: { full_name: REPO, default_branch: 'main' },
        installation: { id: `inst-${tenant.slug}` },
      },
      'pull_request',
      delivery('pr')
    );
    assert.equal(res.statusCode, 200, res.body);

    const done = (await m.runner.drainScanJobs(10)).filter((r) => r.tenantId === tenant.tenantId);
    assert.equal(done.length, 1);
    assert.equal(done[0].handled, true, done[0].reason ?? '');

    const scan = await m.pg.withTenant(tenant.tenantId, tenant.userId, () => m.store.getScan(tenant.tenantId, done[0].scanId!));
    assert.equal(scan!.trigger, 'pull_request');
    assert.equal(scan!.prNumber, 12);
    assert.equal(scan!.isDefaultBranch, false);
  });

  test('a job for a project with no snapshot fails with a reason a person can act on', async () => {
    const emptyProject = `p-empty-${tenant.slug}`;
    const now = new Date().toISOString();
    await m.pg.withTenant(tenant.tenantId, tenant.userId, async () => {
      await m.pg.exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, created_at, updated_at)
         VALUES ($1, $2, 'empty', 'github', 'git_pr', 'node', 'react', $3, $3)`,
        [emptyProject, tenant.tenantId, now]
      );
      await m.pg.exec(
        `INSERT INTO jobs (id, tenant_id, type, payload_json, status, created_at, updated_at)
         VALUES ($1, $2, 'scan', $3, 'queued', $4, $4)`,
        [
          `job-empty-${tenant.slug}`,
          tenant.tenantId,
          JSON.stringify({ projectId: emptyProject, repoFullName: REPO, commitSha: 'd'.repeat(40), trigger: 'push' }),
          now,
        ]
      );
    });

    const done = (await m.runner.drainScanJobs(10)).filter((r) => r.tenantId === tenant.tenantId);
    const failed = done.find((r) => !r.handled);
    assert.ok(failed, 'the job was taken and reported');
    assert.match(failed!.reason ?? '', /installation token|no source/);

    const job = await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.pg.q1<{ status: string; error: string }>('SELECT status, error FROM jobs WHERE id = $1', [`job-empty-${tenant.slug}`])
    );
    assert.equal(job!.status, 'failed');
    assert.ok(job!.error.length > 10, 'and the reason is on the job');
  });

  test('pretty-printed GitHub webhook payload verifies over raw bytes', async () => {
    const raw = JSON.stringify(
      {
        after: COMMIT,
        ref: 'refs/heads/main',
        repository: { full_name: REPO, default_branch: 'main' },
        installation: { id: `inst-${tenant.slug}` },
      },
      null,
      2
    );
    const res = await app.inject({
      method: 'POST',
      url: '/webhooks/github',
      headers: {
        'content-type': 'application/json',
        'x-github-event': 'push',
        'x-github-delivery': delivery('formatted-json'),
        'x-hub-signature-256': m.webhook.signPayload(raw, SECRET),
      },
      payload: raw,
    });
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(JSON.parse(res.body).queued, true);
    await m.runner.drainScanJobs(10);
  });
});
