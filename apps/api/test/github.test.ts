/**
 * T-P1-GH and T-P1-PR: what arrives from GitHub is checked before it is believed, and what goes
 * back is only ever about what the change introduced.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, describe, test } from 'node:test';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import type { NormalisedFinding } from '../src/services/scan/store';

type Mods = {
  webhook: typeof import('../src/services/github/webhook');
  app: typeof import('../src/services/github/app');
  checks: typeof import('../src/services/github/checks');
  pg: typeof import('../src/db/pg');
};

let m: Mods;
let tenant: TestTenant;
const SECRET = 'a-webhook-secret-for-the-test';

function finding(overrides: Partial<NormalisedFinding> & { fingerprint: string }): NormalisedFinding {
  return {
    kind: 'sast',
    ruleId: 'aise.javascript.sqli.tainted-sql-string',
    title: 'SQL query built from untrusted input',
    message: 'Untrusted input reaches a SQL query that is built by joining strings.',
    remediation: 'Pass values as parameters.',
    cwe: [89],
    owasp: ['A05:2025 - Injection'],
    severity: 'critical',
    confidence: 'high',
    occurrence: { path: 'src/server.js', startLine: 12, endLine: 12, snippet: 'db.query(...)', trace: [] },
    ...overrides,
  };
}

before(async () => {
  await prepareDatabase();
  m = {
    webhook: await import('../src/services/github/webhook'),
    app: await import('../src/services/github/app'),
    checks: await import('../src/services/github/checks'),
    pg: await import('../src/db/pg'),
  };
  tenant = await createTenant('github');
});

after(async () => {
  if (tenant) await dropTenant(tenant.tenantId);
  await closeDatabase();
});

describe('T-P1-GH webhooks', () => {
  const body = JSON.stringify({ hello: 'world' });

  test('T-P1-GH-01 a valid signature is accepted', () => {
    const signature = m.webhook.signPayload(body, SECRET);
    assert.deepEqual(m.webhook.verifySignature(body, signature, SECRET), { ok: true });
  });

  test('T-P1-GH-02 a tampered body, a missing signature and a SHA-1 signature are all refused', () => {
    const signature = m.webhook.signPayload(body, SECRET);

    assert.equal(m.webhook.verifySignature(`${body} `, signature, SECRET).ok, false);
    assert.equal(m.webhook.verifySignature(body, undefined, SECRET).ok, false);
    assert.equal(m.webhook.verifySignature(body, signature, 'the-wrong-secret').ok, false);

    const sha1 = `sha1=${crypto.createHmac('sha1', SECRET).update(body).digest('hex')}`;
    const refused = m.webhook.verifySignature(body, sha1, SECRET);
    assert.equal(refused.ok, false);
    assert.match(refused.reason ?? '', /sha1/);

    // A signature of the right length but the wrong value is still refused.
    const wrong = `sha256=${'0'.repeat(64)}`;
    assert.equal(m.webhook.verifySignature(body, wrong, SECRET).ok, false);
  });

  test('T-P1-GH-03 a redelivered webhook is handled once', async () => {
    const deliveryId = `delivery-${crypto.randomUUID()}`;
    assert.equal(await m.webhook.claimDelivery(deliveryId, 'push'), true, 'the first delivery is ours to handle');
    assert.equal(await m.webhook.claimDelivery(deliveryId, 'push'), false, 'the redelivery is not');
    assert.equal(await m.webhook.claimDelivery(`${deliveryId}-other`, 'push'), true);
  });

  test('T-P1-GH-04 the App assertion says who it is and lasts under ten minutes', () => {
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();

    const token = m.app.createAppJwt({ appId: '123456', privateKey: pem });
    const payload = m.app.decodeJwtPayload(token) as { iss: string; iat: number; exp: number };

    assert.equal(payload.iss, '123456');
    assert.ok(payload.exp - payload.iat <= 600, 'ten minutes at the outside');
    assert.ok(payload.iat <= Math.floor(Date.now() / 1000), 'issued now or a moment ago');

    // And it really is signed by that key.
    const [header, body64, signature] = token.split('.');
    const verified = crypto.verify(
      'RSA-SHA256',
      Buffer.from(`${header}.${body64}`),
      privateKey,
      Buffer.from(signature.replace(/-/g, '+').replace(/_/g, '/'), 'base64')
    );
    assert.equal(verified, true);
  });

  test('T-P1-GH-05 an installation token is asked for one repository, with the least access', () => {
    const request = m.app.installationTokenBody({
      installationId: '42',
      repositories: ['acme/shop'],
      permissions: m.app.SCAN_PERMISSIONS,
    });

    assert.deepEqual(request.repositories, ['acme/shop']);
    assert.deepEqual(request.permissions, { contents: 'read', metadata: 'read', pull_requests: 'write', checks: 'write' });
    assert.ok(!('administration' in request.permissions));
    assert.throws(() => m.app.installationTokenBody({ installationId: '42', repositories: [], permissions: {} }), /name the repository/);
  });

  test('T-P1-GH-07 the rate limit is respected before it runs out', () => {
    const now = Date.parse('2026-09-24T10:00:00Z');
    const resetAt = Math.floor(now / 1000) + 300;

    assert.equal(m.app.backoffMs({ remaining: 4000, limit: 5000, resetAt }, { now }), 0, 'plenty left');
    assert.equal(m.app.backoffMs({ remaining: 20, limit: 5000, resetAt }, { now }), 300_000, 'nearly out: wait for the reset');
    assert.equal(m.app.backoffMs(null, { now }), 0);

    const headers = { 'x-ratelimit-remaining': '17', 'x-ratelimit-limit': '5000', 'x-ratelimit-reset': String(resetAt) };
    assert.deepEqual(m.app.readRateLimit(headers), { remaining: 17, limit: 5000, resetAt });
  });

  test('T-P1-GH-09 an installation can be found before the tenant is known, and only that one', async () => {
    const installationId = `inst-${Date.now()}`;
    await m.pg.withTenant(tenant.tenantId, tenant.userId, () =>
      m.pg.exec(
        `INSERT INTO github_installations (id, tenant_id, installation_id, account_login, account_type, created_at)
         VALUES ($1, $2, $3, 'acme', 'Organization', $4)`,
        [`gi-${installationId}`, tenant.tenantId, installationId, new Date().toISOString()]
      )
    );

    const found = await m.webhook.lookupInstallation(installationId);
    assert.ok(found, 'the installation is found with no tenant set');
    assert.equal(found!.tenantId, tenant.tenantId);
    assert.equal(found!.accountLogin, 'acme');

    assert.equal(await m.webhook.lookupInstallation('inst-that-does-not-exist'), null);

    // Without the lookup function, a tenantless transaction sees nothing at all.
    const direct = await m.pg.withoutTenant(null, () => m.pg.q('SELECT id FROM github_installations'));
    assert.deepEqual(direct, [], 'the table itself stays closed');
  });

  test('an event becomes an intention, and only the events worth scanning do', () => {
    const push = m.webhook.interpret('push', {
      after: 'a'.repeat(40),
      ref: 'refs/heads/main',
      repository: { full_name: 'acme/shop', default_branch: 'main' },
      installation: { id: 42 },
    });
    assert.deepEqual(push, {
      kind: 'scan',
      installationId: '42',
      repoFullName: 'acme/shop',
      commitSha: 'a'.repeat(40),
      ref: 'refs/heads/main',
      trigger: 'push',
      prNumber: null,
      isDefaultBranch: true,
    });

    const branch = m.webhook.interpret('push', {
      after: 'b'.repeat(40),
      ref: 'refs/heads/feature',
      repository: { full_name: 'acme/shop', default_branch: 'main' },
      installation: { id: 42 },
    });
    assert.equal((branch as { isDefaultBranch: boolean }).isDefaultBranch, false);

    const deleted = m.webhook.interpret('push', {
      after: '0'.repeat(40),
      deleted: true,
      ref: 'refs/heads/gone',
      repository: { full_name: 'acme/shop' },
      installation: { id: 42 },
    });
    assert.equal(deleted.kind, 'ignore');

    const pr = m.webhook.interpret('pull_request', {
      action: 'synchronize',
      number: 7,
      pull_request: { head: { sha: 'c'.repeat(40), ref: 'feature' }, base: { ref: 'main' } },
      repository: { full_name: 'acme/shop', default_branch: 'main' },
      installation: { id: 42 },
    });
    assert.equal(pr.kind, 'scan');
    assert.equal((pr as { prNumber: number }).prNumber, 7);
    assert.equal((pr as { isDefaultBranch: boolean }).isDefaultBranch, false);

    assert.equal(m.webhook.interpret('pull_request', { action: 'labeled' }).kind, 'ignore');
    assert.equal(m.webhook.interpret('ping', {}).kind, 'ignore');
    assert.equal(m.webhook.interpret('star', {}).kind, 'ignore');

    const installed = m.webhook.interpret('installation', {
      action: 'created',
      installation: { id: 42, account: { login: 'acme', type: 'Organization' } },
      repositories: [{ full_name: 'acme/shop' }],
    });
    assert.equal(installed.kind, 'installation');
    assert.deepEqual((installed as { repositories: string[] }).repositories, ['acme/shop']);
  });

  test('a tarball is only ever requested for a real repository at a real commit', () => {
    assert.equal(
      m.app.tarballUrl('acme/shop', 'a'.repeat(40)),
      `https://api.github.com/repos/acme/shop/tarball/${'a'.repeat(40)}`
    );
    assert.throws(() => m.app.tarballUrl('acme/shop; rm -rf /', 'a'.repeat(40)), /not a repository name/);
    assert.throws(() => m.app.tarballUrl('acme/shop', '../../etc/passwd'), /not a commit/);
  });
});

describe('T-P1-PR what a pull request is told', () => {
  const headSha = 'd'.repeat(40);

  test('T-P1-PR-01 a pull request with no new findings passes quietly', () => {
    const existing = finding({ fingerprint: 'fp-existing' });
    const feedback = m.checks.buildPullRequestFeedback({
      headSha,
      findings: [existing],
      baseline: new Set(['fp-existing']),
    });

    assert.equal(feedback.checkRun.conclusion, 'success');
    assert.deepEqual(feedback.comments, []);
    assert.deepEqual(feedback.checkRun.output.annotations, []);
    assert.match(feedback.checkRun.output.summary, /no new security findings/i);
  });

  test('T-P1-PR-02 a pull request that adds an injection gets one annotation and one comment', () => {
    const feedback = m.checks.buildPullRequestFeedback({
      headSha,
      findings: [finding({ fingerprint: 'fp-existing' }), finding({ fingerprint: 'fp-new', occurrence: { path: 'src/new.js', startLine: 9, endLine: 9 } })],
      baseline: new Set(['fp-existing']),
    });

    assert.equal(feedback.newFingerprints.length, 1);
    assert.equal(feedback.checkRun.output.annotations.length, 1);
    assert.equal(feedback.checkRun.output.annotations[0].path, 'src/new.js');
    assert.equal(feedback.checkRun.output.annotations[0].annotation_level, 'failure');
    assert.equal(feedback.comments.length, 1);
    assert.match(feedback.comments[0].body, /SQL query built from untrusted input/);
    assert.match(feedback.comments[0].body, /What to do/);
    assert.equal(feedback.checkRun.conclusion, 'failure');
  });

  test('T-P1-PR-03 a second push does not comment on the same finding again', () => {
    const findings = [finding({ fingerprint: 'fp-new' })];
    const first = m.checks.buildPullRequestFeedback({ headSha, findings, baseline: new Set() });
    assert.equal(first.comments.length, 1);

    const second = m.checks.buildPullRequestFeedback({
      headSha: 'e'.repeat(40),
      findings,
      baseline: new Set(),
      alreadyCommented: new Set(['fp-new']),
    });
    assert.deepEqual(second.comments, [], 'it was said once');
    assert.equal(second.checkRun.output.annotations.length, 1, 'the annotation stays, because it does not notify anyone');
  });

  test('T-P1-PR-04 a pull request that fixes something says so', () => {
    const feedback = m.checks.buildPullRequestFeedback({
      headSha,
      findings: [],
      baseline: new Set(['fp-old']),
      fixedFingerprints: ['fp-old'],
    });

    assert.equal(feedback.fixedCount, 1);
    assert.match(feedback.checkRun.output.summary, /fixes 1 existing issue/);
    assert.equal(feedback.checkRun.conclusion, 'success');
  });

  test('medium and low findings are annotated but not commented on', () => {
    const feedback = m.checks.buildPullRequestFeedback({
      headSha,
      findings: [
        finding({ fingerprint: 'fp-medium', severity: 'medium' }),
        finding({ fingerprint: 'fp-low', severity: 'low', occurrence: { path: 'src/a.js', startLine: 3, endLine: 3 } }),
      ],
      baseline: new Set(),
    });

    assert.equal(feedback.checkRun.output.annotations.length, 2);
    assert.deepEqual(feedback.comments, [], 'only high and critical are worth a notification');
    assert.equal(feedback.checkRun.conclusion, 'neutral');
    assert.deepEqual(
      feedback.checkRun.output.annotations.map((a) => a.annotation_level),
      ['warning', 'notice']
    );
  });

  test('a finding with no line, such as a dependency, is summarised rather than annotated', () => {
    const feedback = m.checks.buildPullRequestFeedback({
      headSha,
      findings: [
        finding({
          fingerprint: 'fp-dep',
          kind: 'dependency',
          ruleId: 'aise.dependency.known-vulnerability',
          occurrence: { path: 'package-lock.json', startLine: 0, endLine: 0 },
        }),
      ],
      baseline: new Set(),
    });

    assert.deepEqual(feedback.checkRun.output.annotations, [], 'there is no line to point at');
    assert.deepEqual(feedback.comments, []);
    assert.match(feedback.checkRun.output.summary, /1 new finding/);
    assert.equal(feedback.checkRun.conclusion, 'failure');
  });

  test('a hundred new findings do not become a hundred notifications', () => {
    const many = Array.from({ length: 100 }, (_, i) =>
      finding({ fingerprint: `fp-${i}`, occurrence: { path: `src/file-${i}.js`, startLine: i + 1, endLine: i + 1 } })
    );
    const feedback = m.checks.buildPullRequestFeedback({ headSha, findings: many, baseline: new Set() });

    assert.equal(feedback.newFingerprints.length, 100);
    assert.equal(feedback.checkRun.output.annotations.length, 50, 'GitHub takes fifty at a time');
    assert.equal(feedback.comments.length, 10, 'and ten comments is already a lot');
  });
});
