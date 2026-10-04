/**
 * T-P1-LC: a finding has a life longer than one scan.
 *
 * It appears, it stays the same finding while the code around it moves, it is marked fixed when it
 * leaves the main branch, it reopens if it comes back, and a decision a person made about it is not
 * undone by the next scan.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

type Mods = {
  pg: typeof import('../src/db/pg');
  store: typeof import('../src/services/scan/store');
  pipeline: typeof import('../src/services/scan/pipeline');
  audit: typeof import('../src/services/audit');
  risk: typeof import('../src/services/scan/risk');
};

let m: Mods;
let tenant: TestTenant;
let other: TestTenant;
let projectId = '';

const VULNERABLE = `
const express = require('express');
const app = express();

app.get('/users', (req, res) => {
  const id = req.query.id;
  db.query('SELECT * FROM users WHERE id = ' + id, (err, rows) => res.json(rows));
});
`;

const FIXED = `
const express = require('express');
const app = express();

app.get('/users', (req, res) => {
  const id = req.query.id;
  db.query('SELECT * FROM users WHERE id = $1', [id], (err, rows) => res.json(rows));
});
`;

const inTenant = <T>(fn: () => Promise<T>, who: TestTenant = tenant): Promise<T> =>
  m.pg.withTenant(who.tenantId, who.userId, fn);

async function scan(files: Record<string, string>, opts: { commit: string; isDefaultBranch?: boolean; trigger?: 'push' | 'pull_request'; prNumber?: number }) {
  return inTenant(() =>
    m.pipeline.runScan({
      tenantId: tenant.tenantId,
      projectId,
      projectName: 'demo',
      commitSha: opts.commit,
      trigger: opts.trigger ?? 'push',
      prNumber: opts.prNumber ?? null,
      isDefaultBranch: opts.isDefaultBranch ?? true,
      files,
      actorUserId: tenant.userId,
    })
  );
}

before(async () => {
  await prepareDatabase();
  m = {
    pg: await import('../src/db/pg'),
    store: await import('../src/services/scan/store'),
    pipeline: await import('../src/services/scan/pipeline'),
    audit: await import('../src/services/audit'),
    risk: await import('../src/services/scan/risk'),
  };

  tenant = await createTenant('scan');
  other = await createTenant('scan-other');
  projectId = `p-${tenant.slug}`;

  const now = new Date().toISOString();
  await inTenant(() =>
    m.pg.exec(
      `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
       VALUES ($1, $2, 'demo', 'github', 'git_pr', 'node', 'react', 'main', $3, $3)`,
      [projectId, tenant.tenantId, now]
    )
  );
});

after(async () => {
  if (tenant) await dropTenant(tenant.tenantId);
  if (other) await dropTenant(other.tenantId);
  await closeDatabase();
});

describe('T-P1-LC the life of a finding', () => {
  test('a scan records what it found, with an identity and a score', async () => {
    const summary = await scan({ 'src/server.js': VULNERABLE, 'package.json': '{"name":"demo"}' }, { commit: 'a'.repeat(40) });

    assert.equal(summary.scan.status, 'completed');
    assert.ok(summary.counts.total >= 2, 'the injection and the missing lockfile');
    assert.equal(summary.counts.new, summary.counts.total, 'the first scan is all new');

    const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
    const sqli = findings.find((f) => f.ruleId === 'aise.javascript.sqli.tainted-sql-string');
    assert.ok(sqli, 'the SQL injection was recorded');
    assert.equal(sqli!.status, 'open');
    assert.equal(sqli!.occurrence?.path, 'src/server.js');
    assert.ok(sqli!.occurrence!.startLine > 0);
    assert.ok(Number((sqli!.risk as { score?: number }).score) > 0, 'it carries a risk score');
    assert.ok(String((sqli!.risk as { why?: string }).why).length > 10, 'and the reason for it');
    assert.ok(findings.some((f) => f.kind === 'hygiene'), 'the missing lockfile is a hygiene finding');
  });

  test('scanning the same code again keeps the same finding', async () => {
    const before = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
    const summary = await scan({ 'src/server.js': VULNERABLE, 'package.json': '{"name":"demo"}' }, { commit: 'b'.repeat(40) });
    const after = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));

    assert.equal(summary.counts.new, 0, 'nothing is new the second time');
    assert.equal(after.length, before.length);
    assert.deepEqual(after.map((f) => f.id).sort(), before.map((f) => f.id).sort(), 'the same rows, not new ones');
  });

  test('moving the code down the file does not make it a new finding', async () => {
    const padded = `// a comment\n// another comment\n${VULNERABLE}`;
    const summary = await scan({ 'src/server.js': padded, 'package.json': '{"name":"demo"}' }, { commit: 'c'.repeat(40) });
    assert.equal(summary.counts.new, 0, 'the fingerprint survived the move');

    const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
    const sqli = findings.find((f) => f.ruleId === 'aise.javascript.sqli.tainted-sql-string')!;
    assert.equal(sqli.status, 'open');
    assert.ok(sqli.occurrence!.startLine > 6, 'and the occurrence moved with the code');
  });

  test('T-P1-LC-01 a finding that leaves the main branch is marked fixed, and audited', async () => {
    await scan({ 'src/server.js': FIXED, 'package.json': '{"name":"demo"}' }, { commit: 'd'.repeat(40) });

    const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
    const sqli = findings.find((f) => f.ruleId === 'aise.javascript.sqli.tainted-sql-string')!;
    assert.equal(sqli.status, 'fixed');

    const trail = await inTenant(() => m.audit.listAudit(tenant.tenantId, 100));
    const entry = trail.find((e) => e.action === 'finding.fixed' && e.resourceId === sqli.id);
    assert.ok(entry, 'the trail says it was fixed');
    assert.equal(entry!.actorType, 'system');
  });

  test('T-P1-LC-02 a finding that comes back reopens, and the trail says it regressed', async () => {
    const summary = await scan({ 'src/server.js': VULNERABLE, 'package.json': '{"name":"demo"}' }, { commit: 'e'.repeat(40) });
    assert.equal(summary.counts.new, 0, 'it is the same finding, not a new one');

    const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
    const sqli = findings.find((f) => f.ruleId === 'aise.javascript.sqli.tainted-sql-string')!;
    assert.equal(sqli.status, 'open');

    const trail = await inTenant(() => m.audit.listAudit(tenant.tenantId, 100));
    assert.ok(trail.some((e) => e.action === 'finding.regressed' && e.resourceId === sqli.id));
  });

  test('T-P1-LC-03 a false positive sticks, and the next scan does not undo it', async () => {
    const before = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
    const sqli = before.find((f) => f.ruleId === 'aise.javascript.sqli.tainted-sql-string')!;

    const updated = await inTenant(() =>
      m.store.changeFindingStatus({
        tenantId: tenant.tenantId,
        userId: tenant.userId,
        findingId: sqli.id,
        status: 'false_positive',
        reason: 'the identifier is validated by the router before this handler runs',
      })
    );
    assert.equal(updated.status, 'false_positive');
    assert.match(updated.statusReason ?? '', /validated/);

    await scan({ 'src/server.js': VULNERABLE, 'package.json': '{"name":"demo"}' }, { commit: 'f'.repeat(40) });
    const after = await inTenant(() => m.store.getFinding(tenant.tenantId, sqli.id));
    assert.equal(after!.status, 'false_positive', 'the decision survived the scan');

    const trail = await inTenant(() => m.audit.listAudit(tenant.tenantId, 100));
    assert.ok(trail.some((e) => e.action === 'finding.false_positive' && e.resourceId === sqli.id));
  });

  test('a decision that hides a finding needs a reason', async () => {
    const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
    const target = findings.find((f) => f.kind === 'hygiene')!;

    await assert.rejects(
      () =>
        inTenant(() =>
          m.store.changeFindingStatus({
            tenantId: tenant.tenantId,
            userId: tenant.userId,
            findingId: target.id,
            status: 'false_positive',
            reason: '',
          })
        ),
      /needs a reason/
    );

    await assert.rejects(
      () =>
        inTenant(() =>
          m.store.changeFindingStatus({
            tenantId: tenant.tenantId,
            userId: tenant.userId,
            findingId: target.id,
            status: 'accepted_risk',
            reason: 'we will do this next quarter',
          })
        ),
      /needs a date/
    );

    await assert.rejects(
      () =>
        inTenant(() =>
          m.store.changeFindingStatus({
            tenantId: tenant.tenantId,
            userId: tenant.userId,
            findingId: target.id,
            status: 'accepted_risk',
            reason: 'we will do this next quarter',
            acceptedUntil: new Date(Date.now() + 400 * 86_400_000).toISOString(),
          })
        ),
      /at most a year/
    );
  });

  test('T-P1-LC-04 an accepted risk comes back when its date passes', async () => {
    const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
    const target = findings.find((f) => f.kind === 'hygiene')!;

    const accepted = await inTenant(() =>
      m.store.changeFindingStatus({
        tenantId: tenant.tenantId,
        userId: tenant.userId,
        findingId: target.id,
        status: 'accepted_risk',
        reason: 'the lockfile is added in the next release',
        acceptedUntil: new Date(Date.now() + 7 * 86_400_000).toISOString(),
      })
    );
    assert.equal(accepted.status, 'accepted_risk');
    assert.ok(accepted.acceptedUntil);

    // Nothing expires while the date is in the future.
    assert.equal(await inTenant(() => m.store.expireAcceptedRisks(tenant.tenantId)), 0);
    assert.equal((await inTenant(() => m.store.getFinding(tenant.tenantId, target.id)))!.status, 'accepted_risk');

    // Move the date into the past, the way tomorrow would.
    await inTenant(() =>
      m.pg.exec(`UPDATE scan_findings SET accepted_until = $1 WHERE id = $2 AND tenant_id = $3`, [
        new Date(Date.now() - 1000).toISOString(),
        target.id,
        tenant.tenantId,
      ])
    );

    assert.equal(await inTenant(() => m.store.expireAcceptedRisks(tenant.tenantId)), 1);
    const after = await inTenant(() => m.store.getFinding(tenant.tenantId, target.id));
    assert.equal(after!.status, 'open');
    assert.equal(after!.acceptedUntil, null);

    const trail = await inTenant(() => m.audit.listAudit(tenant.tenantId, 200));
    assert.ok(trail.some((e) => e.action === 'finding.acceptance_expired' && e.resourceId === target.id));
  });

  test('a pull request scan does not mark anything fixed', async () => {
    const before = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId, status: 'open' }));
    await scan({ 'src/other.js': 'const a = 1;\n' }, { commit: '1'.repeat(40), isDefaultBranch: false, trigger: 'pull_request', prNumber: 7 });
    const after = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId, status: 'open' }));

    assert.equal(after.length, before.length, 'one branch says nothing about the others');
  });

  test('a scan of another tenant is invisible here', async () => {
    const mine = await inTenant(() => m.store.listFindings(tenant.tenantId, {}));
    assert.ok(mine.length > 0);

    const theirs = await m.pg.withTenant(other.tenantId, other.userId, () => m.store.listFindings(other.tenantId, {}));
    assert.deepEqual(theirs, []);

    const byIdFromOtherTenant = await m.pg.withTenant(other.tenantId, other.userId, () =>
      m.store.getFinding(other.tenantId, mine[0].id)
    );
    assert.equal(byIdFromOtherTenant, null, 'an identifier from another tenant finds nothing');
  });

  test('the risk score orders the list the way a person would', () => {
    const malicious = m.risk.scoreFinding({
      severity: 'critical',
      confidence: 'high',
      kind: 'dependency',
      path: 'package-lock.json',
      extra: { malicious: true, direct: true },
    });
    const testFileIssue = m.risk.scoreFinding({
      severity: 'high',
      confidence: 'medium',
      kind: 'sast',
      path: 'test/fixtures/sqli.test.js',
    });
    const routeIssue = m.risk.scoreFinding({
      severity: 'high',
      confidence: 'high',
      kind: 'sast',
      path: 'src/routes/users.js',
    });

    assert.equal(malicious.score, 100);
    assert.ok(routeIssue.score > testFileIssue.score, 'code that handles requests outranks a test fixture');
    assert.match(routeIssue.why, /handles requests/);
    assert.match(testFileIssue.why, /does not ship/);
    assert.equal(malicious.band, 'critical');
  });
});
