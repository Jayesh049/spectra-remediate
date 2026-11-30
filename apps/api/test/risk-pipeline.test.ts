/**
 * T-P2-RSK-PIPE: a scan gives every finding a bucket, a score and its reasons, the Security list can
 * be read in that order, and the bucket follows the exploit feeds and the project's criticality.
 *
 * The project has one of everything: SQL injection in a request handler, a live cloud key, a
 * vulnerable library, a malicious package, a committed .env file and a .NET project on an end-of-life
 * framework (a finding only the analyzers create). The advisories come from a snapshot written for
 * this run, so its CVE ids belong to no other test and the KEV and EPSS rows added here touch nothing
 * else. Credentials are generated at run time and never stored in the repository.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

type Mods = {
  pg: typeof import('../src/db/pg');
  pipeline: typeof import('../src/services/scan/pipeline');
  store: typeof import('../src/services/scan/store');
  feeds: typeof import('../src/services/feeds/store');
  service: typeof import('../src/services/risk/service');
  analyzers: typeof import('../src/analyzers');
};

let m: Mods;
let app: FastifyInstance;
let tenant: TestTenant;
let other: TestTenant;
let token = '';
let otherToken = '';
let projectId = '';
let snapshotFile = '';

const run = crypto.randomUUID().slice(0, 8);
const CVE = `CVE-2099-${parseInt(run, 16) % 1000000}1`;
const LIB = `test-lib-${run}`;
const EVIL = `evil-${run}`;
const ADVISORY = `GHSA-test-${run}-dep`;

const SQLI = `
const express = require('express');
const app = express();

app.get('/users', (req, res) => {
  const id = req.query.id;
  db.query('SELECT * FROM users WHERE id = ' + id, (err, rows) => res.json(rows));
});
`;

/** An access key in the shape the secret scanner recognises, made up for this run. */
function generatedAccessKey(): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bytes = crypto.randomBytes(16);
  return 'AKIA' + [...bytes].map((b) => alphabet[b % alphabet.length]).join('');
}

function files(): Record<string, string> {
  return {
    'src/routes/users.js': SQLI,
    'src/config.js': `module.exports = { awsAccessKeyId: '${generatedAccessKey()}', region: 'eu-west-1' };\n`,
    '.env': 'DEBUG=true\n',
    'package.json': JSON.stringify({ name: 'demo', dependencies: { [LIB]: '1.0.0', [EVIL]: '1.0.0' } }),
    'package-lock.json': JSON.stringify({
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', dependencies: { [LIB]: '1.0.0', [EVIL]: '1.0.0' } },
        [`node_modules/${LIB}`]: { version: '1.0.0' },
        [`node_modules/${EVIL}`]: { version: '1.0.0' },
      },
    }),
    'legacy/Legacy.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>netcoreapp3.1</TargetFramework></PropertyGroup></Project>\n',
  };
}

const inTenant = <T>(fn: () => Promise<T>, who: TestTenant = tenant): Promise<T> => m.pg.withTenant(who.tenantId, who.userId, fn);

async function makeProject(name: string): Promise<string> {
  const id = `p-${name}-${tenant.slug}`;
  const now = new Date().toISOString();
  await inTenant(() =>
    m.pg.exec(
      `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
       VALUES ($1, $2, $3, 'upload', 'folder_bundle', 'node', 'react', 'main', $4, $4)`,
      [id, tenant.tenantId, name, now]
    )
  );
  return id;
}

async function scan(project: string, options: { riskV2?: { disabled?: boolean; beforeWrite?: () => Promise<void> } } = {}) {
  return inTenant(() =>
    m.pipeline.runScan({
      tenantId: tenant.tenantId,
      projectId: project,
      projectName: 'demo',
      commitSha: crypto.randomBytes(20).toString('hex'),
      trigger: 'push',
      isDefaultBranch: true,
      files: files(),
      actorUserId: tenant.userId,
      osvSnapshotPath: snapshotFile,
      analyzers: m.analyzers.registerDefaultAnalyzers(),
      riskV2: options.riskV2,
    })
  );
}

async function api(method: 'GET' | 'PUT', url: string, payload?: unknown, bearer: string | null = token) {
  const res = await app.inject({ method, url, payload: payload as never, headers: bearer ? { authorization: `Bearer ${bearer}` } : {} });
  return { status: res.statusCode, body: res.body ? JSON.parse(res.body) : null };
}

const RANK: Record<string, number> = { act: 3, attend: 2, track_star: 1, track: 0 };

before(async () => {
  if (!['127.0.0.1', 'localhost', undefined].includes(process.env.AISE_PG_HOST)) throw new Error('risk-pipeline tests write shared feed tables and run against a local database only');
  await prepareDatabase();
  m = {
    pg: await import('../src/db/pg'),
    pipeline: await import('../src/services/scan/pipeline'),
    store: await import('../src/services/scan/store'),
    feeds: await import('../src/services/feeds/store'),
    service: await import('../src/services/risk/service'),
    analyzers: await import('../src/analyzers'),
  };
  const { buildApp } = await import('../src/app');
  app = await buildApp({ logger: false });

  snapshotFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'aisec-risk-')), 'snapshot.json');
  fs.writeFileSync(
    snapshotFile,
    JSON.stringify({
      generatedAt: '2026-10-01T00:00:00.000Z',
      source: 'risk-pipeline test',
      advisories: [
        { id: ADVISORY, aliases: [CVE], ecosystem: 'npm', package: LIB, summary: 'Remote code execution in the test library', cvss: 7.5, ranges: [{ introduced: '0', fixed: '2.0.0' }], fixedVersion: '2.0.0' },
        { id: `MAL-test-${run}`, ecosystem: 'npm', package: EVIL, summary: 'Steals environment variables on install', versions: ['1.0.0'] },
      ],
    })
  );

  tenant = await createTenant('risk');
  other = await createTenant('risk-other');
  for (const t of [tenant, other]) {
    const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
    if (t === tenant) token = JSON.parse(res.body).token;
    else otherToken = JSON.parse(res.body).token;
  }
  projectId = await makeProject('risk');
});

after(async () => {
  await app?.close();
  await m.pg.withAdmin(async (client) => {
    await client.query('DELETE FROM spectra.kev_entry WHERE cve = $1', [CVE]);
    await client.query('DELETE FROM spectra.epss_score WHERE cve = $1', [CVE]);
  });
  if (tenant) await dropTenant(tenant.tenantId);
  if (other) await dropTenant(other.tenantId);
  await closeDatabase();
});

describe('T-P2-RSK-PIPE a scan scores every finding', () => {
  let byRule: Map<string, import('../src/services/scan/store').StoredFinding>;

  test('every kind of finding gets a bucket, analyzer-only ones included', async () => {
    const summary = await scan(projectId);
    assert.equal(summary.scan.status, 'completed');
    const stats = summary.stats.riskV2 as { ok: boolean; scored: number; projectExposure: { exposure: string } };
    assert.equal(stats.ok, true, JSON.stringify(stats));
    assert.equal(stats.projectExposure.exposure, 'internet', 'src/routes/users.js handles requests');

    const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId, sort: 'risk' }));
    assert.ok(findings.length >= 6, `found ${findings.map((f) => f.ruleId).join(', ')}`);
    assert.ok(findings.every((f) => f.riskV2), `unscored: ${findings.filter((f) => !f.riskV2).map((f) => f.ruleId).join(', ')}`);
    assert.equal(stats.scored, findings.length);
    byRule = new Map(findings.map((f) => [f.ruleId, f]));

    const kinds = new Set(findings.map((f) => f.kind));
    for (const kind of ['sast', 'secret', 'dependency', 'hygiene']) assert.ok(kinds.has(kind), `a ${kind} finding`);
    assert.ok(byRule.has('aise.dotnet.dep.target-framework-eol'), 'the analyzer-only finding is there and scored');
  });

  test('the malicious package is Act at 100 and comes first', async () => {
    const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId, sort: 'risk' }));
    const first = findings[0];
    assert.equal(first.ruleId, 'aise.dependency.malicious-package');
    assert.deepEqual([first.riskV2?.bucket, first.riskV2?.score, first.riskV2?.override], ['act', 100, 'malicious']);
    for (let i = 1; i < findings.length; i++) {
      const [a, b] = [findings[i - 1].riskV2!, findings[i].riskV2!];
      assert.ok(RANK[a.bucket] > RANK[b.bucket] || (RANK[a.bucket] === RANK[b.bucket] && a.score >= b.score) || a.override === 'malicious', `order at ${i}`);
    }
  });

  test('SQL injection in a handler and a live key are Attend; the .env file is Track', () => {
    const sqli = [...byRule.values()].find((f) => f.kind === 'sast' && f.cwe.includes(89));
    assert.ok(sqli, 'the injection was found');
    assert.equal(sqli.riskV2?.bucket, 'attend');
    assert.ok(sqli.riskV2?.reasons.includes('easily exploited weakness class, high confidence'));

    const key = [...byRule.values()].find((f) => f.kind === 'secret');
    assert.equal(key?.riskV2?.bucket, 'attend');
    assert.ok(key?.riskV2?.reasons.includes('a live credential in the current files'));

    assert.equal(byRule.get('aise.hygiene.committed-env-file')?.riskV2?.bucket, 'track');
  });

  test('the vulnerable library without exploit data is Track, with reach unknown', () => {
    const lib = byRule.get('aise.dependency.known-vulnerability');
    assert.equal(lib?.riskV2?.bucket, 'track');
    assert.equal(lib?.riskV2?.score, 22.5);
    // This library is an npm package. With ALG_REACH_ENABLED on, the analysis records that npm is not analysed
    // in this release; with it off, the engine's own wording applies.
    const expected =
      process.env.ALG_REACH_ENABLED === 'true'
        ? 'Reach unknown: reachability covers Python (PyPI) packages in this release; this package is not analysed.'
        : 'Reach unknown: no symbol data for this advisory yet.';
    assert.ok(lib?.riskV2?.notes.includes(expected), `expected note: ${expected}`);
  });

  test('risk v1 is exactly what it was without v2', async () => {
    const plain = await makeProject('risk-v1');
    await scan(plain, { riskV2: { disabled: true } });
    const withV2 = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
    const without = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId: plain }));
    // The secret is generated per scan, so compare the findings both scans share by rule and path.
    const key = (f: (typeof withV2)[number]) => `${f.ruleId}|${f.occurrence?.path ?? ''}`;
    const v1 = new Map(without.map((f) => [key(f), f]));
    let compared = 0;
    for (const f of withV2) {
      const twin = v1.get(key(f));
      if (!twin || f.kind === 'secret') continue;
      assert.deepEqual(f.risk, twin.risk, `v1 column for ${f.ruleId}`);
      assert.deepEqual(f.extra.risk, twin.extra.risk, `v1 in extra for ${f.ruleId}`);
      compared += 1;
    }
    assert.ok(compared >= 4, `compared ${compared}`);
    assert.ok(without.every((f) => f.riskV2 === null), 'a disabled v2 writes nothing');
  });

  test('a scoring failure is recorded and never fails the scan', async () => {
    const broken = await makeProject('risk-broken');
    const summary = await scan(broken, { riskV2: { beforeWrite: async () => void (await m.pg.exec('SELECT 1/0')) } });
    assert.equal(summary.scan.status, 'completed', 'the scan finished, so the transaction stayed usable');
    const stats = summary.stats.riskV2 as { ok: boolean; error: string };
    assert.equal(stats.ok, false);
    assert.match(stats.error, /division by zero/);
    const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId: broken }));
    assert.ok(findings.length >= 6, 'the findings were stored');
    assert.ok(findings.every((f) => f.riskV2 === null), 'and no half-written scores');
  });
});

describe('T-P2-RSK-PIPE the Security API', () => {
  test('the list sorts by risk on request, and by severity as before otherwise', async () => {
    const byRisk = await api('GET', `/security/findings?projectId=${projectId}&sort=risk`);
    assert.equal(byRisk.status, 200);
    assert.equal(byRisk.body.findings[0].ruleId, 'aise.dependency.malicious-package');
    assert.ok(byRisk.body.counts.byBucket.attend >= 2);

    const bySeverity = await api('GET', `/security/findings?projectId=${projectId}`);
    const order = ['critical', 'high', 'medium', 'low', 'info'];
    const ranks = bySeverity.body.findings.map((f: { severity: string }) => order.indexOf(f.severity));
    assert.deepEqual(ranks, [...ranks].sort((a: number, b: number) => a - b), 'severity order is unchanged');
  });

  test('the bucket filter narrows the list; bad values are refused', async () => {
    const act = await api('GET', `/security/findings?projectId=${projectId}&bucket=act`);
    assert.ok(act.body.findings.length >= 1);
    assert.ok(act.body.findings.every((f: { riskV2: { bucket: string } }) => f.riskV2.bucket === 'act'));

    assert.equal((await api('GET', `/security/findings?bucket=urgent`)).status, 400);
    assert.equal((await api('GET', `/security/findings?sort=newest`)).status, 400);
  });

  test('one finding explains its priority, and only to its own tenant', async () => {
    const lib = (await api('GET', `/security/findings?projectId=${projectId}`)).body.findings.find((f: { ruleId: string }) => f.ruleId === 'aise.dependency.known-vulnerability');
    const detail = await api('GET', `/security/findings/${lib.id}/risk`);
    assert.equal(detail.status, 200);
    assert.equal(detail.body.risk.bucket, 'track');
    assert.equal(detail.body.risk.inputs.reach, 'unknown');
    assert.deepEqual(detail.body.risk.inputs.sources.cves, [CVE]);
    assert.equal(detail.body.history.length, 1, 'the first assessment');
    assert.equal(detail.body.history[0].previousBucket, null);
    assert.ok(detail.body.v1.score, 'v1 is shown alongside');

    assert.equal((await api('GET', `/security/findings/${lib.id}/risk`, undefined, null)).status, 401);
    assert.equal((await api('GET', `/security/findings/${lib.id}/risk`, undefined, otherToken)).status, 404);
  });
});

describe('T-P2-RSK-PIPE the bucket follows the feeds and the project', () => {
  async function libRisk() {
    const lib = (await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }))).find((f) => f.ruleId === 'aise.dependency.known-vulnerability')!;
    return inTenant(() => m.service.getRiskDetail(tenant.tenantId, lib.id));
  }

  test('the CVE joining KEV moves the library to Act on the next re-score, and the history says so', async () => {
    await m.pg.withAdmin(async (client) => {
      await m.feeds.upsertKev(
        client,
        { catalogVersion: `test-${run}`, dateReleased: null, rows: [{ cve: CVE, dateAdded: '2026-10-01', dueDate: '2026-10-22', ransomware: false, vendorProject: null, product: null, vulnerabilityName: null }], skipped: 0 },
        { markMissing: false }
      );
    });
    const results = await m.service.rescoreAllTenants({ tenantIds: [tenant.tenantId] });
    assert.equal(results.length, 1);
    assert.ok(results[0].result!.movedUp >= 1, JSON.stringify(results));

    const detail = await libRisk();
    assert.equal(detail.risk?.bucket, 'act');
    assert.equal(detail.risk?.score, 45);
    assert.equal(detail.risk?.previousBucket, 'track');
    assert.ok(detail.risk?.reasons.includes('known exploited (KEV)'));
    assert.deepEqual(detail.history.map((h) => [h.bucket, h.previousBucket, h.trigger]), [['act', 'track', 'feeds'], ['track', null, 'scan']]);

    // Nothing changed: no new history, and the previous bucket is kept.
    await m.service.rescoreAllTenants({ tenantIds: [tenant.tenantId] });
    const again = await libRisk();
    assert.equal(again.history.length, 2);
    assert.equal(again.risk?.previousBucket, 'track');
  });

  test('crown-jewel criticality raises the score, never the bucket, and only owners and admins may set it', async () => {
    const before = await libRisk();
    const res = await api('PUT', `/projects/${projectId}/criticality`, { criticality: 3 });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.project.criticality, 3);
    assert.ok(res.body.rescored.findings >= 6);
    assert.equal(res.body.rescored.bucketsChanged, 0);

    const after = await libRisk();
    assert.equal(after.risk?.bucket, before.risk?.bucket);
    assert.equal(after.risk?.score, 56.2, '45 x 1.25 = 56.25, rounded half to even');
    assert.equal(after.history.length, before.history.length, 'a score change within the bucket is not history');

    assert.equal((await api('PUT', `/projects/${projectId}/criticality`, { criticality: 4 })).status, 400);
    assert.equal((await api('PUT', `/projects/${projectId}/criticality`, { criticality: 2 }, otherToken)).status, 404);

    const viewer = await app.inject({ method: 'POST', url: '/auth/tokens', headers: { authorization: `Bearer ${token}` }, payload: { name: 'viewer', role: 'viewer' } });
    const viewerToken = JSON.parse(viewer.body).token as string;
    assert.equal((await api('PUT', `/projects/${projectId}/criticality`, { criticality: 1 }, viewerToken)).status, 403);
    assert.equal((await api('GET', `/projects/${projectId}`)).body.project.criticality, 3, 'unchanged by the refused request');
  });
});
