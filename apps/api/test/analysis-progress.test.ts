/**
 * "Analyze code" says which step is running and how far it has got (30 Sep 2026).
 *
 * The tracker's rules (order, percentage, skipped steps, failure, expiry, owner only), the two routes
 * over HTTP, the steps a real analysis reports, and the batched library save that replaced one
 * INSERT per library.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { multipart } from './fixtures/makeZip';
import {
  ANALYSIS_STEPS,
  AnalysisProgressRegistry,
  type AnalysisReporter,
  type AnalysisStepKey,
} from '../src/services/remediation/analysisProgress';

const repo = path.resolve(__dirname, '../../..');
const sampleZip = () => fs.readFileSync(path.join(repo, 'samples/zips/vulnerable-mern.zip'));

/** A registry on a clock the test moves by hand. */
function clockedRegistry(options: { maxEntries?: number } = {}) {
  let now = 1_000_000;
  const registry = new AnalysisProgressRegistry({ now: () => now, finishedTtlMs: 60_000, runningTtlMs: 600_000, ...options });
  return { registry, tick: (ms: number) => (now += ms) };
}

const weight = (key: AnalysisStepKey) => ANALYSIS_STEPS.find((s) => s.key === key)!.weight;

describe('the progress tracker', () => {
  test('the steps are listed in the order they run, and the weights add up to 100', () => {
    assert.deepEqual(
      ANALYSIS_STEPS.map((s) => s.key),
      ['unpack', 'detect', 'scan', 'findings', 'explain', 'libraries', 'risk', 'review']
    );
    assert.equal(ANALYSIS_STEPS.reduce((sum, s) => sum + s.weight, 0), 100);
  });

  test('the percentage counts finished steps by weight, and the current step by items saved', () => {
    const { registry, tick } = clockedRegistry();
    const run = registry.start('t1', 'u1', 'run-0001');
    run.step('unpack');
    tick(2000);
    run.step('detect');
    run.step('scan');
    run.step('findings', 200);
    run.advance(50);
    tick(500);

    const view = registry.get('t1', 'u1', 'run-0001')!;
    const expected = weight('unpack') + weight('detect') + weight('scan') + (weight('findings') * 50) / 200;
    assert.equal(view.percent, Math.floor(expected));
    assert.equal(view.current, 'findings');
    const findings = view.steps.find((s) => s.key === 'findings')!;
    assert.deepEqual([findings.status, findings.done, findings.total, findings.ms], ['running', 50, 200, 500]);
    assert.equal(view.steps.find((s) => s.key === 'unpack')!.ms, 2000, 'a finished step keeps its time');
  });

  test('a running analysis never shows 100, a finished one always does', () => {
    const { registry } = clockedRegistry();
    const run = registry.start('t1', 'u1', 'run-0002');
    for (const s of ANALYSIS_STEPS) run.step(s.key);
    // On the last step: every earlier step's share, nothing for the one still running.
    assert.equal(registry.get('t1', 'u1', 'run-0002')!.percent, 100 - weight('review'));
    // Even a last step that reports all its items done stays below 100 until the run finishes.
    run.advance(5, 5);
    assert.equal(registry.get('t1', 'u1', 'run-0002')!.percent, 99);
    run.finish();
    const done = registry.get('t1', 'u1', 'run-0002')!;
    assert.equal(done.status, 'done');
    assert.equal(done.percent, 100);
    assert.equal(done.current, null);
    assert.ok(done.steps.every((s) => s.status === 'done'));
  });

  test('an existing project has nothing to unpack: that step is skipped, not left waiting', () => {
    const { registry } = clockedRegistry();
    const run = registry.start('t1', 'u1', 'run-0003');
    run.step('detect');
    const view = registry.get('t1', 'u1', 'run-0003')!;
    assert.equal(view.steps[0].status, 'skipped');
    assert.equal(view.steps[1].status, 'running');
  });

  test('scan events from the pipeline move the tracker through its steps', () => {
    const { registry } = clockedRegistry();
    const run = registry.start('t1', 'u1', 'run-0004');
    run.step('detect');
    run.scan({ step: 'scan' });
    run.scan({ step: 'libraries', done: 0, total: 1831 });
    run.scan({ step: 'libraries', done: 1000, total: 1831 });
    const view = registry.get('t1', 'u1', 'run-0004')!;
    const libraries = view.steps.find((s) => s.key === 'libraries')!;
    assert.deepEqual([libraries.done, libraries.total], [1000, 1831]);
    for (const key of ['findings', 'explain'] as const) {
      assert.equal(view.steps.find((s) => s.key === key)!.status, 'skipped', `${key} was jumped over`);
    }
  });

  test('a failure keeps the steps already done and says what went wrong', () => {
    const { registry } = clockedRegistry();
    const run = registry.start('t1', 'u1', 'run-0005');
    run.step('detect');
    run.step('scan');
    run.fail('Project not found.');
    run.step('review'); // ignored once the run is over
    const view = registry.get('t1', 'u1', 'run-0005')!;
    assert.equal(view.status, 'failed');
    assert.equal(view.error, 'Project not found.');
    assert.equal(view.steps.find((s) => s.key === 'detect')!.status, 'done');
    assert.equal(view.steps.find((s) => s.key === 'review')!.status, 'waiting');
  });

  test('only the first round trip is kept, and nonsense is ignored', () => {
    const { registry } = clockedRegistry();
    const run = registry.start('t1', 'u1', 'run-0006');
    run.roundTrip(Number.NaN);
    run.roundTrip(241.6);
    run.roundTrip(5);
    assert.equal(registry.get('t1', 'u1', 'run-0006')!.roundTripMs, 242);
  });

  test('only the person who started it can read it', () => {
    const { registry } = clockedRegistry();
    registry.start('t1', 'u1', 'run-0007');
    assert.ok(registry.get('t1', 'u1', 'run-0007'));
    assert.equal(registry.get('t1', 'u2', 'run-0007'), null, 'another user of the same tenant');
    assert.equal(registry.get('t2', 'u1', 'run-0007'), null, 'another tenant');
    assert.equal(registry.get('t1', 'u1', 'run-9999'), null, 'an unknown id');
  });

  test('finished runs are forgotten after a while, and the map has a ceiling', () => {
    const { registry, tick } = clockedRegistry({ maxEntries: 3 });
    registry.start('t1', 'u1', 'run-0008').finish();
    tick(60_001);
    assert.equal(registry.get('t1', 'u1', 'run-0008'), null, 'expired after the finished TTL');

    for (const id of ['run-a001', 'run-a002', 'run-a003', 'run-a004']) registry.start('t1', 'u1', id);
    assert.equal(registry.size(), 3);
    assert.equal(registry.get('t1', 'u1', 'run-a001'), null, 'the oldest went first');
    assert.ok(registry.get('t1', 'u1', 'run-a004'));
  });

  test('a run that never reports its end is dropped after the running TTL', () => {
    const { registry, tick } = clockedRegistry();
    registry.start('t1', 'u1', 'run-0009');
    tick(600_001);
    assert.equal(registry.get('t1', 'u1', 'run-0009'), null);
  });
});

describe('progress over HTTP, and what a real analysis reports', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let other: TestTenant;
  let token = '';
  let otherToken = '';

  const login = async (t: TestTenant) => {
    const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
    assert.equal(res.statusCode, 200, res.body);
    return JSON.parse(res.body).token as string;
  };
  const get = (url: string, bearer?: string) =>
    app.inject({ method: 'GET', url, headers: bearer ? { authorization: `Bearer ${bearer}` } : {} });
  const postJson = (url: string, payload: unknown) =>
    app.inject({ method: 'POST', url, payload: payload as never, headers: { authorization: `Bearer ${token}` } });
  const postUpload = (url: string) => {
    const { payload, headers } = multipart([{ name: 'archive', filename: 'vulnerable-mern.zip', data: sampleZip() }]);
    return app.inject({ method: 'POST', url, payload, headers: { ...headers, authorization: `Bearer ${token}` } });
  };

  before(async () => {
    await prepareDatabase();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('progress');
    other = await createTenant('progress-other');
    token = await login(tenant);
    otherToken = await login(other);
  });

  after(async () => {
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (other) await dropTenant(other.tenantId);
    await closeDatabase();
  });

  test('reading progress needs a signed-in caller', async () => {
    assert.equal((await get('/remediation/progress/abcdefgh-1234')).statusCode, 401);
  });

  test('an unknown or malformed id is a 404, never another run', async () => {
    assert.equal((await get('/remediation/progress/abcdefgh-1234', token)).statusCode, 404);
    const bad = await get('/remediation/progress/short', token);
    assert.equal(bad.statusCode, 404);
    assert.equal(JSON.parse(bad.body).code, 'PROGRESS_NOT_FOUND');
  });

  test('a malformed progress id on analyze is refused before any work', async () => {
    const res = await postJson('/remediation/sessions?progressId=not%20valid!', { projectId: 'anything' });
    assert.equal(res.statusCode, 400, res.body);
    assert.equal(JSON.parse(res.body).code, 'INVALID_PROGRESS_ID');
  });

  let uploadedProjectId = '';

  test('an uploaded ZIP reports every step, from unpacking to the review, and ends at 100', async () => {
    const progressId = 'upload-run-0001';
    const res = await postUpload(`/remediation/sessions?progressId=${progressId}`);
    assert.equal(res.statusCode, 201, res.body.slice(0, 300));
    uploadedProjectId = JSON.parse(res.body).session.projectId;

    const read = await get(`/remediation/progress/${progressId}`, token);
    assert.equal(read.statusCode, 200, read.body);
    const { progress } = JSON.parse(read.body);
    assert.equal(progress.status, 'done');
    assert.equal(progress.percent, 100);
    assert.deepEqual(
      progress.steps.map((s: { key: string; status: string }) => `${s.key}:${s.status}`),
      ['unpack:done', 'detect:done', 'scan:done', 'findings:done', 'explain:done', 'libraries:done', 'risk:done', 'review:done']
    );
    assert.equal(typeof progress.roundTripMs, 'number', 'the round trip was measured');
    for (const s of progress.steps) assert.equal(typeof s.ms, 'number', `${s.key} has a time`);
  });

  test("another tenant cannot read someone else's progress, even with the right id", async () => {
    assert.equal((await get('/remediation/progress/upload-run-0001', otherToken)).statusCode, 404);
  });

  test('an existing project skips unpacking, and the session is the same shape as without progress', async () => {
    const withProgress = await postJson('/remediation/sessions?progressId=project-run-0001', { projectId: uploadedProjectId });
    const without = await postJson('/remediation/sessions', { projectId: uploadedProjectId });
    assert.equal(withProgress.statusCode, 201, withProgress.body.slice(0, 300));
    assert.equal(without.statusCode, 201, without.body.slice(0, 300));

    const a = JSON.parse(withProgress.body).session;
    const b = JSON.parse(without.body).session;
    assert.deepEqual(Object.keys(a).sort(), Object.keys(b).sort());
    assert.deepEqual(a.counts, b.counts);
    assert.deepEqual(
      a.findings.map((f: { file: string; lineStart: number }) => `${f.file}:${f.lineStart}`),
      b.findings.map((f: { file: string; lineStart: number }) => `${f.file}:${f.lineStart}`)
    );

    const { progress } = JSON.parse((await get('/remediation/progress/project-run-0001', token)).body);
    assert.equal(progress.steps[0].key, 'unpack');
    assert.equal(progress.steps[0].status, 'skipped');
    assert.equal(progress.percent, 100);
  });

  test('a failed analysis says why in its progress', async () => {
    const res = await postJson('/remediation/sessions?progressId=missing-run-0001', { projectId: 'no-such-project' });
    assert.equal(res.statusCode, 404, res.body);
    const { progress } = JSON.parse((await get('/remediation/progress/missing-run-0001', token)).body);
    assert.equal(progress.status, 'failed');
    assert.equal(progress.error, 'Project not found.');
    assert.ok(progress.percent < 100);
  });

  test('while it runs, the steps arrive in order and the percentage only goes up', async () => {
    const pg = await import('../src/db/pg');
    const { RemediationWorkflow } = await import('../src/services/remediation/workflow');
    const registry = new AnalysisProgressRegistry();
    const real = registry.start(tenant.tenantId, tenant.userId, 'watched-run-0001');
    const seen: string[] = [];
    const percents: number[] = [];
    const watch = () => {
      const view = registry.get(tenant.tenantId, tenant.userId, 'watched-run-0001')!;
      if (view.current && seen[seen.length - 1] !== view.current) seen.push(view.current);
      percents.push(view.percent);
    };
    // The real reporter, observed after every call.
    const watched: AnalysisReporter = {
      step: (key, total) => (real.step(key, total), watch()),
      advance: (done, total) => (real.advance(done, total), watch()),
      roundTrip: (ms) => real.roundTrip(ms),
      scan: (event) => (real.scan(event), watch()),
      finish: () => real.finish(),
      fail: (message) => real.fail(message),
    };

    await pg.withTenant(tenant.tenantId, tenant.userId, () =>
      new RemediationWorkflow().analyze(tenant.tenantId, tenant.userId, uploadedProjectId, watched)
    );

    assert.deepEqual(seen, ['detect', 'scan', 'findings', 'explain', 'libraries', 'risk', 'review']);
    for (let i = 1; i < percents.length; i++) assert.ok(percents[i] >= percents[i - 1], `percent went down at ${i}: ${percents.join(',')}`);
    assert.ok(Math.max(...percents) < 100, 'never 100 before it finishes');
  });
});

describe('libraries are saved in batches', () => {
  let tenant: TestTenant;
  let m: {
    pg: typeof import('../src/db/pg');
    store: typeof import('../src/services/scan/store');
  };

  before(async () => {
    await prepareDatabase();
    m = { pg: await import('../src/db/pg'), store: await import('../src/services/scan/store') };
    tenant = await createTenant('batches');
  });

  after(async () => {
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  const inTenant = <T>(fn: () => Promise<T>) => m.pg.withTenant(tenant.tenantId, tenant.userId, fn);

  async function newScan() {
    const projectId = `p-${tenant.slug}-${Math.random().toString(36).slice(2, 8)}`;
    const now = new Date().toISOString();
    return inTenant(async () => {
      await m.pg.exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
         VALUES ($1, $2, 'deps', 'upload', 'git_pr', 'node', 'react', 'main', $3, $3)`,
        [projectId, tenant.tenantId, now]
      );
      return m.store.createScan({ tenantId: tenant.tenantId, projectId, commitSha: 'e'.repeat(40), trigger: 'manual', isDefaultBranch: true });
    });
  }

  const library = (i: number, manifest = 'package-lock.json') => ({
    ecosystem: 'npm' as const,
    name: `lib-${i}`,
    version: `1.0.${i}`,
    direct: i % 3 === 0,
    manifest,
    purl: `pkg:npm/lib-${i}@1.0.${i}`,
    licence: i % 2 === 0 ? 'MIT' : undefined,
  });

  test('1,203 libraries in three statements, each row as the one-by-one save wrote it', async () => {
    const scan = await newScan();
    const libraries = Array.from({ length: 1203 }, (_, i) => library(i));
    const reported: number[] = [];

    const returned = await inTenant(() => m.store.recordDependencies(scan, libraries, (saved) => reported.push(saved)));

    assert.equal(returned, 1203, 'returns how many it was given, as before');
    assert.deepEqual(reported, [500, 1000, 1203], 'one call per batch of 500');
    const rows = await inTenant(() =>
      m.pg.q<{ name: string; version: string; direct: number; manifest: string; purl: string; licence: string | null; ecosystem: string }>(
        `SELECT ecosystem, name, version, direct, manifest, purl, licence FROM dependencies WHERE tenant_id = $1 AND scan_id = $2`,
        [tenant.tenantId, scan.id]
      )
    );
    assert.equal(rows.length, 1203);
    const byName = new Map(rows.map((r) => [r.name, r]));
    for (const i of [0, 1, 2, 499, 500, 1202]) {
      const want = library(i);
      assert.deepEqual(byName.get(want.name), {
        ecosystem: 'npm',
        name: want.name,
        version: want.version,
        direct: want.direct ? 1 : 0,
        manifest: want.manifest,
        purl: want.purl,
        licence: want.licence ?? null,
      });
    }
  });

  test('a library listed twice in one lockfile is kept once; in two lockfiles, once per lockfile', async () => {
    const scan = await newScan();
    const libraries = [library(1), library(1), library(2), library(2, 'web/package-lock.json')];
    await inTenant(() => m.store.recordDependencies(scan, libraries));
    const rows = await inTenant(() =>
      m.pg.q<{ purl: string; manifest: string }>(`SELECT purl, manifest FROM dependencies WHERE scan_id = $1 ORDER BY purl, manifest`, [scan.id])
    );
    assert.deepEqual(
      rows.map((r) => `${r.purl} ${r.manifest}`),
      ['pkg:npm/lib-1@1.0.1 package-lock.json', 'pkg:npm/lib-2@1.0.2 package-lock.json', 'pkg:npm/lib-2@1.0.2 web/package-lock.json']
    );
  });

  test('no libraries means no statement and no error', async () => {
    const scan = await newScan();
    const reported: number[] = [];
    assert.equal(await inTenant(() => m.store.recordDependencies(scan, [], (saved) => reported.push(saved))), 0);
    assert.deepEqual(reported, []);
  });
});
