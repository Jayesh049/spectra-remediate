/**
 * Clearing out old uploads (5 Oct 2026): saying first what would go, freeing the space while keeping
 * the findings, deleting a project with everything that belongs to it, and refusing to do any of it
 * without the typed confirmation, the right role, or the right tenant.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { multipart } from './fixtures/makeZip';

const repo = path.resolve(__dirname, '../../..');
const sampleZip = () => fs.readFileSync(path.join(repo, 'samples/zips/vulnerable-mern.zip'));

describe('clearing out old uploads', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let other: TestTenant;
  let token = '';
  let otherToken = '';
  let viewerToken = '';
  let m: { pg: typeof import('../src/db/pg'); client: typeof import('../src/db/client') };

  const login = async (t: TestTenant) => {
    const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
    assert.equal(res.statusCode, 200, res.body);
    return JSON.parse(res.body).token as string;
  };

  /** Upload the sample and analyze it, so the project has files, findings, a scan and a session. */
  async function uploadAndAnalyze(name: string): Promise<{ projectId: string; sessionId: string }> {
    const { payload, headers } = multipart([
      { name: 'name', value: name },
      { name: 'archive', filename: 'vulnerable-mern.zip', data: sampleZip() },
    ]);
    const res = await app.inject({ method: 'POST', url: '/remediation/sessions', payload, headers: { ...headers, authorization: `Bearer ${token}` } });
    assert.equal(res.statusCode, 201, res.body.slice(0, 300));
    const { session } = JSON.parse(res.body);
    return { projectId: session.projectId, sessionId: session.id };
  }

  const get = (url: string, bearer = token) => app.inject({ method: 'GET', url, headers: { authorization: `Bearer ${bearer}` } });
  const post = (url: string, body: unknown, bearer = token) => app.inject({ method: 'POST', url, payload: body as never, headers: { authorization: `Bearer ${bearer}` } });
  const del = (url: string, body: unknown, bearer = token) => app.inject({ method: 'DELETE', url, payload: body as never, headers: { authorization: `Bearer ${bearer}` } });
  const projectDir = (projectId: string) => path.join(m.client.getArtifactsDir(), tenant.tenantId, projectId);

  before(async () => {
    await prepareDatabase();
    m = { pg: await import('../src/db/pg'), client: await import('../src/db/client') };
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('removal');
    other = await createTenant('removal-other');
    token = await login(tenant);
    otherToken = await login(other);
    const viewer = await app.inject({ method: 'POST', url: '/auth/tokens', headers: { authorization: `Bearer ${token}` }, payload: { name: 'viewer', role: 'viewer' } });
    viewerToken = JSON.parse(viewer.body).token;
  });

  after(async () => {
    await app?.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (other) await dropTenant(other.tenantId);
    await closeDatabase();
  });

  test('it says first exactly what would go', async () => {
    const { projectId } = await uploadAndAnalyze('Summary project');
    const res = await get(`/projects/${projectId}/removal`);
    assert.equal(res.statusCode, 200, res.body);
    const { removal } = JSON.parse(res.body);
    assert.equal(removal.name, 'Summary project');
    assert.equal(removal.hasSource, true);
    assert.ok(removal.files.count >= 3, `${removal.files.count} files`);
    assert.ok(removal.files.bytes > 0);
    assert.ok(removal.records.findings > 0, 'the analysis left findings behind');
    assert.equal(removal.records.scans, 1);
    assert.equal(removal.records.sessions, 1);
  });

  test('freeing the space removes the files and keeps the findings', async () => {
    const { projectId } = await uploadAndAnalyze('Free me');
    const before = JSON.parse((await get(`/projects/${projectId}/removal`)).body).removal;

    const res = await post(`/projects/${projectId}/free-space`, { confirm: 'Free me' });
    assert.equal(res.statusCode, 200, res.body);
    const body = JSON.parse(res.body);
    assert.ok(body.freed.bytes > 0);
    assert.equal(body.findingsKept, before.records.findings);

    assert.equal(fs.existsSync(path.join(projectDir(projectId), 'src')), false, 'the uploaded source is gone');
    const after = JSON.parse((await get(`/projects/${projectId}/removal`)).body).removal;
    assert.equal(after.hasSource, false);
    assert.equal(after.files.count, 0);
    assert.equal(after.records.findings, before.records.findings, 'every finding is still there');
    assert.equal(after.records.scans, before.records.scans);

    // The project stays listed, and the Remediate picker correctly no longer offers it.
    const projects = JSON.parse((await get('/projects')).body).projects;
    assert.ok(projects.some((p: { id: string }) => p.id === projectId), 'still listed');
    const forRemediation = JSON.parse((await get('/remediation/projects')).body).projects;
    assert.equal(forRemediation.find((p: { id: string }) => p.id === projectId)?.hasSource, false);
  });

  test('analysing a project whose files were freed says so plainly', async () => {
    const { projectId } = await uploadAndAnalyze('Freed then analysed');
    await post(`/projects/${projectId}/free-space`, { confirm: 'Freed then analysed' });
    const res = await post('/remediation/sessions', { projectId });
    assert.equal(res.statusCode, 400, res.body);
    assert.equal(JSON.parse(res.body).code, 'NO_SOURCE');
  });

  test('freeing twice is refused rather than pretending', async () => {
    const { projectId } = await uploadAndAnalyze('Free once');
    await post(`/projects/${projectId}/free-space`, { confirm: 'Free once' });
    const again = await post(`/projects/${projectId}/free-space`, { confirm: 'Free once' });
    assert.equal(again.statusCode, 409);
    assert.equal(JSON.parse(again.body).code, 'NOTHING_TO_FREE');
  });

  test('deleting takes the project, its files and everything that belongs to it', async () => {
    const { projectId, sessionId } = await uploadAndAnalyze('Delete me');
    const inTenant = <T>(fn: () => Promise<T>) => m.pg.withTenant(tenant.tenantId, tenant.userId, fn);
    const rows = async (table: string) =>
      Number((await inTenant(() => m.pg.q1<{ n: number }>(`SELECT count(*)::int AS n FROM ${table} WHERE project_id = $1`, [projectId])))?.n ?? 0);
    assert.ok((await rows('scan_findings')) > 0);

    const res = await del(`/projects/${projectId}`, { confirm: 'Delete me' });
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(JSON.parse(res.body).deleted.name, 'Delete me');

    for (const table of ['scan_findings', 'scans', 'remediation_sessions']) assert.equal(await rows(table), 0, table);
    assert.equal(fs.existsSync(projectDir(projectId)), false, 'the files are gone');
    assert.equal((await get(`/projects/${projectId}`)).statusCode, 404);
    assert.equal((await get(`/remediation/sessions/${sessionId}`)).statusCode, 404, 'its session went with it');
  });

  test('the removal is written to the audit log, so it can be accounted for afterwards', async () => {
    const { projectId } = await uploadAndAnalyze('Audited delete');
    await del(`/projects/${projectId}`, { confirm: 'Audited delete' });
    const { events } = JSON.parse((await get('/audit')).body) as {
      events: { action: string; resourceId: string | null; metadata: Record<string, unknown> }[];
    };
    const entry = events.find((e) => e.action === 'project.deleted' && e.resourceId === projectId);
    assert.ok(entry, 'a project.deleted entry exists');
    assert.equal(entry.metadata.name, 'Audited delete');
    assert.ok(Number(entry.metadata.findings) > 0, 'it records how much went with it');
  });

  test('nothing is removed without the project name typed exactly', async () => {
    const { projectId } = await uploadAndAnalyze('Careful');
    for (const confirm of [undefined, '', 'careful', 'CAREFUL', 'Careful!', 'Care', true, 42, { confirm: 'Careful' }, 'something else']) {
      const freed = await post(`/projects/${projectId}/free-space`, { confirm });
      const deleted = await del(`/projects/${projectId}`, { confirm });
      assert.equal(freed.statusCode, 400, `free with ${JSON.stringify(confirm)}: ${freed.body}`);
      assert.equal(JSON.parse(freed.body).code, 'CONFIRMATION_REQUIRED');
      assert.equal(deleted.statusCode, 400, `delete with ${JSON.stringify(confirm)}: ${deleted.body}`);
    }
    assert.equal(fs.existsSync(path.join(projectDir(projectId), 'src')), true, 'still there after every refusal');

    // Spaces around a name pasted from the project list are trimmed off both sides. Nothing about
    // which project is meant becomes unclear, and the wrong name or the wrong case is still refused.
    assert.equal((await post(`/projects/${projectId}/free-space`, { confirm: '  Careful  ' })).statusCode, 200);
  });

  test('a read-only member cannot remove anything, and another tenant cannot see or touch it', async () => {
    const { projectId } = await uploadAndAnalyze('Not yours');
    assert.equal((await post(`/projects/${projectId}/free-space`, { confirm: 'Not yours' }, viewerToken)).statusCode, 403);
    assert.equal((await del(`/projects/${projectId}`, { confirm: 'Not yours' }, viewerToken)).statusCode, 403);

    assert.equal((await get(`/projects/${projectId}/removal`, otherToken)).statusCode, 404);
    assert.equal((await del(`/projects/${projectId}`, { confirm: 'Not yours' }, otherToken)).statusCode, 404);
    assert.equal(fs.existsSync(path.join(projectDir(projectId), 'src')), true, 'untouched');

    assert.equal((await app.inject({ method: 'DELETE', url: `/projects/${projectId}` })).statusCode, 401);
  });

  test('a project that does not exist is a plain 404', async () => {
    assert.equal((await get('/projects/no-such-project/removal')).statusCode, 404);
    assert.equal((await del('/projects/no-such-project', { confirm: 'anything' })).statusCode, 404);
  });
});
