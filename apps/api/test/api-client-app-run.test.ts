/**
 * Running an uploaded application from the browser (7 October 2026), with the runners faked.
 *
 * A plan says what would happen; a start answers at once and the copy comes up behind SPECTRA's
 * proxy, where every click is the tenant's own test traffic; an idle copy stops by itself; a person
 * stops it; a copy that will not start is failed with the runner's own words; missing images need
 * an approval before anything is downloaded; a Windows application needs the project's host-run
 * switch; limits, tenancy and the boot sweep hold.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { getArtifactsDir } from '../src/db/client';
import { configureAppRuns, liveAppRuns, markOrphanedAppRuns, resetAppRunDeps, stopAllAppRuns, sweepIdleAppRuns, type AppRunSession, type SessionLike } from '../src/services/apiClient/runSessions';
import type { EngineInfo, StepResult } from '../src/verification/containerRunner';
import type { IisRun } from '../src/verification/iisExpressRunner';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';

const ok = (step: StepResult['step'], detail = 'fine'): StepResult => ({ step, status: 'passed', detail, exitCode: 0, durationMs: 1, output: '' });
const ENGINE: EngineInfo = { name: 'podman', cli: 'podman', version: 'podman version 6.1.3', ready: true, detail: 'podman version 6.1.3 is ready.' };

describe('app runs through the routes, with fake runners', () => {
  type Pg = typeof import('../src/db/pg');
  let pg: Pg;
  let app: FastifyInstance;
  let tenant: TestTenant;
  let other: TestTenant;
  let token = '';
  let otherToken = '';
  let viewerToken = '';
  let nodeProject = '';
  let iisProject = '';
  let fakeApp: http.Server;
  let fakeAppUrl = '';
  let clock = Date.now();
  const present = new Set<string>(['docker.io/library/node:22-bookworm-slim']);
  const pulled: string[] = [];
  const stops: string[] = [];
  let startBehaviour: 'ok' | 'fail' = 'ok';
  const auth = (t: string) => ({ authorization: `Bearer ${t}` });
  const json = (res: { body: string }) => JSON.parse(res.body);
  const inTenant = <T>(fn: () => Promise<T>): Promise<T> => pg.withTenant(tenant.tenantId, tenant.userId, fn);
  const previousEnv = { containers: process.env.SPECTRA_CONTAINERS, hostRun: process.env.SPECTRA_HOST_RUN, appRun: process.env.SPECTRA_APP_RUN };

  async function waitFor(id: string, until: (s: AppRunSession) => boolean, timeoutMs = 10_000): Promise<AppRunSession> {
    const started = Date.now();
    for (;;) {
      const res = await app.inject({ method: 'GET', url: `/api-client/app-runs/${id}`, headers: auth(token) });
      assert.equal(res.statusCode, 200, res.body);
      const session = json(res).session as AppRunSession;
      if (until(session)) return session;
      if (Date.now() - started > timeoutMs) throw new Error(`session ${id} did not get there: ${JSON.stringify(session)}`);
      await new Promise((r) => setTimeout(r, 40));
    }
  }

  function fakeSession(id: string): SessionLike {
    return {
      prepare: async () => ok('prepare'),
      install: async () => ok('install'),
      build: async () => ok('build'),
      start: async () => (startBehaviour === 'ok' ? { result: ok('start', `The app is running at ${fakeAppUrl}.`), url: fakeAppUrl } : { result: { step: 'start', status: 'failed', detail: 'The app did not start: exited with 1.', exitCode: 1, durationMs: 2, output: 'Error: cannot find module ./missing.js' }, url: null }),
      appRunning: async () => true,
      appLogs: async () => 'app log tail',
      stop: async () => {
        stops.push(id);
      },
    };
  }

  before(async () => {
    fakeApp = http.createServer((req, res) => {
      if (req.url === '/redirect') {
        res.writeHead(302, { location: `${fakeAppUrl}/landed` });
        return res.end();
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(`<h1>hello from app</h1><p>${req.url}</p>`);
    });
    await new Promise<void>((resolve) => fakeApp.listen(0, '127.0.0.1', () => resolve()));
    fakeAppUrl = `http://127.0.0.1:${(fakeApp.address() as AddressInfo).port}`;

    process.env.SPECTRA_CONTAINERS = 'on';
    process.env.SPECTRA_HOST_RUN = 'on';
    delete process.env.SPECTRA_APP_RUN;
    configureAppRuns({
      now: () => clock,
      detectEngine: async () => ENGINE,
      imagePresent: async (_engine, image) => present.has(image),
      pullImage: async (_engine, image) => {
        pulled.push(image);
        present.add(image);
        return { ok: true, detail: `${image} downloaded.` };
      },
      createSession: async (_engine, _profile, _hostDir, sessionId) => fakeSession(sessionId),
      findIisTools: async () => ({ iisExpress: 'C:\\Program Files\\IIS Express\\iisexpress.exe', msbuild: null, missing: [] }),
      startIisRun: async (input): Promise<IisRun> => ({ url: fakeAppUrl, notes: { port: 5001, connectionStrings: 1, built: 'not_needed', buildDetail: '' }, problem: null, stop: async () => void stops.push(`iis-${input.label}`) }),
      startTimeoutMs: 5_000,
    });

    await prepareDatabase();
    pg = await import('../src/db/pg');
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('apprun');
    other = await createTenant('apprun-other');
    for (const [t, set] of [[tenant, (v: string) => (token = v)], [other, (v: string) => (otherToken = v)]] as const) {
      const res = await app.inject({ method: 'POST', url: '/auth/login', payload: { email: t.email, password: t.password } });
      assert.equal(res.statusCode, 200, res.body);
      set(json(res).token);
    }
    viewerToken = json(await app.inject({ method: 'POST', url: '/auth/tokens', headers: auth(token), payload: { name: 'read only', role: 'viewer' } })).token;

    nodeProject = `p-node-${tenant.slug}`;
    iisProject = `p-iis-${tenant.slug}`;
    const now = new Date().toISOString();
    for (const [id, name] of [[nodeProject, 'shop-api'], [iisProject, 'legacy-portal']] as const) {
      await inTenant(() =>
        pg.exec(
          `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
           VALUES ($1, $2, $3, 'upload', 'folder_bundle', 'node', 'react', 'main', $4, $4)`,
          [id, tenant.tenantId, name, now]
        )
      );
    }
    const write = (projectId: string, files: Record<string, string>) => {
      const src = path.join(getArtifactsDir(), tenant.tenantId, projectId, 'src');
      for (const [rel, content] of Object.entries(files)) {
        fs.mkdirSync(path.dirname(path.join(src, rel)), { recursive: true });
        fs.writeFileSync(path.join(src, rel), content);
      }
    };
    write(nodeProject, {
      'package.json': JSON.stringify({ name: 'shop-api', scripts: { start: 'node server.js' }, dependencies: { express: '^4', mongoose: '^8' } }),
      'server.js': "const express = require('express'); const app = express(); app.get('/', (q, s) => s.send('hi')); app.listen(5050);",
    });
    write(iisProject, {
      'Portal/Web.config': '<configuration><connectionStrings><add name="Main" connectionString="Server=db;Database=portal;" /></connectionStrings><system.web><compilation debug="true" targetFramework="4.7.2" /></system.web></configuration>',
      'Portal/Global.asax': '<%@ Application Codebehind="Global.asax.cs" Inherits="Portal.MvcApplication" Language="C#" %>',
      'Portal/Portal.csproj': '<Project ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003"><PropertyGroup><TargetFrameworkVersion>v4.7.2</TargetFrameworkVersion></PropertyGroup></Project>',
      'Portal/bin/Portal.dll': 'MZ',
    });
  });

  after(async () => {
    await stopAllAppRuns('api_shutdown');
    resetAppRunDeps();
    if (previousEnv.containers === undefined) delete process.env.SPECTRA_CONTAINERS;
    else process.env.SPECTRA_CONTAINERS = previousEnv.containers;
    if (previousEnv.hostRun === undefined) delete process.env.SPECTRA_HOST_RUN;
    else process.env.SPECTRA_HOST_RUN = previousEnv.hostRun;
    if (previousEnv.appRun !== undefined) process.env.SPECTRA_APP_RUN = previousEnv.appRun;
    await app?.close();
    fakeApp?.closeAllConnections?.();
    await new Promise<void>((resolve) => fakeApp.close(() => resolve()));
    if (tenant) await dropTenant(tenant.tenantId);
    if (other) await dropTenant(other.tenantId);
    await closeDatabase();
  });

  test('the plan names the runner, the stack and the images, and what is missing', async () => {
    const res = await app.inject({ method: 'GET', url: `/api-client/app-runs/plan?projectId=${nodeProject}`, headers: auth(token) });
    assert.equal(res.statusCode, 200, res.body);
    const plan = json(res).plan;
    assert.equal(plan.runner, 'container');
    assert.equal(plan.stack, 'node');
    assert.deepEqual(plan.cannotRun, []);
    assert.deepEqual(
      plan.images.map((i: { image: string; role: string; present: boolean }) => [i.image, i.role, i.present]),
      [['docker.io/library/node:22-bookworm-slim', 'app', true], ['docker.io/library/mongo:7', 'service', false]]
    );
    assert.equal(plan.images[1].approxBytes, 250 * 1024 * 1024, 'the size a person approves is listed');
    assert.equal(plan.needsApproval, true);
    assert.equal(plan.limits.perProject, 1);

    const noFiles = json(await app.inject({ method: 'GET', url: `/api-client/app-runs/plan?projectId=${iisProject}x`, headers: auth(token) }));
    assert.equal(noFiles.code, 'NOT_FOUND');
    assert.equal((await app.inject({ method: 'GET', url: `/api-client/app-runs/plan?projectId=${nodeProject}`, headers: auth(otherToken) })).statusCode, 404);
  });

  test('a missing image needs an approval; with it the copy comes up behind the proxy, as test traffic', async () => {
    const refused = await app.inject({ method: 'POST', url: '/api-client/app-runs', headers: auth(token), payload: { projectId: nodeProject } });
    assert.equal(refused.statusCode, 409, refused.body);
    assert.equal(json(refused).code, 'IMAGE_APPROVAL_REQUIRED');
    assert.equal(json(refused).images.length, 2);
    assert.deepEqual(pulled, [], 'nothing was downloaded');

    const started = await app.inject({ method: 'POST', url: '/api-client/app-runs', headers: auth(token), payload: { projectId: nodeProject, pullApproved: true } });
    assert.equal(started.statusCode, 202, started.body);
    const session = json(started).session as AppRunSession;
    assert.equal(session.status, 'starting');
    assert.equal(session.runner, 'container');

    const running = await waitFor(session.id, (s) => s.status !== 'starting');
    assert.equal(running.status, 'running', JSON.stringify(running));
    assert.deepEqual(pulled, ['docker.io/library/mongo:7']);
    assert.equal(running.url, fakeAppUrl);
    assert.match(running.proxyUrl!, /^http:\/\/127\.0\.0\.1:\d+$/);
    assert.ok(running.idleRemainingMs! > 0);
    assert.ok((running.notes.steps as string[]).some((s) => /Downloading docker.io\/library\/mongo:7/.test(s)));

    const page = await fetch(`${running.proxyUrl}/shop?item=7`);
    assert.equal(page.status, 200);
    assert.match(await page.text(), /hello from app/);
    assert.equal(page.headers.get('x-spectra-observed'), '1');

    const redirect = await fetch(`${running.proxyUrl}/redirect`, { redirect: 'manual' });
    assert.equal(redirect.status, 302);
    assert.equal(redirect.headers.get('location'), `${running.proxyUrl}/landed`, 'an absolute redirect to the copy is pointed at the proxy');

    const touched = await waitFor(session.id, (s) => Date.parse(s.lastActivityAt) >= Date.parse(running.lastActivityAt));
    assert.ok(touched.status === 'running');
    await new Promise((r) => setTimeout(r, 200));
    const events = await inTenant(() => pg.q<{ path: string; test_traffic: number; source: string }>(`SELECT path, test_traffic, source FROM traffic_events WHERE tenant_id = $1 AND project_id = $2 ORDER BY observed_at`, [tenant.tenantId, nodeProject]));
    assert.ok(events.some((e) => e.path === '/shop' && Number(e.test_traffic) === 1), JSON.stringify(events));
    const endpoint = await inTenant(() => pg.q1<{ hit_count: number; test_hit_count: number }>(`SELECT hit_count, test_hit_count FROM endpoints WHERE tenant_id = $1 AND project_id = $2 AND route_template = '/shop'`, [tenant.tenantId, nodeProject]));
    assert.equal(Number(endpoint?.hit_count), 0);
    assert.ok(Number(endpoint?.test_hit_count) >= 1);

    const targets = json(await app.inject({ method: 'GET', url: '/api-client/targets', headers: auth(token) }));
    assert.deepEqual(targets.appRuns.map((r: { id: string; projectId: string; proxyOrigin: string }) => [r.id, r.projectId, r.proxyOrigin]), [[session.id, nodeProject, running.proxyUrl]]);
    const sent = await app.inject({ method: 'POST', url: '/api-client/send', headers: auth(token), payload: { projectId: nodeProject, request: { method: 'GET', url: '{{appUrl}}/from-client' } } });
    assert.equal(sent.statusCode, 200, sent.body);
    assert.deepEqual(json(sent).response.target, { kind: 'app_run', sessionId: session.id });
    assert.equal(json(sent).run.targetKind, 'app_run');

    const again = await app.inject({ method: 'POST', url: '/api-client/app-runs', headers: auth(token), payload: { projectId: nodeProject, pullApproved: true } });
    assert.equal(again.statusCode, 409);
    assert.equal(json(again).code, 'TOO_MANY_RUNS');

    const listed = json(await app.inject({ method: 'GET', url: `/api-client/app-runs?projectId=${nodeProject}`, headers: auth(token) })).sessions;
    assert.equal(listed[0].id, session.id);
    assert.equal(listed[0].status, 'running');
    assert.equal((await app.inject({ method: 'GET', url: `/api-client/app-runs/${session.id}`, headers: auth(otherToken) })).statusCode, 404);
    assert.equal((await app.inject({ method: 'DELETE', url: `/api-client/app-runs/${session.id}`, headers: auth(viewerToken) })).statusCode, 403);

    // Nobody uses it for longer than its idle time: it stops by itself, and the runner is told.
    clock += running.idleTimeoutMs + 1000;
    const idled = await sweepIdleAppRuns();
    assert.deepEqual(idled, [session.id]);
    const after = await waitFor(session.id, (s) => s.status === 'stopped');
    assert.equal(after.stopReason, 'idle');
    assert.equal(after.proxyUrl, null);
    assert.ok(stops.some((s) => s.startsWith('apprun-')), 'the container session was stopped');
    await assert.rejects(fetch(`${running.proxyUrl}/`), 'the proxy is gone');
    const audit = await inTenant(() => pg.q<{ action: string; details: { reason?: string } }>(`SELECT action, details FROM audit_log WHERE tenant_id = $1 AND action LIKE 'api_client.app_run_%' ORDER BY id`, [tenant.tenantId]));
    assert.deepEqual(audit.map((a) => [a.action, a.details.reason ?? null]), [['api_client.app_run_started', null], ['api_client.app_run_stopped', 'idle']]);
    assert.equal(liveAppRuns(), 0);
  });

  test('a person stops a copy; a copy that will not start is failed in the runner\'s words', async () => {
    const started = json(await app.inject({ method: 'POST', url: '/api-client/app-runs', headers: auth(token), payload: { projectId: nodeProject, pullApproved: true, idleTimeoutMinutes: 5 } })).session as AppRunSession;
    const running = await waitFor(started.id, (s) => s.status !== 'starting');
    assert.equal(running.status, 'running');
    assert.equal(running.idleTimeoutMs, 5 * 60_000);
    const stopped = await app.inject({ method: 'DELETE', url: `/api-client/app-runs/${started.id}`, headers: auth(token) });
    assert.equal(stopped.statusCode, 200, stopped.body);
    assert.equal(json(stopped).session.status, 'stopped');
    assert.equal(json(stopped).session.stopReason, 'user');
    const row = await inTenant(() => pg.q1<{ status: string; stop_reason: string; stopped_by: string }>('SELECT status, stop_reason, stopped_by FROM app_run_sessions WHERE tenant_id = $1 AND id = $2', [tenant.tenantId, started.id]));
    assert.deepEqual(row, { status: 'stopped', stop_reason: 'user', stopped_by: tenant.userId });

    startBehaviour = 'fail';
    try {
      const failing = json(await app.inject({ method: 'POST', url: '/api-client/app-runs', headers: auth(token), payload: { projectId: nodeProject, pullApproved: true } })).session as AppRunSession;
      const failed = await waitFor(failing.id, (s) => s.status !== 'starting');
      assert.equal(failed.status, 'failed');
      assert.equal(failed.stopReason, 'failed_to_start');
      assert.match(failed.problem!, /The application did not start: The app did not start: exited with 1\. Error: cannot find module/);
      assert.equal(liveAppRuns(), 0, 'a failed copy is not live');
    } finally {
      startBehaviour = 'ok';
    }
  });

  test('a Windows application needs the project\'s host-run switch, then runs under IIS Express', async () => {
    const plan = json(await app.inject({ method: 'GET', url: `/api-client/app-runs/plan?projectId=${iisProject}`, headers: auth(token) })).plan;
    assert.equal(plan.runner, 'iis-express');
    assert.equal(plan.needsHostRunOptIn, true);
    assert.deepEqual(plan.cannotRun, []);
    const refused = await app.inject({ method: 'POST', url: '/api-client/app-runs', headers: auth(token), payload: { projectId: iisProject } });
    assert.equal(refused.statusCode, 403);
    assert.equal(json(refused).code, 'HOST_RUN_NOT_ALLOWED');

    const allowed = await app.inject({ method: 'PUT', url: `/projects/${iisProject}/host-run`, headers: auth(token), payload: { allow: true } });
    assert.equal(allowed.statusCode, 200, allowed.body);
    const started = json(await app.inject({ method: 'POST', url: '/api-client/app-runs', headers: auth(token), payload: { projectId: iisProject } })).session as AppRunSession;
    assert.equal(started.runner, 'iis-express');
    const running = await waitFor(started.id, (s) => s.status !== 'starting');
    assert.equal(running.status, 'running', JSON.stringify(running));
    assert.equal((running.notes.iis as { connectionStrings: number }).connectionStrings, 1);
    const page = await fetch(`${running.proxyUrl}/Default.aspx`);
    assert.equal(page.status, 200);
    await app.inject({ method: 'DELETE', url: `/api-client/app-runs/${started.id}`, headers: auth(token) });
    assert.ok(stops.some((s) => s.startsWith('iis-apprun-')), 'IIS Express was stopped');
  });

  test('switches turn running off with a reason, and at most two copies run for a workspace', async () => {
    process.env.SPECTRA_CONTAINERS = 'off';
    process.env.SPECTRA_HOST_RUN = 'off';
    try {
      const node = json(await app.inject({ method: 'GET', url: `/api-client/app-runs/plan?projectId=${nodeProject}`, headers: auth(token) })).plan;
      assert.ok(node.cannotRun.some((r: string) => /SPECTRA_CONTAINERS=off/.test(r)), JSON.stringify(node.cannotRun));
      const iis = json(await app.inject({ method: 'GET', url: `/api-client/app-runs/plan?projectId=${iisProject}`, headers: auth(token) })).plan;
      assert.ok(iis.cannotRun.some((r: string) => /SPECTRA_HOST_RUN=off/.test(r)));
      const refused = await app.inject({ method: 'POST', url: '/api-client/app-runs', headers: auth(token), payload: { projectId: nodeProject, pullApproved: true } });
      assert.equal(refused.statusCode, 400);
      assert.equal(json(refused).code, 'CANNOT_RUN');
    } finally {
      process.env.SPECTRA_CONTAINERS = 'on';
      process.env.SPECTRA_HOST_RUN = 'on';
    }
    process.env.SPECTRA_APP_RUN = 'off';
    try {
      const plan = json(await app.inject({ method: 'GET', url: `/api-client/app-runs/plan?projectId=${nodeProject}`, headers: auth(token) })).plan;
      assert.ok(plan.cannotRun.some((r: string) => /SPECTRA_APP_RUN=off/.test(r)));
    } finally {
      delete process.env.SPECTRA_APP_RUN;
    }

    const first = json(await app.inject({ method: 'POST', url: '/api-client/app-runs', headers: auth(token), payload: { projectId: nodeProject, pullApproved: true } })).session as AppRunSession;
    const second = json(await app.inject({ method: 'POST', url: '/api-client/app-runs', headers: auth(token), payload: { projectId: iisProject } })).session as AppRunSession;
    await waitFor(first.id, (s) => s.status === 'running');
    await waitFor(second.id, (s) => s.status === 'running');
    const thirdProject = `p-third-${tenant.slug}`;
    await inTenant(() =>
      pg.exec(`INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at) VALUES ($1, $2, 'third', 'upload', 'folder_bundle', 'node', 'react', 'main', $3, $3)`, [thirdProject, tenant.tenantId, new Date().toISOString()])
    );
    const src = path.join(getArtifactsDir(), tenant.tenantId, thirdProject, 'src');
    fs.mkdirSync(src, { recursive: true });
    fs.writeFileSync(path.join(src, 'index.html'), '<h1>static</h1>');
    const third = await app.inject({ method: 'POST', url: '/api-client/app-runs', headers: auth(token), payload: { projectId: thirdProject, pullApproved: true } });
    assert.equal(third.statusCode, 409, third.body);
    assert.match(json(third).error, /At most 2 copies/);

    assert.equal(await stopAllAppRuns('api_shutdown'), 2, 'a shutdown stops every live copy');
    const rows = await inTenant(() => pg.q<{ stop_reason: string }>('SELECT stop_reason FROM app_run_sessions WHERE tenant_id = $1 AND id = ANY($2::text[])', [tenant.tenantId, [first.id, second.id]]));
    assert.deepEqual(rows.map((r) => r.stop_reason), ['api_shutdown', 'api_shutdown']);
  });

  test('rows left running by a process that is gone are closed at boot, and nothing is killed', async () => {
    const orphanId = `orphan-${tenant.slug}`;
    const now = new Date().toISOString();
    await inTenant(() =>
      pg.exec(`INSERT INTO app_run_sessions (id, tenant_id, project_id, runner, status, url, proxy_url, last_activity_at, started_by, started_at) VALUES ($1, $2, $3, 'container', 'running', 'http://127.0.0.1:1', 'http://127.0.0.1:2', $4, $5, $4)`, [orphanId, tenant.tenantId, nodeProject, now, tenant.userId])
    );
    const marked = await markOrphanedAppRuns();
    assert.ok(marked >= 1);
    const row = await inTenant(() => pg.q1<{ status: string; stop_reason: string; proxy_url: string | null; problem: string }>('SELECT status, stop_reason, proxy_url, problem FROM app_run_sessions WHERE tenant_id = $1 AND id = $2', [tenant.tenantId, orphanId]));
    assert.equal(row?.status, 'stopped');
    assert.equal(row?.stop_reason, 'api_restart');
    assert.equal(row?.proxy_url, null);
    assert.match(row?.problem ?? '', /spectra\\runs/);
    const seen = json(await app.inject({ method: 'GET', url: `/api-client/app-runs/${orphanId}`, headers: auth(token) })).session;
    assert.equal(seen.status, 'stopped');
  });
});
