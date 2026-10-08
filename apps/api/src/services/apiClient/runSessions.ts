/**
 * Running an uploaded application so a person can use it from the browser (7 October 2026).
 *
 * The copy runs under IIS Express (a classic ASP.NET application, only for a project an owner or
 * admin allowed) or in containers (everything else the run profile recognises, PHP with Apache and
 * MariaDB and plain static sites included). SPECTRA's own reverse proxy sits in front of it, so the
 * browser opens the proxy's address and every click is recorded as the tenant's own test traffic:
 * on the map, in Live, never an outside hit. A run ends when the person stops it, when nobody has
 * used it for a while, or when the API shuts down; a row left running by a crash is marked at the
 * next start. Nothing is ever killed that this process did not start.
 *
 * The runners, the engine and the clock are injected (AppRunDeps), so the tests drive this with
 * fakes and the live tests drive it with the real IIS Express and Podman.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { nanoid } from 'nanoid';
import { exec as dbExec, getArtifactsDir, q, q1, withAdmin, withTenant } from '../../db/client';
import { engineFor } from '../../traffic/engine';
import { ReverseProxy } from '../../traffic/proxy';
import { getSseHub } from '../../traffic/sseHub';
import { ContainerSession, DEFAULT_LIMITS, detectEngine, probeLimits, spawnExec, waitForApp, type EngineInfo, type Exec, type StepResult } from '../../verification/containerRunner';
import { findIisTools, frameworkWebApp, startIisRun, type IisRun, type IisTools } from '../../verification/iisExpressRunner';
import { detectRunProfile, IMAGE_APPROX_BYTES, type RunProfile } from '../../verification/runProfile';
import { writeAudit } from '../audit';
import { hostRunSetting } from '../projects/hostRun';
import { readRepository } from '../scan/inventory';
import { ApiClientError } from './errors';
import { setAppRunProvider, type LiveAppRun } from './targets';

export type Runner = 'iis-express' | 'container';
export type SessionStatus = 'starting' | 'running' | 'stopping' | 'stopped' | 'failed';
export type StopReason = 'user' | 'idle' | 'api_shutdown' | 'api_restart' | 'crashed' | 'failed_to_start';

export interface ImagePlan {
  image: string;
  role: 'app' | 'service';
  /** Null when no engine could be asked. */
  present: boolean | null;
  approxBytes: number | null;
}

export interface AppRunPlan {
  projectId: string;
  runner: Runner | null;
  stack: string | null;
  images: ImagePlan[];
  /** An image is not on this computer: starting needs `pullApproved`. */
  needsApproval: boolean;
  /** A Windows application, and running it here is off for the project. */
  needsHostRunOptIn: boolean;
  hostRunAllowed: boolean;
  /** Why it cannot run here, in plain words. Empty when it can. */
  cannotRun: string[];
  notes: string[];
  limits: { perProject: number; perTenant: number; idleMinutes: number };
}

export interface AppRunSession {
  id: string;
  projectId: string;
  runner: Runner;
  stack: string | null;
  status: SessionStatus;
  url: string | null;
  proxyUrl: string | null;
  problem: string | null;
  notes: Record<string, unknown>;
  idleTimeoutMs: number;
  lastActivityAt: string;
  startedBy: string;
  startedAt: string;
  stoppedAt: string | null;
  stoppedBy: string | null;
  stopReason: StopReason | null;
  /** For a running copy: how long until the idle stop, as of now. */
  idleRemainingMs?: number;
}

/** The part of a ContainerSession a run uses, so a test can hand in a fake. */
export interface SessionLike {
  prepare(): Promise<StepResult>;
  install(): Promise<StepResult>;
  build(): Promise<StepResult>;
  start(env: Record<string, string>): Promise<{ result: StepResult; url: string | null }>;
  appRunning(): Promise<boolean>;
  appLogs(): Promise<string>;
  stop(): Promise<void>;
}

export interface AppRunDeps {
  now: () => number;
  findIisTools: () => Promise<IisTools>;
  startIisRun: typeof startIisRun;
  detectEngine: () => Promise<EngineInfo | null>;
  exec: Exec;
  imagePresent: (engine: EngineInfo, image: string) => Promise<boolean>;
  pullImage: (engine: EngineInfo, image: string) => Promise<{ ok: boolean; detail: string }>;
  createSession: (engine: EngineInfo, profile: RunProfile, hostDir: string, sessionId: string) => Promise<SessionLike>;
  waitForApp: typeof waitForApp;
  fetchImpl: typeof fetch;
  startTimeoutMs: number;
}

const realDeps: AppRunDeps = {
  now: () => Date.now(),
  findIisTools: () => findIisTools(),
  startIisRun,
  detectEngine: () => detectEngine(spawnExec),
  exec: spawnExec,
  imagePresent: async (engine, image) => (await spawnExec(engine.cli, ['image', 'exists', image], { timeoutMs: 30_000 })).exitCode === 0,
  pullImage: async (engine, image) => {
    const r = await spawnExec(engine.cli, ['pull', image], { timeoutMs: 15 * 60_000 });
    return r.exitCode === 0 ? { ok: true, detail: `${image} downloaded.` } : { ok: false, detail: `${image} could not be downloaded: ${(r.stderr || r.stdout).trim().slice(-400) || r.spawnError || 'unknown reason'}` };
  },
  createSession: async (engine, profile, hostDir, sessionId) => {
    const support = await probeLimits(engine, profile.image, spawnExec);
    return new ContainerSession(engine, profile, hostDir, sessionId, spawnExec, DEFAULT_LIMITS, support);
  },
  waitForApp,
  fetchImpl: fetch,
  startTimeoutMs: 180_000,
};

let deps: AppRunDeps = { ...realDeps };

/** Tests hand in fakes here; `resetAppRunDeps` puts the real runners back. */
export function configureAppRuns(overrides: Partial<AppRunDeps>): void {
  deps = { ...realDeps, ...overrides };
}

export function resetAppRunDeps(): void {
  deps = { ...realDeps };
}

const PER_PROJECT = 1;
const PER_TENANT = 2;
const SWEEP_MS = 60_000;
const DEFAULT_IDLE_MINUTES = 30;
const MAX_IDLE_MINUTES = 8 * 60;

function idleMinutes(): number {
  const n = Number(process.env.SPECTRA_APP_RUN_IDLE_MINUTES);
  return Number.isFinite(n) && n > 0 ? Math.min(n, MAX_IDLE_MINUTES) : DEFAULT_IDLE_MINUTES;
}

const off = (name: string) => (process.env[name] ?? '').toLowerCase() === 'off';

interface Live {
  session: AppRunSession;
  tenantId: string;
  userId: string;
  proxy: ReverseProxy | null;
  stopRunner: (() => Promise<void>) | null;
  stopping: boolean;
}

const live = new Map<string, Live>();
let sweeper: ReturnType<typeof setInterval> | null = null;

// Every live copy with whose it is: the targets gate lets a tenant reach its own and refuses the others'.
setAppRunProvider((): LiveAppRun[] =>
  [...live.values()]
    .filter((l) => l.session.status === 'running' && l.session.url)
    .map((l) => ({ tenantId: l.tenantId, id: l.session.id, projectId: l.session.projectId, origin: new URL(l.session.url!).origin, ...(l.session.proxyUrl ? { proxyOrigin: new URL(l.session.proxyUrl).origin } : {}) }))
);

function view(l: Live): AppRunSession {
  const s = l.session;
  if (s.status !== 'running') return { ...s };
  return { ...s, idleRemainingMs: Math.max(0, s.idleTimeoutMs - (deps.now() - Date.parse(s.lastActivityAt))) };
}

// ---- planning ---------------------------------------------------------------------------------------------

function sourceDir(tenantId: string, projectId: string): string {
  return path.join(getArtifactsDir(), tenantId, projectId, 'src');
}

async function requireProject(tenantId: string, projectId: string): Promise<void> {
  const row = await q1<{ id: string }>('SELECT id FROM projects WHERE id = $1 AND tenant_id = $2', [projectId, tenantId]);
  if (!row) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
}

/** What would happen if this project were started now. The caller is inside the tenant scope. */
export async function planAppRun(tenantId: string, projectId: string): Promise<AppRunPlan> {
  await requireProject(tenantId, projectId);
  const plan: AppRunPlan = { projectId, runner: null, stack: null, images: [], needsApproval: false, needsHostRunOptIn: false, hostRunAllowed: false, cannotRun: [], notes: [], limits: { perProject: PER_PROJECT, perTenant: PER_TENANT, idleMinutes: idleMinutes() } };
  if (off('SPECTRA_APP_RUN')) plan.cannotRun.push('Running uploads is switched off on this server (SPECTRA_APP_RUN=off).');

  const src = sourceDir(tenantId, projectId);
  if (!fs.existsSync(src)) {
    plan.cannotRun.push('This project has no uploaded files on this server to run. Upload the application as a ZIP or folder first.');
    return plan;
  }
  const files = readRepository(src).files;
  const framework = frameworkWebApp(files);
  if (framework) {
    plan.runner = 'iis-express';
    plan.stack = 'aspnet-framework';
    plan.hostRunAllowed = (await hostRunSetting(tenantId, projectId)).allowed;
    plan.needsHostRunOptIn = !plan.hostRunAllowed;
    plan.notes.push(`Classic ASP.NET application (${framework.webConfig}); it runs under IIS Express on the computer the API runs on, with every connection string pointed at nothing.`);
    if (off('SPECTRA_HOST_RUN')) plan.cannotRun.push('Running Windows applications on this computer is switched off (SPECTRA_HOST_RUN=off).');
    else {
      const tools = await deps.findIisTools();
      if (!tools.iisExpress) plan.cannotRun.push(`IIS Express is not on this computer. ${tools.missing.join(' ')}`);
    }
    if (plan.needsHostRunOptIn && !plan.cannotRun.length) plan.notes.push('An owner or admin must allow running this project on this computer first (the Host run switch under the project).');
    return plan;
  }

  const profile = detectRunProfile(files);
  if (!profile) {
    plan.cannotRun.push('The stack of this upload was not recognised, so there is no way to start it here. Recognised: Node, .NET (SDK style), Python, Java (Maven, Gradle), PHP, Ruby, Go, and plain HTML sites.');
    return plan;
  }
  plan.runner = 'container';
  plan.stack = profile.stack;
  plan.notes.push(...profile.notes);
  if (!profile.start.length || !profile.port) plan.cannotRun.push('The run profile has no start command or port, so the application cannot be started. Confirm how it starts under Remediate.');
  if (off('SPECTRA_CONTAINERS')) plan.cannotRun.push('Running projects in containers is switched off on this server (SPECTRA_CONTAINERS=off).');

  const images = [profile.image, ...profile.services.map((s) => s.image)];
  let engine: EngineInfo | null = null;
  if (!off('SPECTRA_CONTAINERS')) {
    engine = await deps.detectEngine().catch(() => null);
    if (!engine) plan.cannotRun.push('No container engine (Podman or Docker) is installed where the API runs.');
    else if (!engine.ready) plan.cannotRun.push(`The container engine is not ready: ${engine.detail}`);
  }
  for (const [i, image] of images.entries()) {
    const present = engine?.ready ? await deps.imagePresent(engine, image).catch(() => false) : null;
    plan.images.push({ image, role: i === 0 ? 'app' : 'service', present, approxBytes: IMAGE_APPROX_BYTES[image] ?? null });
  }
  plan.needsApproval = plan.images.some((i) => i.present === false);
  return plan;
}

// ---- rows -----------------------------------------------------------------------------------------------------

type Row = {
  id: string;
  project_id: string;
  runner: Runner;
  stack: string | null;
  status: SessionStatus;
  url: string | null;
  proxy_url: string | null;
  problem: string | null;
  notes: Record<string, unknown> | null;
  idle_timeout_ms: number;
  last_activity_at: string;
  started_by: string;
  started_at: string;
  stopped_at: string | null;
  stopped_by: string | null;
  stop_reason: StopReason | null;
};

function ofRow(r: Row): AppRunSession {
  return {
    id: r.id,
    projectId: r.project_id,
    runner: r.runner,
    stack: r.stack,
    status: r.status,
    url: r.url,
    proxyUrl: r.proxy_url,
    problem: r.problem,
    notes: r.notes ?? {},
    idleTimeoutMs: Number(r.idle_timeout_ms),
    lastActivityAt: r.last_activity_at,
    startedBy: r.started_by,
    startedAt: r.started_at,
    stoppedAt: r.stopped_at,
    stoppedBy: r.stopped_by,
    stopReason: r.stop_reason,
  };
}

async function saveSession(tenantId: string, userId: string, s: AppRunSession): Promise<void> {
  await withTenant(tenantId, userId, () =>
    dbExec(
      `UPDATE app_run_sessions SET status = $3, url = $4, proxy_url = $5, problem = $6, notes = $7::jsonb, last_activity_at = $8, stopped_at = $9, stopped_by = $10, stop_reason = $11, stack = $12
        WHERE tenant_id = $1 AND id = $2`,
      [tenantId, s.id, s.status, s.url, s.proxyUrl, s.problem, JSON.stringify(s.notes), s.lastActivityAt, s.stoppedAt, s.stoppedBy, s.stopReason, s.stack]
    )
  );
}

/** Recent sessions of a project, the live one first. The caller is inside the tenant scope. */
export async function listAppRuns(tenantId: string, projectId: string, limit = 10): Promise<AppRunSession[]> {
  const rows = await q<Row>('SELECT * FROM app_run_sessions WHERE tenant_id = $1 AND project_id = $2 ORDER BY started_at DESC LIMIT $3', [tenantId, projectId, Math.min(Math.max(1, limit), 50)]);
  return rows.map((r) => {
    const l = live.get(r.id);
    return l && l.tenantId === tenantId ? view(l) : ofRow(r);
  });
}

/** One session: live when it is, from its row otherwise. `inScope` opens a tenant transaction for the row read. */
export async function getAppRun(tenantId: string, id: string, inScope: <T>(fn: () => Promise<T>) => Promise<T>): Promise<AppRunSession | null> {
  const l = live.get(id);
  if (l && l.tenantId === tenantId) return view(l);
  const row = await inScope(() => q1<Row>('SELECT * FROM app_run_sessions WHERE tenant_id = $1 AND id = $2', [tenantId, id]));
  return row ? ofRow(row) : null;
}

// ---- starting -----------------------------------------------------------------------------------------------

export interface StartAppRunInput {
  projectId: string;
  pullApproved?: boolean;
  idleTimeoutMinutes?: number;
}

function ensureSweeper(): void {
  if (sweeper) return;
  sweeper = setInterval(() => void sweepIdleAppRuns(), SWEEP_MS);
  sweeper.unref?.();
}

/** Start a run. The caller is outside any tenant transaction. Answers once the row says `starting`. */
export async function startAppRun(tenantId: string, userId: string, input: StartAppRunInput): Promise<AppRunSession> {
  const plan = await withTenant(tenantId, userId, () => planAppRun(tenantId, input.projectId));
  if (plan.cannotRun.length) throw new ApiClientError(400, 'CANNOT_RUN', plan.cannotRun.join(' '));
  if (plan.runner === 'iis-express' && !plan.hostRunAllowed) {
    throw new ApiClientError(403, 'HOST_RUN_NOT_ALLOWED', 'This is a Windows application, and running it on this computer is off for this project. An owner or admin can allow it under the project (Host run), and it can then be started here.');
  }
  if (plan.needsApproval && input.pullApproved !== true) {
    const error = new ApiClientError(409, 'IMAGE_APPROVAL_REQUIRED', `${plan.images.filter((i) => i.present === false).length} image(s) must be downloaded first. Approve the download to start.`);
    (error as ApiClientError & { images?: ImagePlan[] }).images = plan.images;
    throw error;
  }

  const mine = [...live.values()].filter((l) => l.tenantId === tenantId && (l.session.status === 'starting' || l.session.status === 'running' || l.session.status === 'stopping'));
  if (mine.some((l) => l.session.projectId === input.projectId)) throw new ApiClientError(409, 'TOO_MANY_RUNS', 'A copy of this project is already running. Stop it before starting another.');
  if (mine.length >= PER_TENANT) throw new ApiClientError(409, 'TOO_MANY_RUNS', `At most ${PER_TENANT} copies run at once for a workspace. Stop one before starting another.`);

  const minutes = input.idleTimeoutMinutes !== undefined && Number.isFinite(input.idleTimeoutMinutes) && input.idleTimeoutMinutes > 0 ? Math.min(input.idleTimeoutMinutes, MAX_IDLE_MINUTES) : plan.limits.idleMinutes;
  const nowIso = new Date(deps.now()).toISOString();
  const session: AppRunSession = {
    id: nanoid(),
    projectId: input.projectId,
    runner: plan.runner!,
    stack: plan.stack,
    status: 'starting',
    url: null,
    proxyUrl: null,
    problem: null,
    notes: { images: plan.images, steps: [] as string[] },
    idleTimeoutMs: Math.round(minutes * 60_000),
    lastActivityAt: nowIso,
    startedBy: userId,
    startedAt: nowIso,
    stoppedAt: null,
    stoppedBy: null,
    stopReason: null,
  };
  await withTenant(tenantId, userId, async () => {
    await dbExec(
      `INSERT INTO app_run_sessions (id, tenant_id, project_id, runner, stack, status, notes, idle_timeout_ms, last_activity_at, started_by, started_at)
       VALUES ($1,$2,$3,$4,$5,'starting',$6::jsonb,$7,$8,$9,$8)`,
      [session.id, tenantId, input.projectId, session.runner, session.stack, JSON.stringify(session.notes), session.idleTimeoutMs, nowIso, userId]
    );
    await writeAudit({ tenantId, actorUserId: userId, action: 'api_client.app_run_started', resourceType: 'project', resourceId: input.projectId, metadata: { sessionId: session.id, runner: session.runner, stack: session.stack, pullApproved: input.pullApproved === true } });
  });

  const entry: Live = { session, tenantId, userId, proxy: null, stopRunner: null, stopping: false };
  live.set(session.id, entry);
  ensureSweeper();
  void bringUp(entry, plan, input.pullApproved === true).catch(async (error) => {
    await fail(entry, `The run could not be set up: ${error instanceof Error ? error.message : String(error)}`);
  });
  return view(entry);
}

async function fail(entry: Live, problem: string): Promise<void> {
  const s = entry.session;
  if (entry.stopRunner) await entry.stopRunner().catch(() => undefined);
  entry.stopRunner = null;
  if (entry.proxy) await entry.proxy.close().catch(() => undefined);
  entry.proxy = null;
  // The failed state is written first and then taken on and dropped from the live set in one step, so
  // the copy is never reported failed while it still counts against the limits (a second start then
  // would be refused as "already running").
  const stoppedAt = new Date(deps.now()).toISOString();
  const ended: AppRunSession = { ...s, status: 'failed', problem, stoppedAt, stopReason: 'failed_to_start' };
  await saveSession(entry.tenantId, entry.userId, ended).catch(() => undefined);
  Object.assign(s, ended);
  live.delete(s.id);
  getSseHub().publish({ id: nanoid(), type: 'proxy', at: stoppedAt, tenantId: entry.tenantId, projectId: s.projectId, summary: `The copy of the project could not start: ${problem.slice(0, 200)}`, data: { sessionId: s.id, status: 'failed' } });
}

const note = (entry: Live, text: string) => {
  const steps = Array.isArray(entry.session.notes.steps) ? (entry.session.notes.steps as string[]) : [];
  entry.session.notes = { ...entry.session.notes, steps: [...steps, text].slice(-30) };
};

async function bringUp(entry: Live, plan: AppRunPlan, pullApproved: boolean): Promise<void> {
  const { tenantId, userId } = entry;
  const s = entry.session;
  const src = sourceDir(tenantId, s.projectId);
  let url: string | null = null;

  if (plan.runner === 'iis-express') {
    const files = readRepository(src).files;
    const app = frameworkWebApp(files);
    if (!app) return fail(entry, 'The upload no longer looks like a classic ASP.NET application.');
    const tools = await deps.findIisTools();
    note(entry, 'Copying the application and starting IIS Express.');
    await saveSession(tenantId, userId, s).catch(() => undefined);
    const run: IisRun = await deps.startIisRun({ tools, srcDir: src, app, changes: {}, label: `apprun-${s.id.slice(0, 8)}`, startTimeoutMs: deps.startTimeoutMs, fetchImpl: deps.fetchImpl });
    entry.stopRunner = () => run.stop();
    s.notes = { ...s.notes, iis: run.notes };
    if (run.problem || !run.url) return fail(entry, run.problem ?? 'IIS Express gave no address.');
    url = run.url;
  } else {
    const files = readRepository(src).files;
    const profile = detectRunProfile(files);
    if (!profile) return fail(entry, 'The stack of this upload was not recognised.');
    const engine = await deps.detectEngine();
    if (!engine?.ready) return fail(entry, engine ? `The container engine is not ready: ${engine.detail}` : 'No container engine is installed where the API runs.');

    const missing = plan.images.filter((i) => i.present === false).map((i) => i.image);
    if (missing.length) {
      if (!pullApproved) return fail(entry, 'The images were not approved for download.');
      for (const image of missing) {
        note(entry, `Downloading ${image}.`);
        await saveSession(tenantId, userId, s).catch(() => undefined);
        const pulled = await deps.pullImage(engine, image);
        if (!pulled.ok) return fail(entry, pulled.detail);
        note(entry, pulled.detail);
      }
      s.notes = { ...s.notes, pulled: missing };
    }

    // The upload is copied in full to a throwaway folder on this computer (never mounting the
    // upload itself, which may live in a synced folder), then into the engine by the session.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-apprun-'));
    fs.cpSync(src, dir, { recursive: true, filter: (p) => path.basename(p) !== '.git' });
    const session = await deps.createSession(engine, profile, dir.replace(/\\/g, '/'), `apprun-${s.id.slice(0, 10)}`);
    entry.stopRunner = async () => {
      await session.stop().catch(() => undefined);
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
    };
    const steps: Array<[string, () => Promise<StepResult>]> = [
      ['Copying the project into the engine', () => session.prepare()],
      ['Installing dependencies', () => session.install()],
      ['Building', () => session.build()],
    ];
    for (const [label, step] of steps) {
      note(entry, `${label}.`);
      await saveSession(tenantId, userId, s).catch(() => undefined);
      const result = await step();
      if (result.status === 'failed') return fail(entry, `${label} failed: ${result.detail} ${result.output.slice(-500)}`.trim());
    }
    const env: Record<string, string> = {};
    for (const service of profile.services) Object.assign(env, service.connect);
    note(entry, 'Starting the application.');
    await saveSession(tenantId, userId, s).catch(() => undefined);
    const started = await session.start({});
    if (started.result.status !== 'passed' || !started.url) return fail(entry, `The application did not start: ${started.result.detail} ${started.result.output.slice(-500)}`.trim());
    const up = await deps.waitForApp(started.url, profile.healthPath, deps.startTimeoutMs, deps.fetchImpl, () => session.appRunning());
    if (!up.ok) return fail(entry, `${up.detail} ${(await session.appLogs().catch(() => '')).slice(-500)}`.trim());
    s.notes = { ...s.notes, services: profile.services.map((x) => ({ name: x.name, image: x.image, env: Object.keys(x.connect) })), healthPath: profile.healthPath, env: Object.keys(env) };
    url = started.url;
  }

  // The proxy in front of the copy: what the browser opens. Each exchange keeps the copy alive and is
  // recorded as the tenant's own test traffic.
  let proxy: ReverseProxy;
  try {
    proxy = new ReverseProxy({
      upstream: url,
      rewriteLocation: true,
      allowSelfSignedUpstream: true,
      onExchange: (raw) => {
        s.lastActivityAt = new Date(deps.now()).toISOString();
        return withTenant(tenantId, userId, async () => {
          const engine = await engineFor(tenantId, s.projectId);
          await engine.observeRaw({ ...raw, testTraffic: true });
          // Save the endpoint now, as a send does (recordAsTraffic): the engine skips a save within 250 ms of
          // the last one, so a click right after another (a page, then its redirect) would stay off the map.
          await engine.flush();
        });
      },
    });
    const listen = await proxy.listen(0, '127.0.0.1');
    entry.proxy = proxy;
    s.proxyUrl = `http://${listen.host}:${listen.port}`;
  } catch (error) {
    return fail(entry, `The copy is running at ${url} but SPECTRA's proxy could not be put in front of it: ${error instanceof Error ? error.message : String(error)}`);
  }
  s.url = url;
  s.status = 'running';
  s.lastActivityAt = new Date(deps.now()).toISOString();
  note(entry, `Running. Open ${s.proxyUrl}.`);
  await saveSession(tenantId, userId, s);
  getSseHub().publish({ id: nanoid(), type: 'proxy', at: s.lastActivityAt, tenantId, projectId: s.projectId, summary: `A copy of the project is running: ${s.proxyUrl} (through SPECTRA's proxy, as test traffic)`, data: { sessionId: s.id, status: 'running', proxyUrl: s.proxyUrl } });
}

// ---- stopping -----------------------------------------------------------------------------------------------

async function bringDown(entry: Live, reason: StopReason, by: string | null): Promise<AppRunSession> {
  if (entry.stopping) return view(entry);
  entry.stopping = true;
  const s = entry.session;
  s.status = 'stopping';
  if (entry.proxy) await entry.proxy.close().catch(() => undefined);
  entry.proxy = null;
  if (entry.stopRunner) await entry.stopRunner().catch(() => undefined);
  entry.stopRunner = null;
  s.status = 'stopped';
  s.stoppedAt = new Date(deps.now()).toISOString();
  s.stoppedBy = by;
  s.stopReason = reason;
  s.proxyUrl = null;
  live.delete(s.id);
  await saveSession(entry.tenantId, entry.userId, s).catch(() => undefined);
  await withTenant(entry.tenantId, entry.userId, () =>
    writeAudit({ tenantId: entry.tenantId, actorUserId: by, actorType: by ? 'user' : 'system', action: 'api_client.app_run_stopped', resourceType: 'project', resourceId: s.projectId, metadata: { sessionId: s.id, reason } })
  ).catch(() => undefined);
  getSseHub().publish({ id: nanoid(), type: 'proxy', at: s.stoppedAt, tenantId: entry.tenantId, projectId: s.projectId, summary: `The copy of the project stopped (${reason.replace('_', ' ')}).`, data: { sessionId: s.id, status: 'stopped', reason } });
  return { ...s };
}

/** Stop a run. The caller is outside any tenant transaction. */
export async function stopAppRun(tenantId: string, userId: string, id: string): Promise<AppRunSession | null> {
  const l = live.get(id);
  if (l && l.tenantId === tenantId) return bringDown(l, 'user', userId);
  const row = await withTenant(tenantId, userId, () => q1<Row>('SELECT * FROM app_run_sessions WHERE tenant_id = $1 AND id = $2', [tenantId, id]));
  if (!row) return null;
  const s = ofRow(row);
  if (s.status === 'starting' || s.status === 'running' || s.status === 'stopping') {
    // Known only from its row: another API process started it, or this one restarted. Nothing to kill here.
    s.status = 'stopped';
    s.stoppedAt = new Date(deps.now()).toISOString();
    s.stoppedBy = userId;
    s.stopReason = 'api_restart';
    s.problem = s.problem ?? 'This copy was started by an API process that is no longer running; its row is closed. Anything left behind is under %LOCALAPPDATA%\\spectra\\runs or in the container engine.';
    await saveSession(tenantId, userId, s);
  }
  return s;
}

/** Copies nobody has used for their idle time are stopped. Runs once a minute while anything is live. */
export async function sweepIdleAppRuns(): Promise<string[]> {
  const stopped: string[] = [];
  for (const entry of [...live.values()]) {
    const s = entry.session;
    if (s.status !== 'running') continue;
    if (deps.now() - Date.parse(s.lastActivityAt) >= s.idleTimeoutMs) {
      await bringDown(entry, 'idle', null);
      stopped.push(s.id);
    }
  }
  if (!live.size && sweeper) {
    clearInterval(sweeper);
    sweeper = null;
  }
  return stopped;
}

/** Every live copy, for a clean shutdown and for tests. */
export async function stopAllAppRuns(reason: StopReason = 'api_shutdown'): Promise<number> {
  const entries = [...live.values()];
  for (const entry of entries) await bringDown(entry, reason, null);
  if (sweeper) {
    clearInterval(sweeper);
    sweeper = null;
  }
  return entries.length;
}

/**
 * At boot: rows left `starting` or `running` by a process that is gone. Nothing is killed, because
 * this process did not start it; the row is closed and the problem text says where leftovers are.
 */
export async function markOrphanedAppRuns(): Promise<number> {
  const at = new Date().toISOString();
  return withAdmin(async (client) => {
    const r = await client.query(
      `UPDATE spectra.app_run_sessions SET status = 'stopped', stop_reason = 'api_restart', stopped_at = $1, proxy_url = NULL,
          problem = COALESCE(problem, 'The API restarted while this copy was running. It was not stopped by SPECTRA; anything left behind is under %LOCALAPPDATA%\\spectra\\runs or in the container engine (podman ps -a, names starting with spectra-apprun).')
        WHERE status IN ('starting', 'running', 'stopping')`,
      [at]
    );
    return r.rowCount ?? 0;
  });
}

/** How many copies are live, for tests. */
export function liveAppRuns(): number {
  return live.size;
}
