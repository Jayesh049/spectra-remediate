/**
 * Installing, building, testing and running a project inside containers (Remediate search, 4 Oct 2026).
 *
 * The isolation is the point. A container sees one folder of the host: a temporary copy of the
 * project with the fix applied. It gets no environment from the host, drops every Linux capability
 * except the few package managers need, has CPU, memory and process limits, and a time limit on every
 * command. Installing may reach the package registry; building and testing get no network at all; the
 * running app and the services it needs (a database) share a private network, and only the app's one
 * port is published, on 127.0.0.1. Everything a session creates is removed when it stops.
 *
 * The container engine (Podman, or Docker) is called through its command line. When none is installed
 * or its machine is not running, the caller is told so and every step reports "not run".
 */
import { spawn } from 'node:child_process';
import net from 'node:net';
import type { RunProfile } from './runProfile';

export interface ExecResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  spawnError: string | null;
  durationMs: number;
}

export type Exec = (cli: string, args: string[], options: { timeoutMs: number }) => Promise<ExecResult>;

const OUTPUT_LIMIT = 2 * 1024 * 1024;

/**
 * Only what the container engine's own command line needs to find its configuration and machine on
 * this computer. The project's commands never see any of it: they run inside the container.
 */
function engineEnvironment(): NodeJS.ProcessEnv {
  const keep = ['PATH', 'Path', 'SystemRoot', 'SYSTEMROOT', 'WINDIR', 'USERPROFILE', 'HOME', 'APPDATA', 'LOCALAPPDATA', 'TEMP', 'TMP', 'XDG_RUNTIME_DIR', 'DOCKER_HOST', 'CONTAINER_HOST', 'CONTAINER_CONNECTION'];
  const env: NodeJS.ProcessEnv = {};
  for (const key of keep) if (process.env[key] !== undefined) env[key] = process.env[key];
  return env;
}

export const spawnExec: Exec = (cli, args, { timeoutMs }) =>
  new Promise((resolve) => {
    const started = Date.now();
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let child;
    try {
      child = spawn(cli, args, { shell: false, env: engineEnvironment(), windowsHide: true });
    } catch (error) {
      resolve({ exitCode: null, stdout: '', stderr: '', timedOut: false, spawnError: error instanceof Error ? error.message : String(error), durationMs: 0 });
      return;
    }
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);
    child.stdout.on('data', (d: Buffer) => {
      if (stdout.length < OUTPUT_LIMIT) stdout += d.toString('utf8');
    });
    child.stderr.on('data', (d: Buffer) => {
      if (stderr.length < OUTPUT_LIMIT) stderr += d.toString('utf8');
    });
    child.on('error', (error) => {
      clearTimeout(timer);
      resolve({ exitCode: null, stdout, stderr, timedOut, spawnError: error.message, durationMs: Date.now() - started });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ exitCode: code, stdout, stderr, timedOut, spawnError: null, durationMs: Date.now() - started });
    });
  });

export interface EngineInfo {
  cli: 'podman' | 'docker';
  version: string;
  /** False when the engine is installed but cannot run containers yet (its machine is stopped). */
  ready: boolean;
  detail: string;
}

/** The container engine on this computer, or null when none is installed. */
export async function detectEngine(exec: Exec = spawnExec): Promise<EngineInfo | null> {
  for (const cli of ['podman', 'docker'] as const) {
    const version = await exec(cli, ['--version'], { timeoutMs: 15_000 });
    if (version.spawnError || version.exitCode !== 0) continue;
    const info = await exec(cli, ['info', '--format', '{{.Host.Os}}'], { timeoutMs: 30_000 });
    const ready = info.exitCode === 0;
    return {
      cli,
      version: version.stdout.trim(),
      ready,
      detail: ready
        ? `${version.stdout.trim()} is ready.`
        : cli === 'podman'
          ? `${version.stdout.trim()} is installed but cannot run containers yet: start the Podman machine in Podman Desktop.`
          : `${version.stdout.trim()} is installed but its engine is not running.`,
    };
  }
  return null;
}

export type StepName = 'install' | 'build' | 'test' | 'services' | 'start';

export interface StepResult {
  step: StepName;
  status: 'passed' | 'failed' | 'not_run';
  detail: string;
  exitCode: number | null;
  durationMs: number;
  /** The last part of the output, kept as evidence. */
  output: string;
}

const tail = (r: ExecResult) => `${r.stdout}\n${r.stderr}`.trim().slice(-4000);

/** The Linux capabilities package managers may need; everything else is dropped. */
const CAPABILITIES = ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'SETGID', 'SETUID'];

/** Caches live in named volumes inside the engine's machine, never in a host folder. */
const CACHE_VOLUMES: Partial<Record<RunProfile['stack'], string>> = {
  node: 'spectra-cache-npm:/root/.npm',
  dotnet: 'spectra-cache-nuget:/root/.nuget/packages',
  python: 'spectra-cache-pip:/root/.cache/pip',
  'java-maven': 'spectra-cache-maven:/root/.m2',
  'java-gradle': 'spectra-cache-gradle:/home/gradle/.gradle',
  ruby: 'spectra-cache-gems:/usr/local/bundle',
  go: 'spectra-cache-go:/go/pkg/mod',
};

export interface Limits {
  cpus: number;
  memory: string;
  pids: number;
  installMs: number;
  buildMs: number;
  testMs: number;
  startMs: number;
}

export const DEFAULT_LIMITS: Limits = { cpus: 2, memory: '2g', pids: 512, installMs: 15 * 60_000, buildMs: 10 * 60_000, testMs: 15 * 60_000, startMs: 3 * 60_000 };

/** A free port on 127.0.0.1 for publishing the app. */
export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as net.AddressInfo).port;
      server.close(() => resolve(port));
    });
  });
}

/**
 * One project copy in containers. `hostDir` is the temporary copy with the fix applied (or the
 * untouched copy, for the "before" run); it is the only host folder a container sees.
 */
export class ContainerSession {
  private readonly started: string[] = [];
  private network: string | null = null;
  readonly name: string;

  constructor(
    private readonly engine: EngineInfo,
    private readonly profile: RunProfile,
    private readonly hostDir: string,
    sessionId: string,
    private readonly exec: Exec = spawnExec,
    private readonly limits: Limits = DEFAULT_LIMITS
  ) {
    this.name = `spectra-${sessionId.toLowerCase().replace(/[^a-z0-9-]/g, '').slice(0, 40)}`;
  }

  private baseArgs(network: 'registry' | 'none' | string): string[] {
    const args = [
      '--cap-drop=ALL',
      ...CAPABILITIES.map((c) => `--cap-add=${c}`),
      '--security-opt=no-new-privileges',
      `--pids-limit=${this.limits.pids}`,
      `--memory=${this.limits.memory}`,
      `--cpus=${this.limits.cpus}`,
      '-v',
      `${this.hostDir}:/work`,
      '-w',
      this.profile.workdir === '.' ? '/work' : `/work/${this.profile.workdir}`,
    ];
    if (network === 'none') args.push('--network=none');
    else if (network !== 'registry') args.push(`--network=${network}`);
    const cache = CACHE_VOLUMES[this.profile.stack];
    if (cache) args.push('-v', cache);
    return args;
  }

  private async oneShot(step: StepName, command: string[], network: 'registry' | 'none', timeoutMs: number, env: Record<string, string> = {}): Promise<StepResult> {
    if (!command.length) return { step, status: 'not_run', detail: `The run profile has no ${step} command.`, exitCode: null, durationMs: 0, output: '' };
    const envArgs = Object.entries(env).flatMap(([k, v]) => ['-e', `${k}=${v}`]);
    const r = await this.exec(this.engine.cli, ['run', '--rm', ...this.baseArgs(network), ...envArgs, this.profile.image, ...command], { timeoutMs });
    if (r.spawnError) return { step, status: 'not_run', detail: `${this.engine.cli} could not be started: ${r.spawnError}`, exitCode: null, durationMs: r.durationMs, output: '' };
    if (r.timedOut) return { step, status: 'failed', detail: `${command.join(' ')} did not finish within ${Math.round(timeoutMs / 1000)} s.`, exitCode: null, durationMs: r.durationMs, output: tail(r) };
    return {
      step,
      status: r.exitCode === 0 ? 'passed' : 'failed',
      detail: r.exitCode === 0 ? `${command.join(' ')} succeeded.` : `${command.join(' ')} exited with ${r.exitCode}.`,
      exitCode: r.exitCode,
      durationMs: r.durationMs,
      output: tail(r),
    };
  }

  /** Dependencies, with the registry reachable and install scripts off where the tool allows. */
  install(): Promise<StepResult> {
    return this.oneShot('install', this.profile.install, 'registry', this.limits.installMs);
  }

  build(): Promise<StepResult> {
    return this.oneShot('build', this.profile.build, 'none', this.limits.buildMs);
  }

  test(): Promise<StepResult> {
    return this.oneShot('test', this.profile.test, 'none', this.limits.testMs);
  }

  /**
   * The app and its services on a private network, the app's port published on 127.0.0.1. Returns
   * the address to reach it. `env` is the values a person typed for this run, never stored.
   */
  async start(env: Record<string, string>): Promise<{ result: StepResult; url: string | null }> {
    if (!this.profile.start.length || !this.profile.port) {
      return { result: { step: 'start', status: 'not_run', detail: 'The run profile has no start command or port.', exitCode: null, durationMs: 0, output: '' }, url: null };
    }
    const net = await this.exec(this.engine.cli, ['network', 'create', '--internal', this.name], { timeoutMs: 30_000 });
    if (net.exitCode !== 0) {
      return { result: { step: 'start', status: 'failed', detail: `Could not create the private network: ${tail(net)}`, exitCode: net.exitCode, durationMs: net.durationMs, output: tail(net) }, url: null };
    }
    this.network = this.name;

    const connect: Record<string, string> = {};
    for (const service of this.profile.services) {
      const id = `${this.name}-${service.name}`;
      const s = await this.exec(this.engine.cli, ['run', '-d', '--name', id, '--network', this.name, '--network-alias', service.name, `--memory=${this.limits.memory}`, '--security-opt=no-new-privileges', ...serviceEnv(service.name), service.image], { timeoutMs: this.limits.startMs });
      if (s.exitCode !== 0) {
        return { result: { step: 'services', status: 'failed', detail: `The ${service.name} service did not start: ${tail(s)}`, exitCode: s.exitCode, durationMs: s.durationMs, output: tail(s) }, url: null };
      }
      this.started.push(id);
      Object.assign(connect, service.connect);
    }

    const hostPort = await freePort();
    const app = `${this.name}-app`;
    const envArgs = Object.entries({ ...connect, ...env, PORT: String(this.profile.port) }).flatMap(([k, v]) => ['-e', `${k}=${v}`]);
    const r = await this.exec(
      this.engine.cli,
      ['run', '-d', '--name', app, ...this.baseArgs(this.name), '-p', `127.0.0.1:${hostPort}:${this.profile.port}`, ...envArgs, this.profile.image, ...this.profile.start],
      { timeoutMs: this.limits.startMs }
    );
    if (r.exitCode !== 0) {
      return { result: { step: 'start', status: 'failed', detail: `The app did not start: ${tail(r)}`, exitCode: r.exitCode, durationMs: r.durationMs, output: tail(r) }, url: null };
    }
    this.started.push(app);
    const url = `http://127.0.0.1:${hostPort}`;
    return { result: { step: 'start', status: 'passed', detail: `The app is running at ${url}.`, exitCode: 0, durationMs: r.durationMs, output: '' }, url };
  }

  /** The app's own output, as evidence when it does not answer. */
  async appLogs(): Promise<string> {
    const r = await this.exec(this.engine.cli, ['logs', '--tail', '200', `${this.name}-app`], { timeoutMs: 30_000 });
    return tail(r);
  }

  /** Remove every container and the network this session made. Safe to call twice. */
  async stop(): Promise<void> {
    for (const id of this.started.splice(0).reverse()) await this.exec(this.engine.cli, ['rm', '-f', id], { timeoutMs: 60_000 });
    if (this.network) {
      await this.exec(this.engine.cli, ['network', 'rm', '-f', this.network], { timeoutMs: 60_000 });
      this.network = null;
    }
  }
}

/** Throwaway credentials for a service container, matching the connection strings in runProfile.ts. */
function serviceEnv(name: string): string[] {
  if (name === 'postgres') return ['-e', 'POSTGRES_PASSWORD=postgres', '-e', 'POSTGRES_DB=app'];
  if (name === 'mysql') return ['-e', 'MYSQL_ROOT_PASSWORD=root', '-e', 'MYSQL_DATABASE=app'];
  return [];
}

/** Wait until the app answers HTTP (any status below 500), or give up. */
export async function waitForApp(url: string, healthPath: string, timeoutMs: number, fetchImpl: typeof fetch = fetch): Promise<{ ok: boolean; status: number | null; detail: string }> {
  const deadline = Date.now() + timeoutMs;
  let last = 'no answer yet';
  while (Date.now() < deadline) {
    try {
      const res = await fetchImpl(`${url}${healthPath}`, { redirect: 'manual', signal: AbortSignal.timeout(5000) });
      if (res.status < 500) return { ok: true, status: res.status, detail: `The app answered ${res.status} on ${healthPath}.` };
      last = `answered ${res.status}`;
    } catch (error) {
      last = error instanceof Error ? error.message : String(error);
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  return { ok: false, status: null, detail: `The app did not answer within ${Math.round(timeoutMs / 1000)} s (${last}).` };
}
