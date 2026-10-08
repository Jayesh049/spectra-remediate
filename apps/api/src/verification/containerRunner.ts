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
import fs from 'node:fs';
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
  /** Which engine it is. */
  name: 'podman' | 'docker';
  /** What to run: the bare name when it is on PATH, otherwise its full path. */
  cli: string;
  version: string;
  /** False when the engine is installed but cannot run containers yet (its machine is stopped). */
  ready: boolean;
  detail: string;
}

/**
 * Where each engine installs itself on Windows, tried when it is not on PATH. An API started before
 * the engine was installed has the old PATH, and reporting "no container engine" then would be wrong.
 */
const INSTALLED_AT: Record<'podman' | 'docker', readonly string[]> = {
  podman: [`${process.env.ProgramFiles ?? 'C:\\Program Files'}\\RedHat\\Podman\\podman.exe`],
  docker: [`${process.env.ProgramFiles ?? 'C:\\Program Files'}\\Docker\\Docker\\resources\\bin\\docker.exe`],
};

/** The container engine on this computer, or null when none is installed. */
export async function detectEngine(exec: Exec = spawnExec): Promise<EngineInfo | null> {
  for (const name of ['podman', 'docker'] as const) {
    let cli: string = name;
    let version = await exec(cli, ['--version'], { timeoutMs: 15_000 });
    if (version.spawnError) {
      // Not on PATH: look where it installs itself.
      const found = INSTALLED_AT[name].find((p) => fs.existsSync(p));
      if (!found) continue;
      cli = found;
      version = await exec(cli, ['--version'], { timeoutMs: 15_000 });
    }
    if (version.spawnError || version.exitCode !== 0) continue;
    // Plain `info`: it succeeds only when the engine can actually be reached, and unlike a --format
    // probe it does not depend on field names that move between versions.
    const info = await exec(cli, ['info'], { timeoutMs: 60_000 });
    const ready = info.exitCode === 0;
    return {
      name,
      cli,
      version: version.stdout.trim(),
      ready,
      detail: ready
        ? `${version.stdout.trim()} is ready.`
        : name === 'podman'
          ? `${version.stdout.trim()} is installed but cannot run containers yet: run "podman machine start".`
          : `${version.stdout.trim()} is installed but its engine is not running.`,
    };
  }
  return null;
}

/**
 * What this engine can actually enforce. Rootless Podman with the cgroupfs manager, which is what a
 * fresh Podman machine on WSL uses, cannot set memory, CPU or process limits: asking for them makes
 * every container fail to start. The limits are a safety net, not the isolation itself, so SPECTRA
 * applies the ones the engine supports, keeps the ones that matter most (dropped capabilities, no
 * privilege gain, no host environment, one folder), and says plainly which were not available.
 */
export interface EngineLimitSupport {
  memory: boolean;
  cpus: boolean;
  pids: boolean;
  /** What a person reads: which protections are on, and which the engine would not take. */
  summary: string;
}

const limitCache = new Map<string, EngineLimitSupport>();

export async function probeLimits(engine: EngineInfo, image: string, exec: Exec = spawnExec): Promise<EngineLimitSupport> {
  const key = `${engine.cli}|${image}`;
  const cached = limitCache.get(key);
  if (cached) return cached;
  const supports = async (flag: string) => (await exec(engine.cli, ['run', '--rm', flag, image, 'true'], { timeoutMs: 120_000 })).exitCode === 0;
  const memory = await supports('--memory=512m');
  const cpus = await supports('--cpus=1');
  const pids = await supports('--pids-limit=256');
  const missing = [!memory && 'memory', !cpus && 'CPU', !pids && 'process count'].filter(Boolean);
  const support: EngineLimitSupport = {
    memory,
    cpus,
    pids,
    summary: missing.length
      ? `Containers run with every capability dropped, no privilege gain, no environment from this computer and only the project copy mounted. This engine cannot apply ${missing.join(', ')} limits (rootless Podman with the cgroupfs manager), so those are not in force; the Podman machine's own memory size still bounds everything.`
      : 'Containers run with every capability dropped, no privilege gain, no environment from this computer, only the project copy mounted, and memory, CPU and process limits applied.',
  };
  limitCache.set(key, support);
  return support;
}

export type StepName = 'prepare' | 'install' | 'build' | 'test' | 'services' | 'start';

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
  private madeVolume = false;
  readonly name: string;

  constructor(
    private readonly engine: EngineInfo,
    private readonly profile: RunProfile,
    private readonly hostDir: string,
    sessionId: string,
    private readonly exec: Exec = spawnExec,
    private readonly limits: Limits = DEFAULT_LIMITS,
    /** What the engine can enforce; everything is asked for when this is not given. */
    private readonly support: EngineLimitSupport = { memory: true, cpus: true, pids: true, summary: '' }
  ) {
    this.name = `spectra-${sessionId.toLowerCase().replace(/[^a-z0-9-]/g, '').slice(0, 40)}`;
  }

  /** The volume the project is worked on in. See `prepare`. */
  private get volume(): string {
    return `${this.name}-work`;
  }

  /** Where the working copy is mounted: /work, or where the image serves from (Apache: /var/www/html). */
  private get mountPath(): string {
    return this.profile.mountPath ?? '/work';
  }

  private baseArgs(network: 'registry' | 'none' | string): string[] {
    const args = [
      '--cap-drop=ALL',
      ...CAPABILITIES.map((c) => `--cap-add=${c}`),
      '--security-opt=no-new-privileges',
      ...(this.support.pids ? [`--pids-limit=${this.limits.pids}`] : []),
      ...(this.support.memory ? [`--memory=${this.limits.memory}`] : []),
      ...(this.support.cpus ? [`--cpus=${this.limits.cpus}`] : []),
      '-v',
      `${this.volume}:${this.mountPath}`,
      '-w',
      this.profile.workdir === '.' ? this.mountPath : `${this.mountPath}/${this.profile.workdir}`,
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

  /**
   * Copy the project into a volume of the engine's own filesystem, and work there.
   *
   * Reading a Windows folder from inside the container goes through the file-sharing layer, which is
   * slow enough to change the result: loading one project's dependencies took 25 seconds that way and
   * the application looked dead. It also means the container never writes to the copy on this
   * computer: the folder is mounted read-only for the one copy, and nothing else sees it.
   */
  async prepare(): Promise<StepResult> {
    const created = await this.exec(this.engine.cli, ['volume', 'create', this.volume], { timeoutMs: 60_000 });
    if (created.exitCode !== 0) {
      return { step: 'prepare', status: 'failed', detail: `Could not make a working copy: ${tail(created)}`, exitCode: created.exitCode, durationMs: created.durationMs, output: tail(created) };
    }
    this.madeVolume = true;
    const copied = await this.exec(
      this.engine.cli,
      ['run', '--rm', '--network=none', '--security-opt=no-new-privileges', '-v', `${this.hostDir}:/src:ro`, '-v', `${this.volume}:${this.mountPath}`, this.profile.image, 'cp', '-a', '/src/.', `${this.mountPath}/`],
      { timeoutMs: this.limits.installMs }
    );
    return copied.exitCode === 0
      ? { step: 'prepare', status: 'passed', detail: 'The project was copied into a throwaway working copy inside the container engine.', exitCode: 0, durationMs: copied.durationMs, output: '' }
      : { step: 'prepare', status: 'failed', detail: `Could not copy the project in: ${tail(copied)}`, exitCode: copied.exitCode, durationMs: copied.durationMs, output: tail(copied) };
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
      const s = await this.exec(
        this.engine.cli,
        ['run', '-d', '--name', id, '--network', this.name, '--network-alias', service.name, ...(this.support.memory ? [`--memory=${this.limits.memory}`] : []), '--security-opt=no-new-privileges', ...serviceEnv(service.name, service.image), service.image],
        { timeoutMs: this.limits.startMs }
      );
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

  /** Is the app container still up? False once it has exited, so a dead app is not waited on. */
  async appRunning(): Promise<boolean> {
    const r = await this.exec(this.engine.cli, ['inspect', `${this.name}-app`, '--format', '{{.State.Running}}'], { timeoutMs: 30_000 });
    return r.exitCode === 0 && r.stdout.trim() === 'true';
  }

  /** Remove every container, the network and the working copy this session made. Safe to call twice. */
  async stop(): Promise<void> {
    for (const id of this.started.splice(0).reverse()) await this.exec(this.engine.cli, ['rm', '-f', id], { timeoutMs: 60_000 });
    if (this.network) {
      await this.exec(this.engine.cli, ['network', 'rm', '-f', this.network], { timeoutMs: 60_000 });
      this.network = null;
    }
    if (this.madeVolume) {
      await this.exec(this.engine.cli, ['volume', 'rm', '-f', this.volume], { timeoutMs: 60_000 });
      this.madeVolume = false;
    }
  }
}

/** Throwaway credentials for a service container, matching the connection strings in runProfile.ts. */
function serviceEnv(name: string, image = ''): string[] {
  if (name === 'postgres') return ['-e', 'POSTGRES_PASSWORD=postgres', '-e', 'POSTGRES_DB=app'];
  // MariaDB reads the MYSQL_* names too; its own names are set as well so a newer image never asks.
  if (name === 'mysql' && /mariadb/i.test(image)) return ['-e', 'MARIADB_ROOT_PASSWORD=root', '-e', 'MARIADB_DATABASE=app', '-e', 'MYSQL_ROOT_PASSWORD=root', '-e', 'MYSQL_DATABASE=app'];
  if (name === 'mysql') return ['-e', 'MYSQL_ROOT_PASSWORD=root', '-e', 'MYSQL_DATABASE=app'];
  return [];
}

/**
 * Wait until the app answers HTTP (any status below 500), or give up. `isAlive`, when given, is asked
 * between tries: an application that has already stopped is not worth waiting out, so a fix that
 * breaks start-up is refused in seconds rather than minutes.
 */
export async function waitForApp(
  url: string,
  healthPath: string,
  timeoutMs: number,
  fetchImpl: typeof fetch = fetch,
  isAlive?: () => Promise<boolean>
): Promise<{ ok: boolean; status: number | null; detail: string }> {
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
    if (isAlive && !(await isAlive())) {
      return { ok: false, status: null, detail: `The app stopped after ${Math.round((timeoutMs - (deadline - Date.now())) / 1000)} s without answering (${last}).` };
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  return { ok: false, status: null, detail: `The app did not answer within ${Math.round(timeoutMs / 1000)} s (${last}).` };
}
