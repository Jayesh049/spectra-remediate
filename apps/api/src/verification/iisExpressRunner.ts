/**
 * Running a classic ASP.NET application on this computer, under IIS Express (5 Oct 2026).
 *
 * A .NET Framework application (Web API 2, MVC 5, Web Forms) runs only on Windows and IIS, so the
 * Linux containers cannot run it. This runs it the way a developer does, with IIS Express, and keeps
 * what that touches small:
 *   - only for a project an owner or admin allowed (project_host_run), and only on Windows;
 *   - a copy in %LOCALAPPDATA%\spectra\runs, never the upload itself and never inside OneDrive;
 *   - every connection string in the copy's web.config points at nothing (127.0.0.1, port 1), so the
 *     application cannot reach a real database, whatever its code tries;
 *   - it listens on localhost only, and only reading requests are sent to it (retestChecks.ts);
 *   - the process SPECTRA started is stopped, with its children, when the run ends, whatever happened.
 * The compiled application in bin/ is used as it was uploaded. Only when a fix changed C# code is the
 * project built again, with MSBuild, so the copy runs what the fix says.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { aspNetRoots } from '../analyzers/dotnetConfigMissing';
import { spawnRunner, type CommandRunner } from './dotnetBuildVerify';

export interface IisTools {
  iisExpress: string | null;
  msbuild: string | null;
  /** What was looked for and not found, in plain words. */
  missing: string[];
}

/** IIS Express and MSBuild on this computer, when they are there. */
export async function findIisTools(run: CommandRunner = spawnRunner, exists: (p: string) => boolean = fs.existsSync): Promise<IisTools> {
  const missing: string[] = [];
  if (process.platform !== 'win32') return { iisExpress: null, msbuild: null, missing: ['Windows: IIS Express runs only on Windows.'] };
  const programFiles = process.env.ProgramFiles ?? 'C:\\Program Files';
  const programFilesX86 = process.env['ProgramFiles(x86)'] ?? 'C:\\Program Files (x86)';
  const iisExpress = [path.join(programFiles, 'IIS Express', 'iisexpress.exe'), path.join(programFilesX86, 'IIS Express', 'iisexpress.exe')].find(exists) ?? null;
  if (!iisExpress) missing.push('IIS Express (it comes with Visual Studio, or as a separate download from Microsoft).');
  let msbuild: string | null = null;
  const vswhere = path.join(programFilesX86, 'Microsoft Visual Studio', 'Installer', 'vswhere.exe');
  if (exists(vswhere)) {
    const found = await run(vswhere, ['-latest', '-products', '*', '-requires', 'Microsoft.Component.MSBuild', '-find', 'MSBuild\\**\\Bin\\MSBuild.exe'], { cwd: os.tmpdir(), env: process.env, timeoutMs: 30_000 });
    msbuild = found.stdout.split(/\r?\n/).map((l) => l.trim()).find((l) => l && exists(l)) ?? null;
  }
  if (!msbuild) missing.push('MSBuild (Visual Studio or its Build Tools), needed only when a fix changes C# code.');
  return { iisExpress, msbuild, missing };
}

/** The application's root folder and its project file, when the upload is a classic ASP.NET app. */
export function frameworkWebApp(files: Readonly<Record<string, string>>): { appDir: string; webConfig: string; csproj: string | null } | null {
  const root = aspNetRoots(files)[0];
  if (!root) return null;
  const appDir = root.includes('/') ? root.slice(0, root.lastIndexOf('/')) : '';
  const csproj =
    Object.keys(files).find((f) => /\.(cs|vb)proj$/i.test(f) && (f.includes('/') ? f.slice(0, f.lastIndexOf('/')) : '') === appDir && /<TargetFrameworkVersion>\s*v4/i.test(files[f])) ?? null;
  // ASP.NET Core can carry a web.config too; Global.asax beside it (aspNetRoots) is what says classic.
  return { appDir, webConfig: root, csproj };
}

/** Every connection string pointed at nothing, so the copy cannot reach a real database. */
export function neutraliseConnections(webConfig: string): { text: string; count: number } {
  let count = 0;
  const text = webConfig.replace(/(<add\b[^>]*\bconnectionString\s*=\s*)("[^"]*"|'[^']*')/gi, (_all, head: string) => {
    count += 1;
    return `${head}"Data Source=127.0.0.1,1;Initial Catalog=spectra_none;User ID=spectra_none;Password=spectra_none;Connect Timeout=1;Pooling=false"`;
  });
  return { text, count };
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as net.AddressInfo;
      server.close(() => resolve(port));
    });
  });
}

/** A process SPECTRA started and must stop: the seam the tests stand in for. */
export interface HostProcess {
  pid: number | undefined;
  exited: Promise<number | null>;
  output(): string;
  stop(): Promise<void>;
}

export type StartProcess = (command: string, args: string[], cwd: string, env?: NodeJS.ProcessEnv) => HostProcess;

export const startProcess: StartProcess = (command, args, cwd, env) => {
  let out = '';
  const child: ChildProcess = spawn(command, args, { cwd, env: env ?? process.env, shell: false, windowsHide: true });
  child.stdout?.on('data', (c: Buffer) => (out = (out + c.toString('utf8')).slice(-20_000)));
  child.stderr?.on('data', (c: Buffer) => (out = (out + c.toString('utf8')).slice(-20_000)));
  const exited = new Promise<number | null>((resolve) => {
    child.on('exit', (code) => resolve(code));
    child.on('error', () => resolve(null));
  });
  return {
    pid: child.pid,
    exited,
    output: () => out,
    async stop() {
      if (child.exitCode !== null || child.pid === undefined) return;
      // Only the tree SPECTRA started: IIS Express and anything it began.
      await spawnRunner('taskkill', ['/PID', String(child.pid), '/T', '/F'], { cwd: os.tmpdir(), env: process.env, timeoutMs: 15_000 });
      await Promise.race([exited, new Promise((r) => setTimeout(r, 5_000))]);
    },
  };
};

export interface RunNotes {
  port: number | null;
  connectionStrings: number;
  /** source_does_not_build: the build failed with the fix and also without it, so the fix is not to blame. */
  built: 'not_needed' | 'built' | 'failed' | 'not_available' | 'source_does_not_build';
  buildDetail: string;
  /** Set when the run folder could not be removed when the run ended. */
  leftover?: string | null;
}

/** Stop every process whose program file is inside `dir`: only this run's copy can have put it there. */
async function stopProcessesUnder(dir: string, run: CommandRunner): Promise<void> {
  if (process.platform !== 'win32') return;
  const literal = dir.replace(/'/g, "''");
  const script = `Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith('${literal}', [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`;
  await run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { cwd: os.tmpdir(), env: process.env, timeoutMs: 30_000 });
}

/** Remove the run folder, waiting up to 30 s for Windows to let go of it. Never throws. */
async function removeFolder(dir: string): Promise<boolean> {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    try {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 100 });
      if (!fs.existsSync(dir)) return true;
    } catch {
      /* a file is still held; wait and try again */
    }
    await new Promise((r) => setTimeout(r, 1000));
  }
  return !fs.existsSync(dir);
}

export interface IisRun {
  url: string | null;
  notes: RunNotes;
  /** Why the application is not running, when it is not. */
  problem: string | null;
  stop(): Promise<void>;
}

const SKIP_COPY = new Set(['.vs', 'obj', '.git', 'node_modules']);

/** MSBuild's error lines, with the run folder's path taken out so the reason reads the same every run. */
function buildErrors(result: { stdout: string; stderr: string; exitCode: number | null }, dir: string): string {
  const lines = `${result.stdout}\n${result.stderr}`.split(/\r?\n/).filter((l) => /error|warning MSB|Build succeeded/i.test(l));
  const text = lines.slice(-8).map((l) => l.split(dir + path.sep).join('').split(dir).join('').replace(/\s*\[[^\]]*\.csproj\]\s*$/, '').trim());
  return text.join('\n') || `MSBuild exited with ${result.exitCode}.`;
}

/** Put the uploaded versions of `files` back in the run copy; a file the fix added is taken out. */
function restoreOriginals(dir: string, srcDir: string, files: readonly string[]): void {
  for (const rel of files) {
    const original = path.join(srcDir, rel);
    const copy = path.join(dir, rel);
    if (fs.existsSync(original)) fs.copyFileSync(original, copy);
    else fs.rmSync(copy, { force: true });
  }
}

const NOT_SOURCE = new Set(['bin', 'obj', 'packages', 'node_modules', '.vs', '.git']);

/**
 * C# files in an old-style project folder that its .csproj does not list. Old-style projects build
 * only what they list, so a file added to the folder by hand is silently left out of the build.
 * Projects that pick files up by pattern (SDK style, or a wildcard) are never reported.
 */
export function unlistedSources(csproj: string, appDir: string): string[] {
  if (/<Project\b[^>]*\bSdk\s*=/i.test(csproj)) return [];
  const listed = [...csproj.matchAll(/<Compile\s+Include\s*=\s*"([^"]+)"/gi)].map((m) => m[1]);
  if (listed.some((f) => f.includes('*'))) return [];
  const known = new Set(listed.map((f) => f.replace(/^\.\\/, '').replace(/\//g, '\\').toLowerCase()));
  const out: string[] = [];
  let seen = 0;
  const walk = (rel: string) => {
    for (const entry of fs.readdirSync(path.join(appDir, rel), { withFileTypes: true })) {
      if (out.length >= 5 || ++seen > 5000) return;
      const child = rel ? `${rel}\\${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (!NOT_SOURCE.has(entry.name.toLowerCase())) walk(child);
      } else if (/\.cs$/i.test(entry.name) && !known.has(child.toLowerCase())) out.push(child.replace(/\\/g, '/'));
    }
  };
  walk('');
  return out;
}

/**
 * Copy the uploaded application, put the changes in, point its databases at nothing, build when C#
 * changed, and start it. The copy is removed by stop().
 */
export async function startIisRun(input: {
  tools: IisTools;
  srcDir: string;
  app: { appDir: string; webConfig: string; csproj: string | null };
  changes: Readonly<Record<string, string>>;
  label: string;
  run?: CommandRunner;
  start?: StartProcess;
  fetchImpl?: typeof fetch;
  startTimeoutMs?: number;
}): Promise<IisRun> {
  const run = input.run ?? spawnRunner;
  const start = input.start ?? startProcess;
  const call = input.fetchImpl ?? fetch;
  const notes: RunNotes = { port: null, connectionStrings: 0, built: 'not_needed', buildDetail: '' };
  const base = path.join(process.env.LOCALAPPDATA ?? os.tmpdir(), 'spectra', 'runs');
  fs.mkdirSync(base, { recursive: true });
  const dir = fs.mkdtempSync(path.join(base, `${input.label}-`));
  let proc: HostProcess | null = null;
  const stop = async () => {
    if (proc) await proc.stop().catch(() => undefined);
    // A process started from inside this copy exists only because of this run: ASP.NET's compiler
    // server (bin\roslyn\VBCSCompiler.exe) outlives IIS Express and keeps the folder locked.
    await stopProcessesUnder(dir, run).catch(() => undefined);
    notes.leftover = (await removeFolder(dir)) ? null : `The run folder ${dir} could not be removed yet; it holds only a copy of the upload.`;
  };
  const fail = async (problem: string): Promise<IisRun> => ({ url: null, notes, problem, stop });

  try {
    if (!input.tools.iisExpress) return fail(`IIS Express is not on this computer. ${input.tools.missing.join(' ')}`);
    fs.cpSync(input.srcDir, dir, { recursive: true, filter: (src) => !SKIP_COPY.has(path.basename(src)) });
    for (const [rel, content] of Object.entries(input.changes)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    }
    const configPath = path.join(dir, input.app.webConfig);
    const neutral = neutraliseConnections(fs.readFileSync(configPath, 'utf8'));
    fs.writeFileSync(configPath, neutral.text);
    notes.connectionStrings = neutral.count;

    const appDir = path.join(dir, input.app.appDir);
    if (Object.keys(input.changes).some((f) => /\.cs$/i.test(f))) {
      if (!input.tools.msbuild || !input.app.csproj) {
        notes.built = 'not_available';
        notes.buildDetail = input.tools.msbuild ? 'There is no .NET Framework project file to build.' : 'MSBuild is not on this computer.';
        return fail(`The fix changes C# code, and it could not be built here: ${notes.buildDetail}`);
      }
      const msbuild = input.tools.msbuild;
      const csproj = path.join(dir, input.app.csproj);
      const build = () =>
        run(msbuild, [csproj, '/nologo', '/v:minimal', '/p:Configuration=Debug', '/p:BuildProjectReferences=false', `/p:ReferencePath=${path.join(appDir, 'bin')}\\`, '/t:Build'], { cwd: appDir, env: process.env, timeoutMs: 300_000 });
      const built = await build();
      notes.built = built.exitCode === 0 ? 'built' : 'failed';
      notes.buildDetail = buildErrors(built, dir);
      if (built.exitCode !== 0) {
        // Build the copy once more without the fix's C#: when that fails too, the upload does not build
        // as it is, and the fix must not be blamed for it.
        restoreOriginals(dir, input.srcDir, Object.keys(input.changes).filter((f) => /\.cs$/i.test(f)));
        const control = await build();
        if (control.exitCode === 0) return fail(`The project did not build with the fix: ${notes.buildDetail}`);
        notes.built = 'source_does_not_build';
        const unlisted = unlistedSources(fs.readFileSync(csproj, 'utf8'), appDir);
        notes.buildDetail = [buildErrors(control, dir), unlisted.length ? `${unlisted.join(', ')} ${unlisted.length === 1 ? 'is' : 'are'} in the folder but not listed in ${path.basename(csproj)}, so MSBuild leaves ${unlisted.length === 1 ? 'it' : 'them'} out.` : ''].filter(Boolean).join('\n');
        return fail(`The uploaded source does not build as it is, before any fix, so a C# fix cannot be run here: ${notes.buildDetail}`);
      }
    }

    const port = await freePort();
    notes.port = port;
    // Started from outside the copy, and with ASP.NET's compiler server told to quit a second after
    // its last compile, so nothing keeps the copy open once the run is over.
    proc = start(input.tools.iisExpress, [`/path:${appDir}`, `/port:${port}`, '/clr:v4.0', '/systray:false'], os.tmpdir(), { ...process.env, VBCSCOMPILER_TTL: '1' });
    const url = `http://localhost:${port}`;
    const deadline = Date.now() + (input.startTimeoutMs ?? 90_000);
    let exited = false;
    void proc.exited.then(() => (exited = true));
    while (Date.now() < deadline) {
      if (exited) return fail(`IIS Express stopped: ${proc.output().slice(-600)}`);
      try {
        await call(`${url}/`, { redirect: 'manual', signal: AbortSignal.timeout(20_000) });
        return { url, notes, problem: null, stop };
      } catch {
        await new Promise((r) => setTimeout(r, 750));
      }
    }
    return fail(`The application did not answer on ${url} within ${Math.round((input.startTimeoutMs ?? 90_000) / 1000)} s. ${proc.output().slice(-600)}`);
  } catch (error) {
    return fail(`The run could not be set up: ${error instanceof Error ? error.message : String(error)}`);
  }
}
