/**
 * End-to-end run of the console in Chrome: Phase 0, Phase 1 and the Phase 1b mixed-stack flow, and
 * the Phase 2 priorities on the project Phase 1 scanned.
 *
 * It runs in a world of its own, so nothing a developer already has running is touched:
 *   - database `spectra_e2e` on the local PostgreSQL (created fresh for every run, then seeded)
 *   - the API on :4100, with uploads kept in .tmp/e2e/artifacts
 *   - the console on :3100, built into apps/web/.next-e2e and pointed at that API
 *   - the installed Chrome, driven by Playwright (no browser download)
 * Everything it starts, it stops. Screenshots land in .tmp/e2e/screens.
 *
 *   npm run e2e               build the console when its source changed, then run every spec
 *   npm run e2e -- --rebuild  build the console again first
 */
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import pg from 'pg';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const api = path.join(repo, 'apps', 'api');
const web = path.join(repo, 'apps', 'web');
const ml = path.join(repo, 'apps', 'ml-python');
const out = path.join(repo, '.tmp', 'e2e');

const API_PORT = 4100;
const WEB_PORT = 3100;
const ML_PORT = 8105;
const DATABASE = 'spectra_e2e';
const DIST_DIR = '.next-e2e';
const ML_TOKEN = crypto.randomBytes(16).toString('hex');

// The developer's .env is read for the database server's address and admin login, never written.
dotenv.config({ path: path.join(repo, '.env') });

// This run drops and recreates its database, so it always goes to the local PostgreSQL server (npm run db:pg),
// whatever the developer's .env points at. A hosted database in .env is never touched by the browser run.
process.env.AISE_PG_HOST = '127.0.0.1';
process.env.AISE_PG_PORT = process.env.AISE_PG_E2E_PORT ?? '5433';
process.env.AISE_PG_SSL = 'disable';
process.env.AISE_PG_ADMIN_USER = process.env.AISE_PG_E2E_ADMIN_USER ?? 'postgres';
process.env.AISE_PG_ADMIN_PASSWORD = process.env.AISE_PG_E2E_ADMIN_PASSWORD ?? 'postgres';

const env = {
  ...process.env,
  PORT: String(API_PORT),
  AISE_PG_DATABASE: DATABASE,
  CORS_ORIGIN: `http://localhost:${WEB_PORT}`,
  ARTIFACTS_DIR: path.join(out, 'artifacts'),
  AISE_SCAN_RUNNER: 'off',
  // The browser run never builds and starts a project in containers: that is minutes of work and
  // would make the result depend on whether an engine happens to be installed. The real engine is
  // exercised by apps/api/test/container-live.test.ts (npm run test:containers).
  SPECTRA_CONTAINERS: 'off',
  // Nor under IIS Express on this computer: apps/api/test/iis-live.test.ts (npm run test:iis) does that.
  SPECTRA_HOST_RUN: 'off',
  // Slice C: Python reachability sidecar on a dedicated port with a one-shot token.
  ALG_REACH_ENABLED: 'true',
  AI_PYTHON_ENABLED: 'true',
  AI_PYTHON_URL: `http://127.0.0.1:${ML_PORT}`,
  AI_PYTHON_TOKEN: ML_TOKEN,
  NEXT_DIST_DIR: DIST_DIR,
  NEXT_PUBLIC_API_URL: `http://localhost:${API_PORT}`,
  NEXT_TELEMETRY_DISABLED: '1',
  WEB_URL: `http://localhost:${WEB_PORT}`,
  API_URL: `http://localhost:${API_PORT}`,
  E2E_OUT: out,
};

function mlInterpreter() {
  if (process.env.SPECTRA_PYTHON) return process.env.SPECTRA_PYTHON;
  const venv = path.join(ml, '.venv', process.platform === 'win32' ? 'Scripts' : 'bin', process.platform === 'win32' ? 'python.exe' : 'python');
  return fs.existsSync(venv) ? venv : 'python';
}

const children = [];

function log(message) {
  console.log(`[e2e] ${message}`);
}

function portFree(port) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once('error', () => resolve(false));
    server.once('listening', () => server.close(() => resolve(true)));
    server.listen(port, '127.0.0.1');
  });
}

/** Run a command to completion, inheriting output; throw if it fails. */
function run(command, args, cwd) {
  const result = spawnSync(command, args, { cwd, env, stdio: 'inherit' });
  if (result.status !== 0) throw new Error(`${path.basename(args[args.length - 1] ?? command)} failed with exit code ${result.status}`);
}

/** Start a long-running process, keep its output in a log file, remember it for the cleanup. */
function start(name, command, args, cwd) {
  const logFile = fs.openSync(path.join(out, `${name}.log`), 'w');
  const child = spawn(command, args, { cwd, env, stdio: ['ignore', logFile, logFile] });
  children.push({ name, child });
  return child;
}

async function waitFor(url, what, timeoutMs = 120_000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.status < 500) return;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error(`${what} did not start within ${timeoutMs / 1000}s (see .tmp/e2e/*.log)`);
}

function stopAll() {
  for (const { name, child } of children.reverse()) {
    if (child.exitCode !== null || child.pid === undefined) continue;
    // Only the processes this run started, and whatever they started in turn.
    if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
    else child.kill('SIGTERM');
    log(`stopped ${name}`);
  }
}

/** A fresh database for this run. Only ever the e2e database: the name is fixed above. */
async function resetDatabase() {
  const client = new pg.Client({
    host: process.env.AISE_PG_HOST ?? '127.0.0.1',
    port: Number(process.env.AISE_PG_PORT ?? 5433),
    user: process.env.AISE_PG_ADMIN_USER ?? 'postgres',
    password: process.env.AISE_PG_ADMIN_PASSWORD ?? 'postgres',
    database: 'postgres',
  });
  await client.connect();
  try {
    await client.query(`DROP DATABASE IF EXISTS ${DATABASE} WITH (FORCE)`);
    // UTF-8 like the hosted database: a cluster made with a Windows locale would otherwise default to WIN1252.
    await client.query(`CREATE DATABASE ${DATABASE} ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0`);
  } finally {
    await client.end();
  }
}

/** Newest modification time under a folder, to know whether the console build is stale. */
function newest(dir) {
  let latest = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    latest = Math.max(latest, entry.isDirectory() ? newest(full) : fs.statSync(full).mtimeMs);
  }
  return latest;
}

async function main() {
  fs.mkdirSync(path.join(out, 'screens'), { recursive: true });
  fs.rmSync(path.join(out, 'artifacts'), { recursive: true, force: true });

  for (const port of [API_PORT, WEB_PORT, ML_PORT]) {
    if (!(await portFree(port))) throw new Error(`port ${port} is already in use; stop whatever holds it and run again`);
  }

  log(`database ${DATABASE}: fresh, migrated, seeded`);
  await resetDatabase();
  run(process.execPath, ['--import', 'tsx', 'src/db/migrate.ts'], api);
  run(process.execPath, ['--import', 'tsx', 'src/db/seed.ts'], api);
  // Phase 2: the small fixed advisory, EPSS and KEV data, so priorities do not depend on the day's
  // feeds. Never the shared snapshot file: the scanner keeps reading what it read before.
  log('exploit feeds: fixtures');
  run(process.execPath, ['--import', 'tsx', 'src/services/feeds/cli.ts', '--no-snapshot', '--no-rescore', '--fixtures', 'test/fixtures/feeds'], api);

  // The vulnerability catalogue the Remediate search reads, from the small fixture rather than the
  // full MITRE file, so a run needs no download and the words it understands never move.
  log('vulnerability catalogue: fixture');
  run(process.execPath, ['--import', 'tsx', 'src/services/catalogue/cli.ts', '--file', 'test/fixtures/catalogue/cwe-sample.xml'], api);
  // The configuration weaknesses security audits report (error pages, headers, HTTP methods, CORS).
  run(process.execPath, ['--import', 'tsx', 'src/services/catalogue/cli.ts', '--file', 'test/fixtures/catalogue/cwe-config-sample.xml'], api);

  const nextBin = path.join(web, 'node_modules', 'next', 'dist', 'bin', 'next');
  const buildId = path.join(web, DIST_DIR, 'BUILD_ID');
  const stale = !fs.existsSync(buildId) || newest(path.join(web, 'src')) > fs.statSync(buildId).mtimeMs;
  if (process.argv.includes('--rebuild') || stale) {
    log('building the console (a minute or two)');
    // `next build` points tsconfig.json and next-env.d.ts at its build folder; this run leaves no trace.
    const touched = ['tsconfig.json', 'next-env.d.ts'].map((file) => path.join(web, file)).filter((file) => fs.existsSync(file));
    const originals = touched.map((file) => [file, fs.readFileSync(file)]);
    try {
      run(process.execPath, [nextBin, 'build'], web);
    } finally {
      for (const [file, content] of originals) fs.writeFileSync(file, content);
    }
  }

  log(`starting the Python sidecar on :${ML_PORT}, the API on :${API_PORT}, and the console on :${WEB_PORT}`);
  start('ml', mlInterpreter(), ['-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', String(ML_PORT), '--log-level', 'warning'], ml);
  start('api', process.execPath, ['--import', 'tsx', 'src/index.ts'], api);
  start('web', process.execPath, [nextBin, 'start', '-p', String(WEB_PORT)], web);
  await waitFor(`http://127.0.0.1:${ML_PORT}/health`, 'the Python sidecar');
  await waitFor(`http://localhost:${API_PORT}/health`, 'the API');
  await waitFor(`http://localhost:${WEB_PORT}/login`, 'the console');

  const specs = fs
    .readdirSync(path.join(repo, 'e2e'))
    .filter((f) => f.endsWith('.e2e.mjs'))
    .sort()
    .map((f) => path.join('e2e', f));
  log(`running ${specs.join(', ')}`);
  const result = spawnSync(process.execPath, ['--test', '--test-concurrency=1', ...specs], { cwd: repo, env, stdio: 'inherit' });
  return result.status ?? 1;
}

let code = 1;
try {
  code = await main();
} catch (error) {
  console.error(`[e2e] ${error instanceof Error ? error.message : error}`);
} finally {
  stopAll();
}
process.exit(code);
