/**
 * Local PostgreSQL for development and tests (Phase 0, WP-0.4).
 *
 * This machine has no Docker and no installed PostgreSQL, so the server comes from the
 * `embedded-postgres` package: it unpacks its own PostgreSQL 18 into `data/pg` and runs it on a
 * port of ours. Point AISE_PG_* at a real server and this script steps aside.
 *
 *   node scripts/pg-dev.mjs          start and stay running (Ctrl+C to stop)
 *   node scripts/pg-dev.mjs --start  start and exit, leaving it running
 *   node scripts/pg-dev.mjs --stop   stop it
 */
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import EmbeddedPostgres from 'embedded-postgres';
import pg from 'pg';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dataDir = process.env.AISE_PG_DATA_DIR || path.join(repo, 'data', 'pg');
const host = process.env.AISE_PG_HOST || '127.0.0.1';
const port = Number(process.env.AISE_PG_PORT || 5433);
const user = process.env.AISE_PG_ADMIN_USER || 'postgres';
const password = process.env.AISE_PG_ADMIN_PASSWORD || 'postgres';
const database = process.env.AISE_PG_DATABASE || 'spectra';

export function createServer() {
  return new EmbeddedPostgres({
    databaseDir: dataDir,
    user,
    password,
    port,
    persistent: true,
    onLog: () => {},
    onError: () => {},
  });
}

function portOpen(checkHost, checkPort) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: checkHost, port: checkPort }, () => {
      socket.end();
      resolve(true);
    });
    socket.on('error', () => resolve(false));
    socket.setTimeout(750, () => {
      socket.destroy();
      resolve(false);
    });
  });
}

async function ensureDatabaseExists() {
  if (!/^[a-z_][a-z0-9_]*$/i.test(database)) throw new Error(`unsafe database name: ${database}`);
  const client = new pg.Client({ host, port, user, password, database: 'postgres' });
  await client.connect();
  try {
    const { rows } = await client.query('SELECT 1 FROM pg_database WHERE datname = $1', [database]);
    if (rows.length === 0) {
      await client.query(
        `CREATE DATABASE "${database}" ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0`,
      );
    }
  } finally {
    await client.end();
  }
}

/** Start the server, initialising the data directory and the database on first run. */
export async function startServer() {
  // Already up (previous --start, or another terminal): do not call embedded start again.
  if (await portOpen(host, port)) {
    await ensureDatabaseExists();
    return null;
  }

  const pgServer = createServer();
  const fresh = !fs.existsSync(path.join(dataDir, 'PG_VERSION'));
  if (fresh) {
    fs.mkdirSync(path.dirname(dataDir), { recursive: true });
    await pgServer.initialise();
  }
  try {
    await pgServer.start();
  } catch (error) {
    // embedded-postgres sometimes rejects with undefined when the port is taken.
    if (await portOpen(host, port)) {
      await ensureDatabaseExists();
      return null;
    }
    throw error instanceof Error ? error : new Error(`embedded-postgres failed to start on ${host}:${port}`);
  }
  await ensureDatabaseExists();
  return pgServer;
}

export async function stopServer(pg) {
  if (pg) await pg.stop();
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (invokedDirectly) {
  const mode = process.argv[2] ?? '--run';
  try {
    if (mode === '--stop') {
      await stopServer(createServer());
      console.log('postgres stopped');
    } else {
      const pgServer = await startServer();
      console.log(`postgres ready on ${host}:${port}, database "${database}", data in ${dataDir}`);
      if (mode === '--start') {
        process.exit(0);
      } else if (!pgServer) {
        // Already running elsewhere; nothing to keep alive in this process.
        console.log('postgres was already running; exiting');
        process.exit(0);
      } else {
        console.log('press Ctrl+C to stop');
        process.stdin.resume();
      }
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error || 'postgres start failed'));
    process.exit(1);
  }
}
