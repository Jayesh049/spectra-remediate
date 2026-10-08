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
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import EmbeddedPostgres from 'embedded-postgres';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dataDir = process.env.AISE_PG_DATA_DIR || path.join(repo, 'data', 'pg');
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

/** Start the server, initialising the data directory and the database on first run. */
export async function startServer() {
  const pg = createServer();
  const fresh = !fs.existsSync(path.join(dataDir, 'PG_VERSION'));
  if (fresh) {
    fs.mkdirSync(path.dirname(dataDir), { recursive: true });
    await pg.initialise();
  }
  await pg.start();
  const client = pg.getPgClient();
  await client.connect();
  try {
    if (!/^[a-z_][a-z0-9_]*$/i.test(database)) throw new Error(`unsafe database name: ${database}`);
    const { rows } = await client.query('SELECT 1 FROM pg_database WHERE datname = $1', [database]);
    // UTF-8 like the hosted database: a cluster made with a Windows locale would otherwise default to WIN1252.
    if (rows.length === 0) await client.query(`CREATE DATABASE "${database}" ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0`);
  } finally {
    await client.end();
  }
  return pg;
}

export async function stopServer(pg) {
  if (pg) await pg.stop();
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (invokedDirectly) {
  const mode = process.argv[2] ?? '--run';
  if (mode === '--stop') {
    await stopServer(createServer());
    console.log('postgres stopped');
  } else {
    await startServer();
    console.log(`postgres ready on ${process.env.AISE_PG_HOST || '127.0.0.1'}:${port}, database "${database}", data in ${dataDir}`);
    if (mode === '--start') {
      process.exit(0);
    } else {
      console.log('press Ctrl+C to stop');
      process.stdin.resume();
    }
  }
}
