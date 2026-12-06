/**
 * Apply pending migrations to both local spectra and spectra_test.
 * Uses admin credentials (embedded pg-dev defaults).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';
import { spawnSync } from 'node:child_process';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const host = process.env.AISE_PG_HOST || '127.0.0.1';
const port = Number(process.env.AISE_PG_PORT || 5433);
const user = process.env.AISE_PG_ADMIN_USER || 'postgres';
const password = process.env.AISE_PG_ADMIN_PASSWORD || 'postgres';

async function ensureDb(name) {
  const c = new pg.Client({ host, port, user, password, database: 'postgres' });
  await c.connect();
  try {
    const { rows } = await c.query('SELECT 1 FROM pg_database WHERE datname = $1', [name]);
    if (!rows.length) {
      await c.query(
        `CREATE DATABASE "${name}" ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C' TEMPLATE template0`,
      );
      console.log('created', name);
    }
  } finally {
    await c.end();
  }
}

for (const db of ['spectra', 'spectra_test']) {
  await ensureDb(db);
  const env = {
    ...process.env,
    AISE_PG_HOST: host,
    AISE_PG_PORT: String(port),
    AISE_PG_ADMIN_USER: user,
    AISE_PG_ADMIN_PASSWORD: password,
    AISE_PG_DATABASE: db,
    AISE_PG_SCHEMA: process.env.AISE_PG_SCHEMA || 'spectra',
  };
  const r = spawnSync('npm', ['run', 'db:migrate', '-w', '@aisecurity/api'], {
    cwd: root,
    env,
    encoding: 'utf8',
    shell: true,
  });
  console.log(`--- migrate ${db} exit=${r.status}`);
  console.log((r.stdout || r.stderr || '').trim().split('\n').slice(-3).join('\n'));
  if (r.status !== 0) process.exit(r.status || 1);
}
console.log('migrate-both-dbs ok');
