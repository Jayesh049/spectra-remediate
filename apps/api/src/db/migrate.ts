/**
 * Migration runner (Phase 0, WP-0.5).
 *
 * Plain SQL files in `migrations/`, applied in name order, each inside its own transaction, each
 * recorded so a second run does nothing. Row-level security policies, grants and functions are SQL
 * here rather than hidden in code, so they are reviewed like any other change.
 */
import fs from 'node:fs';
import path from 'node:path';
import type { PoolClient } from 'pg';
import { closePools, pgSettings, withAdmin } from './pg';

/**
 * Keep the app role's password equal to the environment's. Several processes can start together
 * (test files run in parallel, two API instances booting), and PostgreSQL refuses two simultaneous
 * updates of the same role with "tuple concurrently updated". A transaction-scoped advisory lock
 * makes them take turns for this one statement. It is released at COMMIT or ROLLBACK, so it also
 * holds up through a connection pooler.
 */
export async function setAppRolePassword(client: Pick<PoolClient, 'query' | 'escapeLiteral'>, password: string): Promise<void> {
  await client.query('BEGIN');
  try {
    await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', ['spectra.app_role_lock']);
    await client.query(`ALTER ROLE aise_app PASSWORD ${client.escapeLiteral(password)}`);
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  }
}

function migrationsDir(): string {
  const candidates = [
    path.join(__dirname, 'migrations'),
    path.resolve(__dirname, '../../src/db/migrations'),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(dir)) return dir;
  }
  throw new Error(`no migrations directory found (looked in ${candidates.join(', ')})`);
}

export async function migrate(): Promise<{ applied: string[]; skipped: string[] }> {
  const dir = migrationsDir();
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.sql')).sort();
  const applied: string[] = [];
  const skipped: string[] = [];

  const { appPassword, host } = pgSettings();
  const syncAppPassword =
    host === '127.0.0.1' || host === 'localhost' || host === '::1';

  await withAdmin(async (client) => {
    await client.query('SELECT pg_advisory_lock(hashtext($1))', ['spectra.migrate']);
    try {
      await client.query(`
        CREATE TABLE IF NOT EXISTS public.spectra_migrations (
          name        text PRIMARY KEY,
          applied_at  timestamptz NOT NULL DEFAULT now()
        )`);

      for (const file of files) {
        const done = await client.query('SELECT 1 FROM public.spectra_migrations WHERE name = $1', [file]);
        if (done.rowCount) {
          skipped.push(file);
          continue;
        }
        const sql = fs.readFileSync(path.join(dir, file), 'utf8');
        try {
          await client.query('BEGIN');
          await client.query(`SELECT set_config('aise.app_password', $1, true)`, [appPassword]);
          await client.query(sql);
          await client.query('INSERT INTO public.spectra_migrations (name) VALUES ($1)', [file]);
          await client.query('COMMIT');
          applied.push(file);
        } catch (error) {
          await client.query('ROLLBACK');
          throw new Error(`migration ${file} failed: ${(error as Error).message}`);
        }
      }

      if (syncAppPassword && appPassword) {
        // Role is created only once in 0001; keep local password aligned with env on boot.
        try {
          await setAppRolePassword(client, appPassword);
        } catch (error) {
          const msg = (error as Error).message || String(error);
          if (/insecure password/i.test(msg)) {
            console.warn(`role password sync skipped (hosted policy): ${msg}`);
          } else {
            throw error;
          }
        }
      }
    } finally {
      await client.query('SELECT pg_advisory_unlock(hashtext($1))', ['spectra.migrate']).catch(() => undefined);
    }
  });

  return { applied, skipped };
}

if (require.main === module) {
  migrate()
    .then(({ applied, skipped }) => {
      console.log(`Migration complete. Applied: ${applied.length ? applied.join(', ') : 'none'}. Already applied: ${skipped.length}.`);
      return closePools();
    })
    .catch(async (error) => {
      console.error(error instanceof Error ? error.message : error);
      await closePools();
      process.exit(1);
    });
}
