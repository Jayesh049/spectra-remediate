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
 * updates of the same role with "tuple concurrently updated". The other update sets the same
 * password, so waiting a moment and trying again is correct. Any other error is raised at once.
 */
export async function setAppRolePassword(client: Pick<PoolClient, 'query' | 'escapeLiteral'>, password: string): Promise<void> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      await client.query(`ALTER ROLE aise_app PASSWORD ${client.escapeLiteral(password)}`);
      return;
    } catch (error) {
      const raced = /tuple concurrently updated/.test((error as Error).message);
      if (!raced || attempt >= 5) throw error;
      await new Promise((resolve) => setTimeout(resolve, 25 * attempt));
    }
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

  const { appPassword } = pgSettings();

  await withAdmin(async (client) => {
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

    // Role is created only once in 0001; keep Neon password aligned with env on every boot.
    // PASSWORD cannot be a bind parameter in Postgres — use the driver's literal escape.
    await setAppRolePassword(client, appPassword);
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
