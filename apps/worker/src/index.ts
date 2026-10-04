/**
 * Background worker: takes queued jobs and runs them.
 *
 * It has no session, so it has no tenant of its own. `claim_job` hands it one job plus the tenant
 * that owns it, and the work then happens in a transaction set to that tenant, under the same
 * row-level security every request gets.
 */
import path from 'path';
import dotenv from 'dotenv';
import { Pool } from 'pg';

dotenv.config({ path: path.resolve(process.cwd(), '../../.env') });
dotenv.config();

const schema = process.env.AISE_PG_SCHEMA || 'spectra';

const pool = new Pool({
  host: process.env.AISE_PG_HOST || '127.0.0.1',
  port: Number(process.env.AISE_PG_PORT || 5433),
  database: process.env.AISE_PG_DATABASE || 'spectra',
  user: process.env.AISE_PG_APP_USER || 'aise_app',
  password: process.env.AISE_PG_APP_PASSWORD || 'aise_app',
  options: `-c search_path=${schema},public`,
  max: 2,
});

interface Job {
  id: string;
  tenant_id: string;
  type: string;
  payload_json: string;
}

async function claim(): Promise<Job | null> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query<Job>('SELECT id, tenant_id, type, payload_json FROM claim_job()');
    await client.query('COMMIT');
    return rows[0] ?? null;
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function finish(job: Job, outcome: { status: 'completed'; result: unknown } | { status: 'failed'; error: string }) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [job.tenant_id]);
    await client.query("SELECT set_config('app.user_id', $1, true)", ['worker']);
    const now = new Date().toISOString();
    if (outcome.status === 'completed') {
      await client.query('UPDATE jobs SET status = $1, result_json = $2, updated_at = $3 WHERE id = $4', [
        'completed',
        JSON.stringify(outcome.result),
        now,
        job.id,
      ]);
    } else {
      await client.query('UPDATE jobs SET status = $1, error = $2, updated_at = $3 WHERE id = $4', [
        'failed',
        outcome.error,
        now,
        job.id,
      ]);
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }
}

async function tick() {
  const job = await claim();
  if (!job) return;

  try {
    const result = { ok: true, note: `Processed ${job.type} (inline scanners live in API for POC)` };
    await finish(job, { status: 'completed', result });
    console.log(`[worker] completed job ${job.id} type=${job.type} tenant=${job.tenant_id}`);
  } catch (e: any) {
    await finish(job, { status: 'failed', error: String(e?.message || e) }).catch(() => undefined);
  }
}

console.log('[worker] aisecurity scan/fix/verify worker started');

let running = false;
const timer = setInterval(async () => {
  if (running) return;
  running = true;
  try {
    await tick();
  } catch (e: any) {
    console.error(`[worker] ${String(e?.message || e)}`);
  } finally {
    running = false;
  }
}, 2000);

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, async () => {
    clearInterval(timer);
    await pool.end();
    process.exit(0);
  });
}
