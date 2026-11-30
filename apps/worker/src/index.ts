/**
 * Background worker: takes queued jobs and delegates them to the real tenant-scoped job runner.
 *
 * `claimJob()` hands it one job plus the tenant that owns it, and `runJob()` executes inside a
 * transaction set to that tenant under PostgreSQL row-level security.
 */
import path from 'node:path';
import dotenv from 'dotenv';
import { claimJob, closePools, runJob, type RunJobResult } from '@aisecurity/api/worker';

dotenv.config({ path: path.resolve(process.cwd(), '../../.env') });
dotenv.config();

/** Claim and execute a single queued job, or return null when the queue is empty. */
export async function pollOnce(): Promise<RunJobResult | null> {
  const job = await claimJob();
  if (!job) return null;
  const result = await runJob(job);
  if (result.handled) {
    console.log(`[worker] completed job ${job.id} type=${job.type} tenant=${job.tenantId} scan=${result.scanId ?? ''}`);
  } else {
    console.warn(`[worker] job ${job.id} type=${job.type} tenant=${job.tenantId} not handled: ${result.reason ?? 'unknown'}`);
  }
  return result;
}

if (require.main === module) {
  console.log('[worker] aisecurity background worker started');
  let running = false;
  const pollMs = Math.max(500, Number(process.env.WORKER_POLL_MS || 2000));
  const timer = setInterval(async () => {
    if (running) return;
    running = true;
    try {
      await pollOnce();
    } catch (e) {
      console.error(`[worker] ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      running = false;
    }
  }, pollMs);

  for (const signal of ['SIGINT', 'SIGTERM'] as const) {
    process.once(signal, async () => {
      clearInterval(timer);
      await closePools().catch(() => undefined);
      process.exit(0);
    });
  }
}
