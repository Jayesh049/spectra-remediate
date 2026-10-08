import path from 'path';
import dotenv from 'dotenv';
import { registerDefaultAnalyzers } from './analyzers';
import { buildApp } from './app';
import { migrate } from './db/migrate';
import { closePools, withAdmin } from './db/pg';
import { markOrphanedAppRuns } from './services/apiClient/runSessions';
import { startScanJobRunner } from './services/scan/jobRunner';

dotenv.config({ path: path.resolve(process.cwd(), '../../.env') });
dotenv.config();

async function main() {
  await migrate();
  // A database that is not UTF-8 cannot store most of Unicode: say so once, at start, instead of leaving
  // it to be found as refusals later. The hosted database is UTF-8; a local one created as WIN1252 is not.
  const encoding = await withAdmin(async (client) => (await client.query<{ server_encoding: string }>('SHOW server_encoding')).rows[0]?.server_encoding).catch(() => null);
  if (encoding && encoding.toUpperCase() !== 'UTF8') console.warn(`The database encoding is ${encoding}, not UTF8: text with characters outside it (most non-Latin scripts, emoji) cannot be stored.`);
  // Copies of uploads a previous API process left "running" are closed on paper; nothing is killed.
  const orphaned = await markOrphanedAppRuns().catch(() => 0);
  if (orphaned) console.log(`${orphaned} app run(s) from a previous API process marked as stopped (api_restart).`);
  // The weakness analyzers the scan pipeline and the live traffic engine run (Phase 4 onwards).
  registerDefaultAnalyzers();

  const app = await buildApp();

  // Scans queued by a webhook are run here in development. In production this belongs to the
  // worker, which is why it is a setting rather than something that always happens.
  const runner = process.env.AISE_SCAN_RUNNER === 'off' ? null : startScanJobRunner({ log: (m) => app.log.info(m) });

  const port = Number(process.env.PORT || 4000);
  await app.listen({ port, host: '0.0.0.0' });
  console.log(`API listening on http://localhost:${port}`);

  for (const signal of ['SIGINT', 'SIGTERM'] as const) {
    process.once(signal, async () => {
      runner?.stop();
      await app.close();
      await closePools();
      process.exit(0);
    });
  }
}

main().catch(async (err) => {
  console.error(err);
  await closePools().catch(() => undefined);
  process.exit(1);
});
