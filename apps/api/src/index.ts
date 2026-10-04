import path from 'path';
import dotenv from 'dotenv';
import { registerDefaultAnalyzers } from './analyzers';
import { buildApp } from './app';
import { migrate } from './db/migrate';
import { closePools } from './db/pg';
import { startScanJobRunner } from './services/scan/jobRunner';

dotenv.config({ path: path.resolve(process.cwd(), '../../.env') });
dotenv.config();

async function main() {
  await migrate();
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
