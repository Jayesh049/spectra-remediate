/**
 * Diligence hook: `tsx src/services/exit/probeCli.ts` or via scripts/exit_isolation_probe.mjs
 *
 * Defaults to local Postgres (same as test/setup + inject-api-env) so .env Neon hosts never
 * break KEY/ISO diligence. Opt into hosted DB with SPECTRA_EXIT_PROBE_USE_ENV=1.
 */
import path from 'path';
import dotenv from 'dotenv';
import { closePools } from '../../db/pg';
import { ensureFinanceRoleReady } from '../../db/migrate';
import { runExitIsolationProbe } from './metricsGate';

const repoRoot = path.resolve(__dirname, '../../../../');

if (process.env.SPECTRA_EXIT_PROBE_USE_ENV === '1') {
  dotenv.config({ path: path.join(repoRoot, '.env') });
  dotenv.config({ path: path.resolve(process.cwd(), '.env') });
  dotenv.config();
  process.env.AISE_PG_FINANCE_USER ??= 'aise_finance';
  process.env.AISE_PG_FINANCE_PASSWORD ??= process.env.AISE_PG_FINANCE_USER;
} else {
  // Force local diligence DB — do not load hosted .env (Neon) into this process.
  process.env.AISE_PG_HOST = '127.0.0.1';
  process.env.AISE_PG_PORT = process.env.AISE_PG_E2E_PORT ?? '5433';
  process.env.AISE_PG_SSL = 'disable';
  process.env.AISE_PG_DATABASE = 'spectra';
  process.env.AISE_PG_ADMIN_USER ??= 'postgres';
  process.env.AISE_PG_ADMIN_PASSWORD ??= 'postgres';
  process.env.AISE_PG_APP_USER ??= 'aise_app';
  process.env.AISE_PG_APP_PASSWORD ??= 'aise_app';
  process.env.AISE_PG_FINANCE_USER ??= 'aise_finance';
  process.env.AISE_PG_FINANCE_PASSWORD ??= process.env.AISE_PG_FINANCE_USER;
  process.env.AISE_PG_SCHEMA ??= 'spectra';
}

async function main(): Promise<void> {
  await ensureFinanceRoleReady();
  const result = await runExitIsolationProbe();
  console.log(JSON.stringify(result, null, 2));
  await closePools();
  if (!result.ok) process.exit(1);
}

main().catch(async (error) => {
  console.error(error instanceof Error ? error.message : error);
  await closePools();
  process.exit(1);
});