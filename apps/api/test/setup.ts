/**
 * Loaded before every test file (`node --import ./test/setup.ts`).
 *
 * Tests match dependencies against the small seed snapshot in the repository, never against a real
 * OSV snapshot that `npm run osv:refresh` may have built on this machine: the expected findings must
 * not change with the day's advisory data.
 */
import path from 'node:path';

process.env.AISE_OSV_SNAPSHOT = path.resolve(process.cwd(), '../../data/osv/snapshot.json');

// Tests never build and run a project in containers by accident: that takes minutes and would make
// the result depend on whether a container engine happens to be installed. The one file that does
// exercise the real engine, container-live.test.ts, asks for it directly.
process.env.SPECTRA_CONTAINERS ??= 'off';
// Nor under IIS Express on this computer; iis-live.test.ts drives the real IIS Express directly.
process.env.SPECTRA_HOST_RUN ??= 'off';

// Tests use a local PostgreSQL and nothing else. The API reads the repository's .env when it loads,
// and on a developer's computer that file points at the hosted database; tests create and delete
// tenants, so a test run must never reach it. Setting these first means .env cannot fill them in
// (it only fills variables that are not set). CI sets the same values itself and is unaffected.
process.env.AISE_PG_HOST ??= '127.0.0.1';
process.env.AISE_PG_PORT ??= '5433';
process.env.AISE_PG_ADMIN_USER ??= 'postgres';
process.env.AISE_PG_ADMIN_PASSWORD ??= 'postgres';
process.env.AISE_PG_APP_USER ??= 'aise_app';
process.env.AISE_PG_APP_PASSWORD ??= 'aise_app';
process.env.AISE_PG_FINANCE_USER ??= 'aise_finance';
process.env.AISE_PG_FINANCE_PASSWORD ??= process.env.AISE_PG_FINANCE_USER;
process.env.AISE_PG_SCHEMA ??= 'spectra';
process.env.AISE_PG_SSL ??= 'disable';
const testHost = process.env.AISE_PG_HOST;
if (testHost !== '127.0.0.1' && testHost !== 'localhost' && testHost !== '::1' && process.env.AISE_TEST_ALLOW_REMOTE_DB !== 'yes') {
  throw new Error(
    `Refusing to run tests: AISE_PG_HOST is "${testHost}", which is not this computer. ` +
      'Tests create and delete data. Use the local database (npm run db:pg), or set AISE_TEST_ALLOW_REMOTE_DB=yes for a throwaway server.',
  );
}

// The algorithm programme's flags stay off under every existing suite, whatever a developer's .env
// says; the alg-*.test.ts files switch them on themselves (P2, 22 October 2026).
process.env.ALG_QUARANTINE_GATE_ENABLED ??= 'false';
process.env.ALG_CLEANSE_INFER_ENABLED ??= 'false';
process.env.ALG_VERDICT_MEMORY_ENABLED ??= 'false';
process.env.ALG_REACH_ENABLED ??= 'false';
