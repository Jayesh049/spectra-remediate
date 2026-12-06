/**
 * Inject-API phase e2e must use local Postgres (same as apps/api/test/setup.ts).
 * Import this module first — before dynamic imports of db.ts / app.ts — so dotenv from .env
 * cannot force sslmode=require against localhost.
 */
if (process.env.SPECTRA_INJECT_API_USE_ENV !== '1') {
  process.env.AISE_PG_HOST = '127.0.0.1';
  process.env.AISE_PG_PORT = process.env.AISE_PG_E2E_PORT ?? process.env.AISE_PG_PORT ?? '5433';
  process.env.AISE_PG_SSL = 'disable';
  process.env.AISE_PG_ADMIN_USER = process.env.AISE_PG_ADMIN_USER ?? 'postgres';
  process.env.AISE_PG_ADMIN_PASSWORD = process.env.AISE_PG_ADMIN_PASSWORD ?? 'postgres';
  process.env.AISE_PG_APP_USER = process.env.AISE_PG_APP_USER ?? 'aise_app';
  process.env.AISE_PG_APP_PASSWORD = process.env.AISE_PG_APP_PASSWORD ?? 'aise_app';
  process.env.AISE_PG_FINANCE_USER = process.env.AISE_PG_FINANCE_USER ?? 'aise_finance';
  process.env.AISE_PG_FINANCE_PASSWORD =
    process.env.AISE_PG_FINANCE_PASSWORD ?? process.env.AISE_PG_FINANCE_USER;
  process.env.AISE_PG_SCHEMA = process.env.AISE_PG_SCHEMA ?? 'spectra';
  process.env.AISE_PG_TEST_DATABASE = process.env.AISE_PG_TEST_DATABASE ?? 'spectra_test';
  // Never inherit the browser harness DB (spectra_e2e); inject suites own spectra_test.
  delete process.env.AISE_PG_DATABASE;
}

/** Skip inject suites under `npm run e2e` (Playwright harness sets WEB_URL). Use `npm run e2e:phases-inject` instead. */
export const skipUnderBrowserHarness = Boolean(process.env.WEB_URL);