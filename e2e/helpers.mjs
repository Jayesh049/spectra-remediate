/**
 * What every spec needs: the installed Chrome, the seeded accounts, sign-in and screenshots.
 * Run through e2e/run.mjs, which starts the API and the console these point at.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const WEB = process.env.WEB_URL ?? 'http://localhost:3100';
export const API = process.env.API_URL ?? 'http://localhost:4100';
export const OUT = process.env.E2E_OUT ?? path.join(repo, '.tmp', 'e2e');

/**
 * The seeded workspaces, read from the seed itself (apps/api/src/db/seed.ts) so the specs never
 * carry a copy of its sign-in details.
 */
export function seededAccounts() {
  const seed = fs.readFileSync(path.join(repo, 'apps', 'api', 'src', 'db', 'seed.ts'), 'utf8');
  const accounts = [];
  for (const block of seed.matchAll(/\{\s*name:\s*'([^']+)'[\s\S]*?ownerEmail:\s*'([^']+)'[\s\S]*?password:\s*'([^']+)'[\s\S]*?projectName:\s*'([^']+)'/g)) {
    accounts.push({ tenant: block[1], email: block[2], password: block[3], project: block[4] });
  }
  if (accounts.length < 2) throw new Error('expected two seeded workspaces in apps/api/src/db/seed.ts');
  return accounts;
}

export async function launch() {
  // The installed Chrome: nothing is downloaded for these runs.
  const browser = await chromium.launch({ channel: 'chrome', headless: process.env.E2E_HEADED !== '1' });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const problems = [];
  page.on('pageerror', (error) => problems.push(`page error: ${error.message}`));
  page.on('console', (message) => {
    if (message.type() === 'error' && !/Failed to load resource/.test(message.text())) problems.push(`console: ${message.text()}`);
  });
  return { browser, context, page, problems };
}

export async function signIn(page, account) {
  await page.goto(`${WEB}/login`);
  await page.locator('input[type="email"]').fill(account.email);
  await page.locator('input[type="password"]').fill(account.password);
  await page.getByRole('button', { name: 'Enter console' }).click();
  await page.waitForURL(`${WEB}/`);
}

/**
 * A screenshot for the record. `fullPage: false` for anything fixed to the screen, such as a drawer:
 * a full-page capture draws fixed elements offset by however far the page had scrolled.
 */
export async function shot(page, name, { fullPage = true } = {}) {
  const dir = path.join(OUT, 'screens');
  fs.mkdirSync(dir, { recursive: true });
  await page.screenshot({ path: path.join(dir, `${name}.png`), fullPage });
}
