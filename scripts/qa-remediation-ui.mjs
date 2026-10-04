/**
 * Browser end-to-end check of the /remediate page: walks all six stages,
 * asserts the human-in-the-loop gates, and saves a screenshot per stage.
 *
 *   node scripts/qa-remediation-ui.mjs   (web on :3000, API on :4000)
 */
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const require = createRequire(import.meta.url);
const AdmZip = require('adm-zip');

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WEB = process.env.WEB_URL || 'http://localhost:3000';
const OUT = path.join(repo, 'docs/qa-remediation');
fs.mkdirSync(OUT, { recursive: true });

let passed = 0;
let failed = 0;
function check(name, ok, detail = '') {
  if (ok) passed += 1;
  else failed += 1;
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
}

/** Prefer the bundled browser; fall back to any installed headless shell. */
function launchOptions() {
  if (process.env.QA_CHROME) return { executablePath: process.env.QA_CHROME };
  const base = path.join(os.homedir(), 'AppData/Local/ms-playwright');
  if (!fs.existsSync(base)) return {};
  for (const dir of fs.readdirSync(base).filter((d) => d.startsWith('chromium_headless_shell')).sort().reverse()) {
    for (const sub of ['chrome-headless-shell-win64/chrome-headless-shell.exe', 'chrome-win/headless_shell.exe']) {
      const exe = path.join(base, dir, sub);
      if (fs.existsSync(exe)) return { executablePath: exe };
    }
  }
  return {};
}

const shot = (page, name) => page.screenshot({ path: path.join(OUT, `${name}.png`), fullPage: true });
const stepState = (page) =>
  page.$$eval('.step', (els) => els.map((el) => `${el.querySelector('.step-label')?.textContent}:${el.className.replace(/.*step-/, '')}`));

async function main() {
  const browser = await chromium.launch(launchOptions());
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
  const page = await context.newPage();
  const pageErrors = [];
  page.on('pageerror', (e) => pageErrors.push(e.message));
  page.on('console', (m) => m.type() === 'error' && pageErrors.push(m.text()));

  console.log(`\nRemediation UI check against ${WEB}\n`);

  await page.goto(`${WEB}/login`, { waitUntil: 'networkidle' });
  await page.fill('input[type="email"]', 'owner@demo.aisecurity');
  await page.fill('input[type="password"]', 'demo-password');
  await page.click('button.btn');
  await page.waitForURL((url) => !url.pathname.startsWith('/login'), { timeout: 15000 });

  // ---------------------------------------------------------------- 1. analyze
  await page.goto(`${WEB}/remediate`, { waitUntil: 'networkidle' });
  await page.waitForSelector('.step-indicator');
  check('nav has a Remediate entry', (await page.locator('.nav a', { hasText: 'Remediate' }).count()) === 1);
  check('step indicator shows the six stages', (await page.locator('.step').count()) === 6);
  check('stage 1 is current', (await stepState(page))[0] === 'Analyze code:active', (await stepState(page)).join(' | '));
  await shot(page, '01-analyze');

  await page.setInputFiles('input[type="file"][accept=".zip"]', path.join(repo, 'samples/zips/vulnerable-mern.zip'));
  await page.click('button:has-text("Analyze code")');
  await page.waitForSelector('.finding-card', { timeout: 30000 });

  // ---------------------------------------------------------------- 2. review
  const cards = page.locator('.finding-card');
  check('review screen lists 4 findings as cards', (await cards.count()) === 4);
  check('first card is expanded', (await cards.nth(0).locator('.finding-card-toggle').getAttribute('aria-expanded')) === 'true');
  check('card shows path, range, name, attack type, severity', (await cards.nth(0).locator('.finding-facts dt').allTextContents()).join(',') === 'File path,Line range,Vulnerability,Attack type,Severity');
  check('code viewer marks the flagged line', (await cards.nth(0).locator('.code-line-flagged').count()) >= 1);
  check('code viewer is syntax highlighted', (await cards.nth(0).locator('.code-view .token').count()) > 0);
  await cards.nth(2).locator('.finding-card-toggle').click();
  check('cards expand on click', (await cards.nth(2).locator('.finding-card-toggle').getAttribute('aria-expanded')) === 'true');
  check('stage 2 is current after analysis', (await stepState(page))[1] === 'Review:active');
  await shot(page, '02-review');

  // ---------------------------------------------------------------- 3. approval gate
  const approve = page.locator('button:has-text("Approve & generate fixes")');
  check('approve is disabled until the reviewer confirms', await approve.isDisabled());
  await page.locator('.approval-gate input[type="checkbox"]').check();
  check('approve enables after confirming', await approve.isEnabled());
  await approve.click();
  await page.waitForSelector('.diff-table', { timeout: 30000 });

  // ---------------------------------------------------------------- 4. proposed changes
  check('a diff is shown per changed file', (await page.locator('.diff-table').count()) === 2);
  check('removed lines are highlighted red', (await page.locator('td.diff-code.diff-del').count()) > 0);
  check('added lines are highlighted green', (await page.locator('td.diff-code.diff-add').count()) > 0);
  check('each change has a summary and why it is safer', (await page.locator('.change-item').count()) === 4);
  check('stage 4 is current', (await stepState(page))[3] === 'Proposed changes:active');
  check('page does not scroll sideways', await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
  await shot(page, '03-proposed-changes');

  // ---------------------------------------------------------------- 6. regenerate one finding
  const target = page.locator('.change-item', { hasText: 'NoSQL operator injection' });
  const others = page.locator('.change-item', { hasNotText: 'NoSQL operator injection' });
  const otherAttemptsBefore = await others.locator('.badge', { hasText: 'Attempt' }).allTextContents();
  await target.locator('button:has-text("Add feedback")').click();
  await target.locator('textarea').fill("don't add a helper function");
  await target.locator('button:has-text("Regenerate")').click();
  await page.locator('.change-item', { hasText: 'NoSQL operator injection' }).locator('.badge', { hasText: 'Attempt 2' }).waitFor({ timeout: 30000 });
  check('regenerate produces attempt 2 for that finding', true);
  check('the regenerated fix honours the feedback', (await page.locator('.change-item', { hasText: 'NoSQL operator injection' }).textContent()).includes('Strip operators inline'));
  check('no other finding was regenerated', JSON.stringify(await others.locator('.badge', { hasText: 'Attempt' }).allTextContents()) === JSON.stringify(otherAttemptsBefore));
  check('Regenerate stage is marked done', (await stepState(page))[5] === 'Regenerate:done');
  await shot(page, '04-regenerated');

  // ---------------------------------------------------------------- 5. deliver
  const create = page.locator('button:has-text("Create fixed file set")');
  check('delivery is disabled until confirmed', await create.isDisabled());
  await page.locator('.review-panel', { hasText: 'Deliver fixed files' }).locator('input[type="checkbox"]').check();
  await create.click();
  const downloadAll = page.locator('button:has-text("Download fixed files")');
  await downloadAll.waitFor({ timeout: 30000 });
  check('delivered set lists only the changed files', (await page.locator('.delivery-files li').count()) === 2);
  check('all required stages are done', (await stepState(page)).slice(0, 5).every((s) => s.endsWith(':done')), (await stepState(page)).join(' | '));
  await shot(page, '05-delivered');

  const [archive] = await Promise.all([page.waitForEvent('download'), downloadAll.click()]);
  const archivePath = path.join(OUT, archive.suggestedFilename());
  await archive.saveAs(archivePath);
  const entries = new AdmZip(archivePath).getEntries().map((e) => path.posix.basename(e.entryName)).sort();
  check('Download fixed files saves a zip of the fixed files and change-log', JSON.stringify(entries) === JSON.stringify(['CHANGELOG.md', 'Comment.jsx', 'changelog.json', 'server.js']), entries.join(', '));

  const [single] = await Promise.all([page.waitForEvent('download'), page.locator('.delivery-files li').first().locator('button').click()]);
  check('each fixed file downloads on its own', /\.(js|jsx)$/.test(single.suggestedFilename()), single.suggestedFilename());

  const [log] = await Promise.all([page.waitForEvent('download'), page.locator('button:has-text("Download change-log")').click()]);
  check('the change-log downloads', log.suggestedFilename() === 'CHANGELOG.md');

  // ---------------------------------------------------------------- refresh keeps the session
  await page.reload({ waitUntil: 'networkidle' });
  await page.waitForSelector('.diff-table', { timeout: 30000 });
  check('a refresh restores the session from the URL', (await page.locator('.finding-card').count()) === 4);

  // ---------------------------------------------------------------- narrow screen
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(400);
  check('no sideways page scroll on a phone-width screen', await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
  await shot(page, '06-phone-width');

  check('no page errors or console errors', pageErrors.length === 0, pageErrors.slice(0, 3).join(' | '));

  await browser.close();
  console.log(`\n${passed} passed, ${failed} failed · screenshots in docs/qa-remediation\n`);
  process.exitCode = failed ? 1 : 0;
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
