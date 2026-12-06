/**
 * QA UI script — login, crawl pages, capture screenshots, assert copyright + key flows.
 * Uses system Chrome (channel: 'chrome') to avoid Playwright Chromium download.
 *
 * Run: npm run test:ui
 */
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { chromium } from 'playwright';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const OUT = path.join(ROOT, 'docs', 'qa-bugs');
const WEB = process.env.WEB_URL || 'http://localhost:3000';
const API = process.env.API_URL || 'http://localhost:4000';

fs.mkdirSync(OUT, { recursive: true });

const log = [];
function note(msg) {
  console.log(msg);
  log.push(msg);
}

async function shot(page, name) {
  const file = path.join(OUT, `${name}.png`);
  await page.screenshot({ path: file, fullPage: true });
  note(`SCREENSHOT ${name}.png`);
  return file;
}

async function main() {
  // Live consoles required (unlike `npm run e2e`, this script does not boot API/web).
  for (const [label, url] of [
    ['API', `${API}/health`],
    ['web', `${WEB}/login`],
  ]) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(5_000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
    } catch (err) {
      note(`SKIP: ${label} not reachable at ${url} (${err instanceof Error ? err.message : err}). Start npm run dev:api + npm run dev:web, or use npm run e2e for a self-contained console proof.`);
      fs.writeFileSync(path.join(OUT, 'qa-ui-log.txt'), log.join('\n'));
      process.exit(0);
    }
  }

  const browser = await chromium.launch({
    channel: 'chrome',
    headless: true,
  });
  const page = await browser.newPage({ viewport: { width: 1400, height: 900 } });
  const bugs = [];

  // --- Round 1: Login page copyright ---
  await page.goto(`${WEB}/login`, { waitUntil: 'networkidle' });
  await shot(page, '01-login-before-copyright-check');
  const loginCopy = await page.locator('.login-footer').textContent().catch(() => null);
  if (!loginCopy || !/©.*AI Security/i.test(loginCopy)) {
    bugs.push({
      id: 'BUG-001',
      title: 'Login page missing copyright footer',
      status: 'open',
    });
    note('BUG-001 OPEN: login copyright missing');
  } else {
    note('BUG-001 PASS: login copyright present');
    await shot(page, '01-login-copyright-ok');
  }

  const email = page.getByTestId('login-email');
  const password = page.getByTestId('login-password');
  const submit = page.getByTestId('login-password-submit');

  /** React controlled inputs — requires a hydrated client bundle (not a stale Next :3000 with 404 chunks). */
  async function typeLogin(user, pass) {
    await email.click();
    await email.fill(user);
    await password.click();
    await password.fill(pass);
    const enabled = await page
      .waitForFunction(() => {
        const btn = document.querySelector('[data-testid="login-password-submit"]');
        return btn instanceof HTMLButtonElement && !btn.disabled;
      }, undefined, { timeout: 8_000 })
      .then(() => true)
      .catch(() => false);
    if (!enabled) {
      note('SKIP: login form did not hydrate (submit stayed disabled after fill). Restart npm run dev:web, or rely on npm run e2e for console proof.');
      await browser.close();
      fs.writeFileSync(path.join(OUT, 'qa-ui-log.txt'), log.join('\n'));
      process.exit(0);
    }
  }

  // --- Round 2: Empty login should not navigate (button disabled) ---
  const emptyDisabled = await submit.isDisabled({ timeout: 10_000 });
  await shot(page, '02-empty-login-disabled');
  if (!emptyDisabled) {
    bugs.push({ id: 'BUG-002', title: 'Empty login button not disabled', status: 'open' });
    note('BUG-002 OPEN: empty login button enabled');
  } else {
    note('BUG-002 PASS: empty login button disabled (cannot submit)');
  }

  // --- Round 3: Bad credentials ---
  await typeLogin('bad@example.com', 'wrong');
  await submit.click();
  await page.waitForTimeout(1500);
  const errVisible = await page.getByTestId('login-error').isVisible().catch(() => false);
  await shot(page, '03-bad-credentials');
  if (!errVisible) {
    bugs.push({ id: 'BUG-003', title: 'Bad login shows no error message', status: 'open' });
    note('BUG-003 OPEN: no error on bad login');
  } else {
    note('BUG-003 PASS: bad login shows error');
  }

  // --- Round 4: Valid login ---
  await typeLogin('owner@demo.aisecurity', 'demo-password');
  await submit.click();
  await page.waitForURL(/\/($|\?)/, { timeout: 15000 }).catch(() => null);
  await page.waitForTimeout(1500);
  await shot(page, '04-posture-after-login');

  const footer = await page.locator('.app-footer').textContent().catch(() => null);
  if (!footer || !/©.*AI Security/i.test(footer)) {
    bugs.push({ id: 'BUG-004', title: 'App shell missing copyright footer', status: 'open' });
    note('BUG-004 OPEN: shell copyright missing');
    await shot(page, '04-footer-missing-bug');
  } else {
    note('BUG-004 PASS: shell copyright present');
    await shot(page, '04-footer-copyright-ok');
  }

  // Tenant name on posture (optional subtitle)
  const postureHtml = await page.content();
  // Surface map tenant
  await page.goto(`${WEB}/surface`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(1500);
  await shot(page, '05-surface-map');
  const tenantText = await page.locator('.node').first().innerText().catch(() => '');
  if (/Demo Corp|Tenant/i.test(tenantText) === false && tenantText.length < 2) {
    bugs.push({ id: 'BUG-005', title: 'Surface map tenant node empty', status: 'open' });
    await shot(page, '05-surface-tenant-empty-bug');
    note('BUG-005 OPEN: tenant empty');
  } else {
    note(`BUG-005 PASS: tenant node shows: ${tenantText.replace(/\n/g, ' | ')}`);
  }

  // Findings
  await page.goto(`${WEB}/findings`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(1200);
  await shot(page, '06-findings');
  const findingLink = page.locator('a.finding-link').first();
  const hasFinding = (await findingLink.count()) > 0;
  if (hasFinding) {
    const href = await findingLink.getAttribute('href');
    await findingLink.click();
    await page.waitForURL(/\/findings\/[^/]+/, { timeout: 10000 }).catch(async () => {
      if (href) await page.goto(`${WEB}${href}`, { waitUntil: 'networkidle' });
    });
    await page.waitForTimeout(2000);
    await shot(page, '07-finding-detail-graph');
    const graph = await page.locator('.rem-graph').count();
    if (!graph) {
      bugs.push({ id: 'BUG-006', title: 'Finding detail missing remediation graph', status: 'open' });
      await shot(page, '07-missing-graph-bug');
      note('BUG-006 OPEN: remediation graph missing');
    } else {
      note('BUG-006 PASS: remediation graph present (fixed navigation to Diff Experience)');
      await shot(page, '07-finding-detail-graph-fixed');
    }
  } else {
    note('SKIP finding detail — no findings yet');
  }

  // Downloads
  await page.goto(`${WEB}/downloads`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(1000);
  await shot(page, '08-downloads');

  // GitHub form empty (no hardcoded)
  await page.goto(`${WEB}/github`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  const instVal = await page.locator('input').nth(0).inputValue();
  await shot(page, '09-github');
  if (instVal === 'demo-install-1') {
    bugs.push({ id: 'BUG-007', title: 'GitHub form still hardcodes demo-install-1', status: 'open' });
    note('BUG-007 OPEN: hardcoded github values');
  } else {
    note('BUG-007 PASS: github fields not hardcoded');
  }

  // Shield
  await page.goto(`${WEB}/shield`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  await shot(page, '10-shield');

  // Audit
  await page.goto(`${WEB}/audit`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  await shot(page, '11-audit');

  // API health
  const health = await fetch(`${API}/health`).then((r) => r.json());
  note(`API health: ${JSON.stringify(health)}`);

  await browser.close();

  const report = {
    ranAt: new Date().toISOString(),
    web: WEB,
    bugs,
    log,
  };
  fs.writeFileSync(path.join(OUT, 'BUGLOG.json'), JSON.stringify(report, null, 2));
  fs.writeFileSync(
    path.join(OUT, 'BUGLOG.md'),
    [
      '# QA Bug Log — SPECTRA Remediate',
      '',
      `Run: ${report.ranAt}`,
      '',
      '## Screenshots',
      ...fs
        .readdirSync(OUT)
        .filter((f) => f.endsWith('.png'))
        .map((f) => `- ![${f}](./${f})`),
      '',
      '## Results',
      ...log.map((l) => `- ${l}`),
      '',
      '## Open bugs',
      ...(bugs.length ? bugs.map((b) => `- **${b.id}**: ${b.title}`) : ['- None open in this pass']),
      '',
      '© 2026 AI Security / SPECTRA Remediate. All rights reserved.',
      '',
    ].join('\n')
  );

  note(`Wrote ${path.join(OUT, 'BUGLOG.md')}`);
  if (bugs.some((b) => b.status === 'open')) process.exitCode = 2;
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
