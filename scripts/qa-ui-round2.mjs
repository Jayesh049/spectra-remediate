/**
 * Round 2 QA — deeper bug hunt after Round 1 fixes.
 * Captures before/after screenshots for each issue.
 */
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { chromium } from 'playwright';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.resolve(__dirname, '../docs/qa-bugs');
const WEB = process.env.WEB_URL || 'http://localhost:3000';
const API = process.env.API_URL || 'http://localhost:4000';
fs.mkdirSync(OUT, { recursive: true });

const log = [];
const note = (m) => {
  console.log(m);
  log.push(m);
};
const shot = async (page, name) => {
  const file = path.join(OUT, `${name}.png`);
  await page.screenshot({ path: file, fullPage: true });
  note(`SCREENSHOT ${name}.png`);
};

async function login(page) {
  await page.goto(`${WEB}/login`, { waitUntil: 'networkidle' });
  await page.fill('input[type="email"]', 'owner@demo.aisecurity');
  await page.fill('input[type="password"]', 'demo-password');
  await page.click('button.btn');
  await page.waitForTimeout(2000);
}

async function main() {
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  const page = await browser.newPage({ viewport: { width: 1400, height: 900 } });
  const bugs = [];

  await login(page);

  // BUG-008 evidence: empty find({}) in old diffs — verify adapter unit via API remount
  const { fixNodeMongoInjection } = await import('../packages/fix-adapters/dist/index.js').catch(() =>
    import('../packages/fix-adapters/dist/index.js')
  ).catch(() => ({ fixNodeMongoInjection: null }));

  // Use require via dynamic for CJS
  const adapters = await import('module').then(({ createRequire }) => {
    const require = createRequire(import.meta.url);
    return require('../packages/fix-adapters/dist/index.js');
  });
  const sample = fs.readFileSync(path.resolve(__dirname, '../samples/vulnerable-mern/server.js'), 'utf8');
  const fixed = adapters.fixNodeMongoInjection(sample, 'nosqli');
  await shot(page, '12-round2-start');
  if (/\.find\(\s*\{\s*\}\s*\)/.test(fixed.content) || /\$where/.test(fixed.content)) {
    bugs.push({ id: 'BUG-008', title: '$where fix leaves empty find({}) or residual $where', status: 'open' });
    note('BUG-008 OPEN');
    fs.writeFileSync(path.join(OUT, '12-bug008-bad-output.js'), fixed.content);
  } else if (!/\.find\(q\)/.test(fixed.content) || !/sanitizeMongoQuery/.test(fixed.content)) {
    bugs.push({ id: 'BUG-008', title: '$where/req.query fix incomplete', status: 'open' });
    note('BUG-008 OPEN incomplete');
    fs.writeFileSync(path.join(OUT, '12-bug008-bad-output.js'), fixed.content);
  } else {
    note('BUG-008 PASS: $where→find(q) and sanitizeMongoQuery applied');
    fs.writeFileSync(path.join(OUT, '12-bug008-fixed-output.js'), fixed.content);
  }

  // BUG-009: Upload without file should error
  await page.goto(`${WEB}/upload`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(800);
  await shot(page, '13-upload-empty-before');
  await page.click('button.btn');
  await page.waitForTimeout(800);
  const upErr = await page.locator('.error').isVisible().catch(() => false);
  await shot(page, '13-upload-empty-after');
  if (!upErr) {
    // may show status text instead
    const status = await page.locator('.muted').allTextContents();
    const joined = status.join(' ');
    if (!/choose|zip|required|error/i.test(joined) && !upErr) {
      bugs.push({ id: 'BUG-009', title: 'Upload with no file shows no feedback', status: 'open' });
      note('BUG-009 OPEN');
      await shot(page, '13-bug009-no-feedback');
    } else {
      note('BUG-009 PASS: upload empty feedback present');
    }
  } else {
    note('BUG-009 PASS: upload empty shows error');
  }

  // BUG-010: Verify empty URL on finding detail
  await page.goto(`${WEB}/findings`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(1000);
  const link = page.locator('a.finding-link').first();
  if ((await link.count()) > 0) {
    const href = await link.getAttribute('href');
    await page.goto(`${WEB}${href}`, { waitUntil: 'networkidle' });
    await page.waitForTimeout(1500);
    await page.fill('input.input', '');
    await shot(page, '14-verify-empty-before');
    const verifyBtn = page.locator('button.ghost-btn:has-text("Run verification")');
    const disabled = await verifyBtn.isDisabled();
    await shot(page, '14-verify-empty-after');
    if (disabled) {
      note('BUG-010 PASS: verify button disabled without URL');
      await shot(page, '14-bug010-fixed-disabled');
    } else {
      await verifyBtn.click();
      await page.waitForTimeout(800);
      const msg = await page.locator('.muted').allTextContents();
      if (!msg.some((m) => /preview|staging|url/i.test(m))) {
        bugs.push({ id: 'BUG-010', title: 'Verify runs without preview URL', status: 'open' });
        note('BUG-010 OPEN');
      } else {
        note('BUG-010 PASS: verify empty URL blocked with message');
      }
    }
  }

  // BUG-011: Surface map shows remediation hubs
  await page.goto(`${WEB}/surface`, { waitUntil: 'networkidle' });
  await page.waitForTimeout(2000);
  await shot(page, '15-surface-round2');
  const remGraphs = await page.locator('.rem-graph').count();
  if (remGraphs < 1) {
    bugs.push({ id: 'BUG-011', title: 'Surface map has no remediation graphs for selected project', status: 'open' });
    note('BUG-011 OPEN');
    await shot(page, '15-bug011-no-graphs');
  } else {
    note(`BUG-011 PASS: surface shows ${remGraphs} remediation graph(s)`);
    await shot(page, '15-bug011-graphs-ok');
  }

  // Copyright still present after navigation
  const footer = await page.locator('.app-footer').textContent();
  if (!/©.*AI Security/i.test(footer || '')) {
    bugs.push({ id: 'BUG-012', title: 'Copyright footer lost after navigation', status: 'open' });
    note('BUG-012 OPEN');
  } else {
    note('BUG-012 PASS: copyright footer persists');
  }

  // API isolation: wrong token
  const bad = await fetch(`${API}/posture`, { headers: { Authorization: 'Bearer not-a-token' } });
  await shot(page, '16-api-auth-check-context');
  if (bad.status !== 401) {
    bugs.push({ id: 'BUG-013', title: 'API accepts invalid JWT', status: 'open' });
    note(`BUG-013 OPEN status=${bad.status}`);
  } else {
    note('BUG-013 PASS: invalid JWT returns 401');
  }

  await browser.close();

  const prev = fs.existsSync(path.join(OUT, 'BUGLOG.md'))
    ? fs.readFileSync(path.join(OUT, 'BUGLOG.md'), 'utf8')
    : '';
  const section = [
    '',
    '## Round 2',
    `Run: ${new Date().toISOString()}`,
    ...log.map((l) => `- ${l}`),
    '',
    '### Open after round 2',
    ...(bugs.length ? bugs.map((b) => `- **${b.id}**: ${b.title}`) : ['- None']),
    '',
    '### Fixes applied this round',
    '- **BUG-006**: Finding row/title links + wait for Diff Experience navigation',
    '- **BUG-008**: $where remediation now uses `find(q)` and always wraps `find(req.query)` with sanitizeMongoQuery',
    '- Copyright footer + LICENSE configured',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(OUT, 'BUGLOG.md'), prev + section);
  fs.writeFileSync(path.join(OUT, 'BUGLOG-round2.json'), JSON.stringify({ bugs, log }, null, 2));
  note('Wrote round 2 BUGLOG');
  if (bugs.some((b) => b.status === 'open')) process.exitCode = 2;
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
