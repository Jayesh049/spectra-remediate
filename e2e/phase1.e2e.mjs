/**
 * Phase 1 and 1b in the browser: upload a project written in every stack, scan it from the Security
 * page, and work through what it found. The project is e2e/fixtures/mixed-stack.mjs.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { EXPECTED, writeMixedStackZip } from './fixtures/mixed-stack.mjs';
import { API, OUT, WEB, launch, seededAccounts, shot, signIn } from './helpers.mjs';

/** Whether this machine has the full advisory data (npm run osv:refresh), which knows Maven. */
function fullAdvisoryData() {
  const base = process.env.LOCALAPPDATA ?? path.join(os.homedir(), '.local', 'share');
  return fs.existsSync(path.join(base, 'spectra', 'osv', 'osv-snapshot.json'));
}

describe('Phase 1: scan a project in every stack and decide what to do about it', () => {
  const [demo] = seededAccounts();
  const projectName = `mixed-stack-${Date.now().toString(36)}`;
  let session;

  before(async () => {
    session = await launch();
    await signIn(session.page, demo);
  });

  after(async () => {
    await session?.browser.close();
  });

  const whereCells = async (page) => page.locator('[data-testid="findings-table"] tbody td.mono').allInnerTexts();

  /** Show one kind of finding; every test sets the filters it relies on rather than inheriting them. */
  const kind = async (page, label) => {
    await page.getByRole('group', { name: 'Kind' }).getByRole('button', { name: label, exact: true }).click();
    await page.getByRole('group', { name: 'Kind' }).getByRole('button', { name: label, exact: true, pressed: true }).waitFor();
  };

  test('the project uploads from the Upload page', async () => {
    const { page } = session;
    const zip = writeMixedStackZip(path.join(OUT, 'fixtures'));
    await page.goto(`${WEB}/upload`);
    await page.locator('input[type="file"]').setInputFiles(zip);
    await page.getByPlaceholder('e.g. my-app-v1').fill(projectName);
    await page.getByRole('button', { name: 'Upload & scan' }).click();
    // The upload page runs the remediation review as well; the project exists once it says so.
    await page.locator('.upload-status, .error').first().waitFor({ timeout: 120_000 });
    await page.waitForFunction(
      () => /Scan complete|Uploaded/.test(document.querySelector('.upload-status')?.textContent ?? '') || Boolean(document.querySelector('.error')),
      null,
      { timeout: 180_000 }
    );
    const error = await page.locator('.upload-page .error').count();
    assert.equal(error, 0, error ? await page.locator('.upload-page .error').innerText() : '');
    await shot(page, 'phase1-upload');
  });

  test('a scan from the Security page finds the flaw in every language, the password and the libraries', async () => {
    const { page } = session;
    await page.goto(`${WEB}/security`);
    const select = page.getByTestId('project-select');
    await select.locator('option', { hasText: projectName }).waitFor({ state: 'attached' });
    await select.selectOption({ label: projectName });
    await page.waitForURL(/projectId=/);

    await page.getByTestId('scan-button').click();
    await page.getByTestId('scan-notice').filter({ hasText: 'Scan finished' }).waitFor({ timeout: 180_000 });

    // Code findings first (default All can bury secrets under pagination/noise).
    await kind(page, 'Code');
    for (const expected of EXPECTED.filter((e) => e.kind === 'sast')) {
      const row = page.locator('[data-testid="findings-table"] tbody td.mono', { hasText: expected.path }).first();
      try {
        await row.waitFor({ timeout: 15_000 });
      } catch {
        assert.fail(`a finding in ${expected.path} (${expected.language ?? expected.kind}); saw ${(await whereCells(page)).join(', ')}`);
      }
    }
    await shot(page, 'phase1-security');

    // Dependencies: lodash is in every advisory set; log4j-core needs the full data for Maven.
    // A library can have several advisories: each row names its own CVE and the version that fixes it.
    await kind(page, 'Dependencies');
    const lodash = page.locator('[data-testid="findings-table"] tbody tr', { hasText: 'lodash' });
    await lodash.first().waitFor();
    for (const text of await lodash.allInnerTexts()) assert.match(text, /(CVE-\d{4}-\d+|GHSA-[\w-]+) · (fixed in [\w.]+|no fixed version yet)/);
    if (fullAdvisoryData()) {
      const log4j = page.locator('[data-testid="findings-table"] tbody tr', { hasText: 'log4j-core' });
      await log4j.first().waitFor();
      assert.ok((await log4j.allInnerTexts()).some((text) => text.includes('CVE-2021-44228')), 'Log4Shell among the log4j-core advisories');
    }

    await kind(page, 'Secrets');
    const secret = page.locator('[data-testid="findings-table"] tbody tr', { hasText: 'config/application.properties' });
    try {
      await secret.first().waitFor({ timeout: 30_000 });
    } catch {
      assert.fail(`secret finding in config/application.properties; saw ${(await whereCells(page)).join(', ') || '(empty Secrets list)'}`);
    }
    // Only a masked preview ever reaches the page: the generated password is never shown whole.
    assert.doesNotMatch((await secret.allInnerTexts()).join('\n'), /e2e-[0-9a-f]{18}/);
    await shot(page, 'phase1-secrets');
  });

  test('the coverage panel says what was analysed and what was left out', async () => {
    const { page } = session;
    const panel = page.getByTestId('coverage-panel');
    await panel.waitFor();
    const languages = await panel.getByTestId('coverage-language').allInnerTexts();
    for (const language of ['Java', 'C#', 'Go', 'PHP', 'Ruby', 'Python', 'JavaScript', 'TypeScript', 'EJS', 'Razor']) {
      assert.ok(languages.some((chip) => chip.startsWith(language)), `analysed ${language}; saw ${languages.join(', ')}`);
    }
    const text = await panel.innerText();
    assert.match(text, /Not analysed yet[\s\S]*Swift/);
    assert.match(text, /Vendored or build output/);
    assert.match(text, /Some files not analysed/);
    await shot(page, 'phase1-coverage');
  });

  test('"What we check" lists every check, from the rules themselves, against OWASP and the CWE Top 25', async () => {
    const { page } = session;
    const panel = page.getByTestId('checks-panel');
    await panel.locator('summary').click();
    const total = page.getByTestId('checks-total');
    await total.waitFor();

    // The count on the page is the count the API builds from the rules.
    const catalogue = await page.evaluate(async (api) => {
      const res = await fetch(`${api}/security/rules`, { headers: { Authorization: `Bearer ${localStorage.getItem('aisec_token')}` } });
      return res.json();
    }, API);
    assert.equal(Number(await total.innerText()), catalogue.totals.codeRules);
    assert.equal(await panel.getByTestId('check-target').count(), 35, 'ten OWASP categories and twenty-five CWEs');

    const states = await panel.getByTestId('check-state').allInnerTexts();
    assert.ok(states.includes('Covered') && states.includes('Does not apply') && states.includes('Not decidable from code'), states.join(', '));
    await shot(page, 'phase1-what-we-check');
  });

  test('a finding opens with its code and the path the data took; Escape closes it', async () => {
    const { page } = session;
    await kind(page, 'Code');
    await page.locator('[data-testid="findings-table"] tbody tr', { hasText: 'cmd/server/main.go' }).first().click();
    const drawer = page.getByTestId('finding-drawer');
    await drawer.waitFor();
    assert.match(await drawer.innerText(), /exec\.Command/);
    const trace = await drawer.getByTestId('finding-trace').innerText();
    assert.match(trace, /cmd\/server\/main\.go:\d+/);
    await shot(page, 'phase1-drawer', { fullPage: false });
    await page.keyboard.press('Escape');
    await drawer.waitFor({ state: 'detached' });
  });

  test('dismissing a finding needs a reason, and the decision sticks', async () => {
    const { page } = session;
    await kind(page, 'Code');
    const row = page.locator('[data-testid="findings-table"] tbody tr', { hasText: 'web/server.js' }).first();
    await row.click();
    const drawer = page.getByTestId('finding-drawer');
    await drawer.waitFor();
    // Drawer foot is often outside the viewport; open the full finding Decision panel instead.
    const findingId = await drawer.getAttribute('data-finding-id');
    assert.ok(findingId, 'drawer exposes data-finding-id');
    await page.goto(`${WEB}/security/findings/${encodeURIComponent(findingId)}`);
    const decision = page.getByTestId('finding-decision');
    await decision.waitFor();

    await decision.getByRole('button', { name: 'Not a problem', exact: true }).click();
    await page.getByTestId('finding-decision-note').waitFor();
    assert.match(await page.getByTestId('finding-decision-note').innerText(), /Say why/i);

    await page.getByTestId('finding-decision-reason').fill('Test fixture for the end-to-end run, not shipped code.');
    await decision.getByRole('button', { name: 'Not a problem', exact: true }).click();
    await page.getByTestId('finding-decision-note').waitFor();
    assert.match(await page.getByTestId('finding-decision-note').innerText(), /not a problem/i);

    await page.goto(`${WEB}/security`);
    await kind(page, 'Code');
    // It leaves the "needs a decision" list and shows under its own status.
    await page.locator('[data-testid="findings-table"] tbody tr', { hasText: 'web/server.js' }).waitFor({ state: 'detached' });
    await page.locator('select').filter({ has: page.locator('option', { hasText: 'Needs a decision' }) }).selectOption({ label: 'Not a problem' });
    await page.locator('[data-testid="findings-table"] tbody tr', { hasText: 'web/server.js' }).waitFor();
  });

  test('Posture counts the scanner findings still waiting for a decision', async () => {
    const { page } = session;
    await page.goto(`${WEB}/`);
    const mix = page.getByTestId('security-mix');
    await mix.waitFor();
    await mix.locator('a', { hasText: /\d+ open/ }).waitFor();
    const open = Number((await mix.locator('a', { hasText: /\d+ open/ }).innerText()).match(/\d+/)[0]);
    assert.ok(open >= EXPECTED.length - 1, `at least ${EXPECTED.length - 1} still open, saw ${open}`);
    await shot(page, 'phase1-posture');
  });

  test('nothing went wrong in the page while all that happened', () => {
    assert.deepEqual(session.problems, []);
  });
});
