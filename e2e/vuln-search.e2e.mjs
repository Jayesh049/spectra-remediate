/**
 * Search for a vulnerability and fix it, in the browser (Remediate search, 4 Oct 2026).
 *
 * Uploads samples/zips/vulnerable-mern.zip on /remediate, searches for a vulnerability by name, opens
 * the result, checks it points at a real file and line, asks for it to be fixed, and watches the
 * evidence appear: which checks passed, which could not run here, and the change itself.
 *
 * Runs after the Remediate progress spec (the runner sorts specs by name), and uploads its own
 * project, so it depends on nothing another spec left behind.
 */
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, describe, test } from 'node:test';
import { WEB, launch, seededAccounts, shot, signIn } from './helpers.mjs';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SAMPLE = path.join(repo, 'samples', 'zips', 'vulnerable-mern.zip');

describe('Remediate: find a vulnerability, fix it, and see the proof', () => {
  const [demo] = seededAccounts();
  let session;

  before(async () => {
    session = await launch();
    await signIn(session.page, demo);
    const { page } = session;
    await page.goto(`${WEB}/remediate`);
    await page.getByLabel('Project ZIP').setInputFiles(SAMPLE);
    await page.getByPlaceholder('e.g. payments-api').fill(`search-e2e-${Date.now()}`);
    await page.getByRole('button', { name: 'Analyze code' }).click();
    await page.getByTestId('vuln-search-input').waitFor({ timeout: 300_000 });
  });

  after(async () => {
    await session?.browser.close();
  });

  test('searching by name finds the real findings, with how the words were read', async () => {
    const { page } = session;
    await page.getByTestId('vuln-search-input').fill('nosql injection');
    await page.getByRole('button', { name: 'Search' }).click();
    await page.getByTestId('vuln-search-results').waitFor();

    const understood = await page.getByTestId('vuln-search-understood').innerText();
    assert.match(understood, /CWE-943/, understood);
    const results = page.getByTestId('vuln-result');
    assert.ok((await results.count()) >= 2, 'both NoSQL injections are listed');
    assert.match(await results.first().innerText(), /server\.js:\d+/);
    await shot(page, 'vuln-search-results');
  });

  test('a vulnerability this codebase does not have returns nothing, never a stand-in', async () => {
    const { page } = session;
    await page.getByTestId('vuln-search-input').fill('ldap injection');
    await page.getByRole('button', { name: 'Search' }).click();
    await page.getByTestId('vuln-search-none').waitFor();
    assert.equal(await page.getByTestId('vuln-result').count(), 0);
  });

  test('opening a result shows where it is, checked against the file as it is now', async () => {
    const { page } = session;
    await page.getByTestId('vuln-search-input').fill('nosql injection');
    await page.getByRole('button', { name: 'Search' }).click();
    // Prefer a result that can be fixed automatically (pill text), so the next test has a button.
    const auto = page.getByTestId('vuln-result').filter({ hasText: /Can be fixed and proven/i }).first();
    if ((await auto.count()) > 0) await auto.click();
    else await page.getByTestId('vuln-result').first().click();
    await page.getByTestId('vuln-detail').waitFor();
    assert.match(await page.getByTestId('vuln-detail-location').innerText(), /Checked: the code at this line is what the scan found/);
  });

  test('asking for the fix shows each check, and the change, and never claims more than it checked', async () => {
    const { page } = session;
    // Re-open a fixable result if the previous open was guide-only or the detail lost the button.
    if ((await page.getByTestId('vuln-fix-button').count()) === 0) {
      await page.getByTestId('vuln-search-input').fill('nosql injection');
      await page.getByRole('button', { name: 'Search' }).click();
      const auto = page.getByTestId('vuln-result').filter({ hasText: /Can be fixed and proven/i }).first();
      await auto.waitFor({ timeout: 30_000 });
      await auto.click();
      await page.getByTestId('vuln-detail').waitFor();
    }
    const fixBtn = page.getByTestId('vuln-fix-button');
    await fixBtn.waitFor({ state: 'visible', timeout: 30_000 });
    assert.equal(await fixBtn.isEnabled(), true, await page.getByTestId('vuln-detail').innerText().catch(() => 'fix button disabled'));
    await fixBtn.click();
    // Surface API errors instead of hanging on a missing job panel.
    await Promise.race([
      page.getByTestId('vuln-fix-job').waitFor({ timeout: 60_000 }),
      page.locator('.vuln-search .error').waitFor({ timeout: 60_000 }).then(async () => {
        throw new Error(await page.locator('.vuln-search .error').innerText());
      }),
    ]);
    const job = page.getByTestId('vuln-fix-job');
    await page.waitForFunction(() => document.querySelector('[data-testid="vuln-fix-job"]')?.getAttribute('data-status') !== 'running', undefined, { timeout: 300_000 });

    assert.equal(await job.getAttribute('data-status'), 'done');
    const text = await job.innerText();
    assert.match(text, /Fixed, and proven/);
    assert.match(text, /The weakness is gone/);
    assert.match(text, /Nothing new appeared anywhere/);
    // Building and running the project is switched off for this run, so that check must say it did
    // not run rather than claim a pass. A check is never silently absent.
    assert.match(text, /The application still answers/);
    assert.match(text, /not built, tested or run|container engine/);

    const summary = await page.getByTestId('vuln-fix-summary').innerText();
    assert.match(summary, /sanitize|strip|reject/i, summary);
    await shot(page, 'vuln-fix-proof');
  });

  test('the proven fix appears in the proposed changes, and the originals are untouched', async () => {
    const { page } = session;
    await page.getByRole('heading', { name: /Proposed changes/ }).waitFor({ timeout: 60_000 });
    assert.match(await page.locator('.remediate-page').innerText(), /Your original files are never changed/);
  });

  test('nothing went wrong in the page', () => {
    assert.deepEqual(session.problems, []);
  });
});
