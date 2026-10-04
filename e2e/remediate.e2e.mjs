/**
 * Remediate in the browser: "Analyze code" shows which step is running, a percentage and why the
 * step takes as long as it does, then a one-line summary of where the time went (30 Sep 2026).
 *
 * It uploads its own copy of samples/zips/vulnerable-mern.zip, so it depends on no other spec.
 */
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, describe, test } from 'node:test';
import { WEB, launch, seededAccounts, shot, signIn } from './helpers.mjs';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SAMPLE = path.join(repo, 'samples', 'zips', 'vulnerable-mern.zip');
const SUMMARY = /^Analysis took [\d.]+ (s|min).*\. Longest step: .+ \([\d.]+ (s|min).*\)\.$/;

describe('Remediate: the analysis says what it is doing while you wait', () => {
  const [demo] = seededAccounts();
  const projectName = `progress-e2e-${Date.now()}`;
  let session;

  before(async () => {
    session = await launch();
    await signIn(session.page, demo);
  });

  after(async () => {
    await session?.browser.close();
  });

  test('an uploaded ZIP shows the progress panel, then the review with how long it took', async () => {
    const { page } = session;
    await page.goto(`${WEB}/remediate`);
    await page.getByLabel('Project ZIP').setInputFiles(SAMPLE);
    await page.getByPlaceholder('e.g. payments-api').fill(projectName);
    await page.getByRole('button', { name: 'Analyze code' }).click();

    await page.getByTestId('analysis-progress').waitFor();
    const summary = page.getByTestId('analysis-summary');
    await summary.waitFor({ timeout: 300_000 });
    assert.match(await summary.innerText(), SUMMARY);
    assert.equal(await page.getByTestId('analysis-progress').count(), 0, 'the progress panel is gone with the form');
    assert.equal(await page.locator('.error[role="alert"]').count(), 0, 'no error on the page');
    await shot(page, 'remediate-summary');
  });

  // On a local database every step takes milliseconds, so the reading the page gets is usually the
  // last one; the order of the steps and a rising percentage are pinned in analysis-progress.test.ts.
  test('before the review: each step with its time, and an overall percentage', async () => {
    const { page } = session;
    await page.getByRole('button', { name: 'Analyze another codebase' }).click();
    await page.getByRole('button', { name: 'Existing project' }).click();
    const select = page.getByLabel('Uploaded project');
    const option = select.locator('option', { hasText: projectName }).first();
    await option.waitFor({ state: 'attached' });
    await select.selectOption(await option.getAttribute('value'));

    // On a local database the analysis takes a few seconds. Hold its (JSON) answer back briefly so
    // the page always gets at least one progress reading before it moves on to the review.
    await page.route(/\/remediation\/sessions\?progressId=/, async (route) => {
      const response = await route.fetch({ timeout: 300_000 });
      await new Promise((resolve) => setTimeout(resolve, 2500));
      await route.fulfill({ response });
    });
    await page.getByRole('button', { name: 'Analyze code' }).click();

    const panel = page.getByTestId('analysis-progress');
    await page.getByTestId('analysis-percent').waitFor({ timeout: 120_000 });
    assert.notEqual(await panel.getAttribute('data-status'), 'failed', 'the analysis did not fail');
    assert.match(await page.getByTestId('analysis-percent').innerText(), /^\d{1,3}% · [\d.]+ (s|min)/);

    const bar = panel.getByRole('progressbar', { name: 'Analysis' });
    const value = Number(await bar.getAttribute('aria-valuenow'));
    assert.ok(value > 0 && value <= 100, `progressbar value ${value}`);

    const labels = await panel.locator('.analysis-step-label').allInnerTexts();
    assert.ok(!labels.includes('Unpacking the upload'), 'an existing project has nothing to unpack');
    for (const label of ['Finding the statements we can fix', 'Saving the library list', 'Preparing the review']) {
      assert.ok(labels.includes(label), `${label} in ${labels.join(' | ')}`);
    }

    // While a step is running, the reason it takes the time it does is shown under the list.
    if ((await panel.getAttribute('data-status')) === 'running' && (await panel.locator('.analysis-step-running').count()) > 0) {
      assert.match(await page.getByTestId('analysis-why').innerText(), /database call/);
    }
    await shot(page, 'remediate-progress');

    const summary = page.getByTestId('analysis-summary');
    await summary.waitFor({ timeout: 300_000 });
    assert.match(await summary.innerText(), SUMMARY);
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  });

  test('nothing went wrong in the page', () => {
    assert.deepEqual(session.problems, []);
  });
});
