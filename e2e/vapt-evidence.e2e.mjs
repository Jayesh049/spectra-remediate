/**
 * An audit's findings, worked through in the browser (5 Oct 2026).
 *
 * Uploads a classic ASP.NET application shaped like an audited one (apps/api/test/fixtures/aspnetApp.ts),
 * searches with the audit tracker's own words, attaches a Burp-style screenshot (drawn here from
 * made-up values), has the API read it with OCR on its own computer, finds the issue in the code, and
 * shows that an address from another application is said to be not in this code. Fixes the issue
 * from its evidence, then every chosen severity with Fix all, and downloads both sets. Ends by freeing
 * the project's space with the name typed. No credential typed here may ever appear on a page.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, describe, test } from 'node:test';
import { OUT, WEB, launch, seededAccounts, shot, signIn } from './helpers.mjs';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const ZIP = path.join(OUT, 'aspnet-audited.zip');
const NAME = `vapt-e2e-${Date.now()}`;
const COOKIE = `fake${Math.random().toString(36).slice(2, 12)}`;

const escapeHtml = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

/** A Burp-style picture of a request and its response, drawn in the browser. */
async function burpShot(browser) {
  const page = await browser.newPage({ viewport: { width: 1400, height: 420 } });
  const pane = (title, lines) => `<section><h2>${title}</h2><pre>${lines.map((l, i) => `<div><span class="n">${i + 1}</span>${escapeHtml(l)}</div>`).join('')}</pre></section>`;
  await page.setContent(`<!doctype html><html><head><style>
    body { margin: 0; display: flex; font-family: Arial, sans-serif; background: #fff; color: #111; }
    section { flex: 1; border: 1px solid #bbb; padding: 8px 10px; } h2 { font-size: 15px; margin: 0 0 6px; }
    pre { font-family: Consolas, 'Courier New', monospace; font-size: 14px; line-height: 1.45; margin: 0; } .n { display: inline-block; width: 26px; color: #888; }
  </style></head><body>${pane('Request', ['GET / HTTP/1.1', 'Host: shop.example.test', 'User-Agent: PostmanRuntime/7.48.1', 'Accept: */*', `Cookie: session=${COOKIE}`])}${pane('Response', ['HTTP/1.1 200 OK', 'Content-Type: text/html', 'Server: Microsoft-IIS/10.0', 'X-Powered-By: ASP.NET'])}</body></html>`);
  const png = await page.screenshot({ type: 'png' });
  await page.close();
  return png;
}

describe('Remediate: an audit finding with its evidence, found in the code', () => {
  const [demo] = seededAccounts();
  let session;

  before(async () => {
    const made = spawnSync(process.execPath, ['--import', 'tsx', 'test/fixtures/writeAspnetZip.ts', ZIP], { cwd: path.join(repo, 'apps', 'api'), encoding: 'utf8' });
    assert.equal(made.status, 0, made.stderr);
    session = await launch();
    await signIn(session.page, demo);
    const { page } = session;
    await page.goto(`${WEB}/remediate`);
    await page.getByLabel('Project ZIP').setInputFiles(ZIP);
    await page.getByPlaceholder('e.g. payments-api').fill(NAME);
    await page.getByRole('button', { name: 'Analyze code' }).click();
    await page.getByTestId('vuln-search-input').waitFor({ timeout: 300_000 });
  });

  after(async () => {
    await session?.browser.close();
  });

  const search = async (page, words) => {
    await page.getByTestId('vuln-search-input').fill(words);
    await page.getByRole('button', { name: 'Search' }).click();
    await page.getByTestId('vuln-search-results').waitFor();
  };

  test('the audit tracker\'s OWASP column finds the missing error page in web.config', async () => {
    const { page } = session;
    await search(page, 'OWASP Error Handling Testing');
    const understood = await page.getByTestId('vuln-search-understood').innerText();
    assert.match(understood, /OWASP testing checklist/);
    assert.match(understood, /CWE-209/);
    assert.match(await page.getByTestId('vuln-result').first().innerText(), /No custom error page[\s\S]*Web\.config:\d+/);
    await shot(page, 'vapt-search-error-handling');
  });

  test('evidence is attached to "Server Banner Grabbing", read by OCR, and the issue is found in the code', async () => {
    const { page, browser } = session;
    await search(page, 'Server Banner Grabbing');
    await page.getByTestId('vuln-result').first().click();
    await page.getByTestId('vuln-attach-evidence').click();
    const panel = page.getByTestId('evidence-panel');
    await panel.waitFor();
    assert.equal(await page.getByTestId('evidence-title').inputValue(), 'Server Banner Grabbing');

    await page.getByTestId('evidence-description').fill('GET / answers with Server: Microsoft-IIS/10.0. It should not name the server.');
    await page.getByTestId('evidence-request').fill(`GET / HTTP/1.1\nHost: shop.example.test\nCookie: session=${COOKIE}`);
    await page.getByTestId('evidence-save').click();
    await page.getByTestId('evidence-status').waitFor();
    assert.match(await page.getByTestId('evidence-request').inputValue(), /Cookie: <redacted>/, 'the cookie was taken out before it was kept');

    await page.getByTestId('evidence-file').setInputFiles({ name: 'burp-server-banner.png', mimeType: 'image/png', buffer: await burpShot(browser) });
    await page.locator('.evidence-thumb').first().waitFor();
    await page.getByTestId('evidence-ocr').click();
    const ocr = page.getByTestId('evidence-ocr-result');
    await ocr.waitFor({ timeout: 60_000 });
    assert.match(await ocr.locator('textarea').inputValue(), /^GET \/ HTTP\/1\.1/, 'the request line was read from the picture');
    assert.match(await ocr.innerText(), /X-Powered-By: ASP\.NET/);
    await shot(page, 'vapt-evidence-ocr');

    await page.getByTestId('evidence-locate').click();
    const located = page.getByTestId('evidence-located');
    await located.waitFor();
    const where = await located.innerText();
    assert.match(where, /The Server header names the web server[\s\S]*Web\.config:\d+[\s\S]*checked against the file now/);
    assert.doesNotMatch(where, /TRACE|custom error page/, 'only the disclosure the name means is linked, not all of CWE-200');
    assert.equal(await page.getByTestId('evidence-status').innerText(), 'Found in the code');
    assert.ok(!(await page.content()).includes(COOKIE), 'the cookie appears nowhere on the page');
    await shot(page, 'vapt-evidence-located');

    // Retested as uploaded, fixing nothing. Nothing can run the application in these runs, which is
    // said, and the issue stays "found in the code".
    await page.getByTestId('evidence-retest').click();
    const retested = page.getByTestId('evidence-retest-result');
    await retested.getByText(/^Not run\./).waitFor({ timeout: 60_000 });
    assert.equal(await page.getByTestId('evidence-status').innerText(), 'Found in the code');

    // Fixed from the evidence. The application is not run in these runs (SPECTRA_HOST_RUN=off), so the
    // fix is proven by the checks and said plainly not to be retested.
    await page.getByTestId('evidence-fix').click();
    const fixed = page.getByTestId('evidence-fix-result');
    await fixed.getByTestId('evidence-fix-download').waitFor({ timeout: 120_000 });
    // Banner grabbing collects every header that names the technology, so each of them is fixed.
    const fixText = await fixed.innerText();
    for (const title of ['The Server header names the web server and its version', 'The X-Powered-By header is sent', 'The X-AspNet-Version header is sent']) {
      assert.match(fixText, new RegExp(`${title}: fixed, proven by the checks \\(not retested on a running copy\\)`), title);
    }
    assert.doesNotMatch(fixText, /custom error page|TRACE/, 'only what the issue was found to be is fixed');
    await page.getByTestId('evidence-status').filter({ hasText: /^Fixed, not retested$/ }).waitFor();
    const [download] = await Promise.all([page.waitForEvent('download'), fixed.getByTestId('evidence-fix-download').click()]);
    assert.equal(download.suggestedFilename(), 'Server_Banner_Grabbing-fix.zip');
    assert.ok(fs.statSync(await download.path()).size > 0);
    await shot(page, 'vapt-evidence-fixed');
  });

  test('the CORS row, from another application, is said to be not in this code', async () => {
    const { page } = session;
    await search(page, 'CORS');
    await page.getByTestId('vuln-report-yourself').click();
    await page.getByTestId('evidence-panel').waitFor();
    await page.getByRole('button', { name: 'Postman' }).click();
    await page.getByTestId('evidence-request').fill(`curl --location 'https://apiebegin.example.test/api/Ccms/ccms_ops' --header 'Content-Type: application/json' --data '{"accessCode":"${COOKIE}"}'`);
    await page.getByTestId('evidence-save').click();
    await page.getByTestId('evidence-status').waitFor();
    await page.getByTestId('evidence-locate').click();
    await page.getByTestId('evidence-located').waitFor();
    assert.match(await page.getByTestId('evidence-located').innerText(), /No route in this code answers \/api\/Ccms\/ccms_ops/);
    assert.equal(await page.getByTestId('evidence-status').innerText(), 'Not in this code');
    assert.ok(!(await page.content()).includes(COOKIE));
    assert.equal(await page.getByTestId('reported-issue').count(), 2, 'both reported issues are listed');
    await shot(page, 'vapt-cors-not-in-code');
  });

  test('Fix all fixes every chosen severity into one set, and leaves the report-only password with the reason', async () => {
    const { page } = session;
    const panel = page.getByTestId('fix-all');
    await panel.scrollIntoViewIfNeeded();
    for (const s of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']) assert.equal(await panel.getByRole('checkbox', { name: s }).isChecked(), true, s);
    assert.equal(await panel.getByRole('checkbox', { name: 'INFO' }).isChecked(), false);
    await page.getByTestId('fix-all-button').click();
    assert.match(await page.getByTestId('fix-all-confirm').innerText(), /Your uploaded files stay as they were/);
    await page.getByTestId('fix-all-start').click();

    const result = page.getByTestId('fix-all-result');
    await result.waitFor({ timeout: 180_000 });
    assert.match(await result.locator('.fixall-counts').innerText(), /[1-9]\d* fixed, not retested/);
    assert.ok((await page.getByTestId('fix-all-item-fixed_not_retested').count()) >= 7, 'each missing protection is fixed');
    await result.getByText(/^Not fixed automatically \(\d+\)$/).click();
    assert.match(await result.innerText(), /Report only, as chosen/);
    assert.ok(!(await page.content()).includes(COOKIE));

    const [download] = await Promise.all([page.waitForEvent('download'), page.getByTestId('fix-all-download').click()]);
    assert.match(download.suggestedFilename(), /security-fixes\.zip$/);
    assert.ok(fs.statSync(await download.path()).size > 0);
    await shot(page, 'vapt-fix-all');
  });

  test('freeing the project space asks for the name, says what goes, and keeps the findings', async () => {
    const { page } = session;
    // Drop the active session first: cleanup lives on AnalyzePanel, which is hidden while a session is open.
    await page.goto(`${WEB}/remediate`);
    const another = page.getByRole('button', { name: 'Analyze another codebase' });
    if (await another.isVisible().catch(() => false)) {
      await another.click();
    } else {
      await page.evaluate(() => {
        for (const k of Object.keys(localStorage)) {
          if (k.includes('remediate.session')) localStorage.removeItem(k);
        }
        history.replaceState(null, '', '/remediate');
      });
      await page.goto(`${WEB}/remediate`);
    }
    await page.getByRole('button', { name: 'Existing project' }).or(page.getByRole('button', { name: 'Analyze another codebase' })).waitFor({ timeout: 60_000 });
    if (await page.getByRole('button', { name: 'Analyze another codebase' }).isVisible().catch(() => false)) {
      await page.getByRole('button', { name: 'Analyze another codebase' }).click();
    }
    await page.getByRole('button', { name: 'Existing project' }).waitFor({ timeout: 60_000 });
    await page.getByRole('button', { name: 'Existing project' }).click();
    const cleanBtn = page.getByRole('button', { name: `Clean up ${NAME}` });
    await cleanBtn.waitFor({ timeout: 60_000 });
    // Open can race a projects refresh remount; only click when closed (aria-expanded=false).
    const panel = page.getByTestId('cleanup-panel');
    for (let attempt = 0; attempt < 5; attempt++) {
      if (await panel.isVisible().catch(() => false)) break;
      if ((await cleanBtn.getAttribute('aria-expanded')) !== 'true') {
        await cleanBtn.click();
      }
      try {
        await panel.waitFor({ state: 'visible', timeout: 5_000 });
        break;
      } catch {
        if (attempt === 4) throw new Error(`cleanup-panel never opened for ${NAME}`);
      }
    }
    // Summary fetch is async; "Counting…" appears first, then On disk.
    await panel.getByText(/On disk:/).waitFor({ timeout: 60_000 });
    assert.match(await panel.innerText(), /evidence file/);
    await panel.getByRole('button', { name: 'Free space…' }).click();
    const confirm = panel.getByRole('button', { name: 'Free the space' });
    assert.equal(await confirm.isDisabled(), true, 'nothing happens before the name is typed');
    await panel.getByLabel('Project name to confirm').fill(NAME.toUpperCase());
    assert.equal(await confirm.isDisabled(), true, 'the wrong case is not the name');
    await panel.getByLabel('Project name to confirm').fill(NAME);
    await confirm.click();
    await page.getByText(/^Freed .* kept\.$/).waitFor();
    await shot(page, 'project-cleanup-freed');
  });
});
