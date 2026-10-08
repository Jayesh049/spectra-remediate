/**
 * The API client in the browser (7 October 2026): send a request to the API itself, read the answer
 * with its timing and size, save it in a new collection, import the sample Postman collection, find
 * the send in history and in Live, and see a host nobody authorised refused before anything is sent.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, describe, test } from 'node:test';
import { API, WEB, launch, seededAccounts, shot, signIn } from './helpers.mjs';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DEMO = fs.readFileSync(path.join(repo, 'samples', 'newman', 'demo.postman_collection.json'), 'utf8');

describe('API client: build, send, read, keep, import, and find it again', () => {
  const [demo] = seededAccounts();
  const collectionName = `smoke-${Date.now().toString(36)}`;
  let session;

  before(async () => {
    session = await launch();
    await signIn(session.page, demo);
  });

  after(async () => {
    await session?.browser.close();
  });

  test('the page opens from the rail and asks for a project', async () => {
    const { page } = session;
    await page.locator('.nav a', { hasText: 'API client' }).click();
    await page.waitForURL(`${WEB}/api-client`);
    await page.getByRole('heading', { name: 'API client' }).waitFor();
    const select = page.getByTestId('apic-project');
    await select.locator('option', { hasText: demo.project }).waitFor({ state: 'attached' });
    await select.selectOption({ label: demo.project });
    await page.waitForURL(/projectId=/);
    await page.getByTestId('apic-url').waitFor();
  });

  test('a GET to the API answers 200 with the body, time and size', async () => {
    const { page } = session;
    await page.getByTestId('apic-method').selectOption('GET');
    await page.getByTestId('apic-url').fill(`${API}/health`);
    await page.getByTestId('apic-send').click();
    const status = page.getByTestId('apic-response-status');
    await status.waitFor({ timeout: 30_000 });
    assert.match(await status.innerText(), /^200/);
    assert.match(await page.getByTestId('apic-response-body').innerText(), /"ok":\s*true/);
    assert.match(await page.getByTestId('apic-response-time').innerText(), /\d+ ms|\d+\.\d+ s/);
    assert.match(await page.getByTestId('apic-response-size').innerText(), /\d+(\.\d+)? (B|KB)/);
    await page.getByTestId('apic-response-tab-headers').click();
    assert.ok((await page.getByTestId('apic-response-headers').locator('tbody tr').count()) > 0, 'response headers are listed');
    await shot(page, 'api-client-send');
  });

  test('the request is kept in a new collection', async () => {
    const { page } = session;
    await page.getByTestId('apic-new-collection').click();
    await page.getByTestId('apic-new-collection-name').fill(collectionName);
    await page.getByTestId('apic-new-collection-create').click();
    const select = page.getByTestId('apic-collection-select');
    await select.locator('option', { hasText: collectionName }).waitFor({ state: 'attached' });
    assert.ok((await select.inputValue()).length > 0, 'the new collection is selected');

    await page.getByTestId('apic-save').click();
    await page.getByTestId('apic-save-form').waitFor();
    await page.getByTestId('apic-save-name').fill('Health');
    await page.getByTestId('apic-save-confirm').click();
    const saved = page.getByTestId('apic-tree-request').filter({ hasText: 'Health' }).first();
    await saved.waitFor();
    assert.equal(await saved.getAttribute('aria-current'), 'true', 'the saved request is the one in the editor');
    assert.equal(await page.getByTestId('apic-save').innerText(), 'Save');
  });

  test('the sample Postman collection imports with its three requests', async () => {
    const { page } = session;
    await page.getByTestId('apic-import-open').click();
    await page.getByTestId('apic-import-text').fill(DEMO);
    await page.getByTestId('apic-import-run').click();
    const summary = page.getByTestId('apic-import-summary');
    await summary.waitFor();
    assert.match(await summary.innerText(), /Imported 3 requests into “AISecurity demo API smoke”/);
    await shot(page, 'api-client-import', { fullPage: false });
    await page.getByRole('button', { name: 'Done' }).click();
    await page.getByTestId('apic-tree-request').filter({ hasText: 'List users (safe)' }).first().waitFor();
    assert.equal(await page.getByTestId('apic-tree-request').count(), 3);
  });

  test('history lists the send, and a host nobody authorised is refused before anything is sent', async () => {
    const { page } = session;
    await page.getByTestId('apic-history-open').click();
    const items = page.getByTestId('apic-history-item');
    await items.first().waitFor();
    assert.match(await items.first().innerText(), /GET[\s\S]*\/health[\s\S]*200/);
    await shot(page, 'api-client-history', { fullPage: false });
    await page.getByRole('button', { name: 'Close' }).click();

    await page.getByTestId('apic-new-request').click();
    await page.getByTestId('apic-url').fill('https://example.com/');
    await page.getByTestId('apic-send').click();
    const refused = page.getByTestId('apic-refused');
    await refused.waitFor({ timeout: 30_000 });
    assert.match(await refused.innerText(), /Not sent[\s\S]*example\.com/);
    assert.equal(await page.getByTestId('apic-response-status').count(), 0, 'no status: nothing was sent');

    await page.getByTestId('apic-history-open').click();
    await items.first().waitFor();
    assert.match(await items.first().innerText(), /example\.com[\s\S]*refused/);
    await page.getByRole('button', { name: 'Close' }).click();
  });

  test('an owner sees the form to authorise a host', async () => {
    const { page } = session;
    await page.getByTestId('apic-target-host').waitFor();
    assert.ok(await page.getByTestId('apic-target-confirm').isVisible());
    assert.match(await page.getByTestId('apic-targets').innerText(), /localhost/);
  });

  test('the Run the upload panel says why a copy cannot start here', async () => {
    const { page } = session;
    // The seeded project has no uploaded files on the e2e server, and both runners are off for these runs.
    const panel = page.getByTestId('apic-app-run');
    await page.getByTestId('apic-app-run-cannot').waitFor({ timeout: 15_000 });
    assert.equal(await panel.getAttribute('data-status'), 'cannot');
    assert.match(await panel.innerText(), /cannot be started here/);
    assert.equal(await page.getByTestId('apic-app-run-start').count(), 0, 'no Start button when it cannot run');
  });

  test('Live shows the send as the engine saw it', async () => {
    const { page } = session;
    const url = new URL(page.url());
    const projectId = url.searchParams.get('projectId');
    await page.goto(`${WEB}/live?projectId=${encodeURIComponent(projectId)}`);
    await page.locator('.feed-item', { hasText: 'GET /health' }).first().waitFor({ timeout: 30_000 });
    await shot(page, 'api-client-live');
  });
});
