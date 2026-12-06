/**
 * Phase 2, slice A in the browser: the Security list in priority order, the bucket filter, a
 * finding's Priority in the drawer and on its own page, and the project's criticality.
 *
 * It reads the project the Phase 1 spec uploaded and scanned (mixed-stack-...), so it runs after it;
 * the runner sorts the specs by name. The exploit feeds are the fixtures run.mjs imported into the
 * e2e database: their only real KEV entry is Log4Shell, which the scan reports only when this machine
 * has the full advisory snapshot, the same condition the Phase 1 spec uses.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { API, WEB, launch, seededAccounts, shot, signIn } from './helpers.mjs';

const RANK = { act: 3, attend: 2, track_star: 1, track: 0 };

function fullAdvisoryData() {
  const base = process.env.LOCALAPPDATA ?? path.join(os.homedir(), '.local', 'share');
  return fs.existsSync(path.join(base, 'spectra', 'osv', 'osv-snapshot.json'));
}

describe('Phase 2: the few findings worth fixing first, and why', () => {
  const [demo] = seededAccounts();
  let session;

  /** The bucket of every row, top to bottom. */
  const buckets = (page) => page.locator('[data-testid="findings-table"] tbody [data-testid="bucket-pill"]').evaluateAll((pills) => pills.map((p) => p.getAttribute('data-bucket')));

  async function openProject(page) {
    await page.goto(`${WEB}/security`);
    const select = page.getByTestId('project-select');
    await select.locator('option', { hasText: 'mixed-stack-' }).first().waitFor({ state: 'attached' });
    const value = await select.locator('option', { hasText: 'mixed-stack-' }).first().getAttribute('value');
    await select.selectOption(value);
    await page.waitForURL(/projectId=/);
    await page.locator('[data-testid="findings-table"] tbody [data-testid="bucket-pill"]').first().waitFor({ timeout: 60_000 });
  }

  before(async () => {
    session = await launch();
    await signIn(session.page, demo);
  });

  after(async () => {
    await session?.browser.close();
  });

  test('every finding has a priority, and the list reads from most to least urgent', async () => {
    const { page } = session;
    await openProject(page);
    const rows = await page.locator('[data-testid="findings-table"] tbody tr').count();
    const order = await buckets(page);
    assert.equal(order.length, rows, 'one priority per row');
    for (let i = 1; i < order.length; i++) assert.ok(RANK[order[i - 1]] >= RANK[order[i]], `row ${i + 1} (${order[i]}) is not above row ${i} (${order[i - 1]})`);
    assert.ok((await page.getByTestId('risk-reasons').count()) > 0, 'reasons are shown under the titles');
    await shot(page, 'phase2-security');
  });

  test('the priority filter narrows the list to one bucket', async () => {
    const { page } = session;
    const before = await buckets(page);
    const target = before[0];
    await page.getByTestId('bucket-filter').locator(`button[data-bucket="${target}"]`).click();
    await page.waitForFunction(
      (bucket) => {
        const pills = [...document.querySelectorAll('[data-testid="findings-table"] tbody [data-testid="bucket-pill"]')];
        return pills.length > 0 && pills.every((p) => p.getAttribute('data-bucket') === bucket);
      },
      target,
      { timeout: 30_000 }
    );
    const after = await buckets(page);
    assert.ok(after.length <= before.length);
    assert.ok(after.every((b) => b === target));
    await page.getByTestId('bucket-filter').locator(`button[data-bucket="${target}"]`).click();
    await page.waitForFunction((n) => document.querySelectorAll('[data-testid="findings-table"] tbody [data-testid="bucket-pill"]').length === n, before.length, { timeout: 30_000 });
  });

  test('Log4Shell is Act, because it is on the CISA KEV list', { skip: !fullAdvisoryData() && 'needs the full advisory snapshot (npm run osv:refresh)' }, async () => {
    const { page } = session;
    const row = page.locator('[data-testid="findings-table"] tbody tr', { hasText: 'log4j-core' }).first();
    await row.waitFor();
    assert.equal(await row.getByTestId('bucket-pill').getAttribute('data-bucket'), 'act');
    assert.match(await row.getByTestId('risk-reasons').innerText(), /known exploited \(KEV\)/);
  });

  test('a finding shows its priority in the drawer and the whole story on its page', async () => {
    const { page } = session;
    await page.locator('[data-testid="findings-table"] tbody tr').first().click();
    const drawer = page.getByTestId('finding-drawer');
    await drawer.getByTestId('finding-priority').waitFor();
    await shot(page, 'phase2-drawer', { fullPage: false });

    await drawer.getByTestId('open-finding').click();
    await page.getByTestId('finding-page').waitFor();
    await page.getByTestId('risk-detail').waitFor({ timeout: 30_000 });
    assert.ok((await page.getByTestId('finding-bucket').count()) === 1, 'the bucket is in the header');
    assert.ok((await page.getByTestId('risk-history').locator('tbody tr').count()) >= 1, 'the first assessment is in the history');
    await shot(page, 'phase2-finding-priority');
  });

  test('crown-jewel criticality re-scores the project without moving any bucket', async () => {
    const { page } = session;
    await openProject(page);
    const projectId = new URL(page.url()).searchParams.get('projectId');
    assert.ok(projectId);

    const riskSnapshot = async () =>
      page.evaluate(async ({ api, pid }) => {
        const token = localStorage.getItem('aisec_token');
        const res = await fetch(`${api}/security/findings?projectId=${pid}&sort=risk`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        const body = await res.json();
        return (body.findings ?? [])
          .map((f) => ({ bucket: f.riskV2?.bucket ?? null, score: f.riskV2?.score ?? null }))
          .filter((f) => f.bucket);
      }, { api: API, pid: projectId });

    const before = await riskSnapshot();
    assert.ok(before.length > 0, 'expected scored findings before criticality change');
    const beforeBuckets = before.map((f) => f.bucket).sort();
    const beforeScores = before.map((f) => f.score);

    await page.getByTestId('criticality-select').selectOption('3');
    await page.getByTestId('criticality-notice').waitFor();
    assert.match(await page.getByTestId('criticality-notice').innerText(), /Crown jewel: \d+ findings? re-scored/);

    // API is the source of truth for the bucket invariant (UI refetch can briefly under-count pills).
    await page.waitForFunction(
      async ({ api, pid, beforeScores: prev }) => {
        const token = localStorage.getItem('aisec_token');
        const res = await fetch(`${api}/security/findings?projectId=${pid}&sort=risk`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        const body = await res.json();
        const scores = (body.findings ?? []).map((f) => f.riskV2?.score).filter((s) => s != null);
        if (scores.length !== prev.length) return false;
        return scores.some((s, i) => s !== prev[i]) || prev.every((s) => s >= 100);
      },
      { api: API, pid: projectId, beforeScores },
      { timeout: 60_000 },
    );

    const after = await riskSnapshot();
    assert.deepEqual(
      after.map((f) => f.bucket).sort(),
      beforeBuckets,
      'criticality scales scores but must not move any bucket',
    );
    const sum = (rows) => rows.reduce((s, f) => s + (f.score ?? 0), 0);
    assert.ok(
      sum(after) > sum(before) || before.every((f) => (f.score ?? 0) >= 100),
      'crown-jewel criticality should raise total priority score',
    );

    // Console still shows the notice and a priority list after reload.
    await page.getByTestId('findings-table').locator('tbody [data-testid="bucket-pill"]').first().waitFor({ timeout: 30_000 });

    // Back to normal, so the next run starts from the same place.
    await page.getByTestId('criticality-select').selectOption('2');
    await page.getByTestId('criticality-notice').filter({ hasText: 'Normal' }).waitFor();
  });

  test('nothing went wrong in the page', () => {
    assert.deepEqual(session.problems, []);
  });
});
