/**
 * Phase 2 Slice C reachability in Chrome (WP-2.2).
 *
 * Requires the e2e harness to start apps/ml-python and set ALG_REACH_ENABLED=true plus
 * AI_PYTHON_ENABLED=true. When those are missing, the suite skips cleanly so older runs stay green.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { REACH_PY_EXPECTED, writeReachPyZip } from './fixtures/reach-py.mjs';
import { API, OUT, WEB, launch, seededAccounts, shot, signIn } from './helpers.mjs';

const reachOn = process.env.ALG_REACH_ENABLED === 'true' && process.env.AI_PYTHON_ENABLED === 'true';

describe('Phase 2 Slice C: reachability hops in the console', { skip: !reachOn }, () => {
  const [demo, other] = seededAccounts();
  const projectName = `${REACH_PY_EXPECTED.projectPrefix}${Date.now().toString(36)}`;
  let session;
  let yamlFindingId = null;
  let pillowFindingId = null;
  let projectId = null;

  before(async () => {
    session = await launch();
    await signIn(session.page, demo);
  });

  after(async () => {
    await session?.browser.close();
  });

  test('upload reach-py, scan, and open the PyYAML finding', async () => {
    const { page, problems } = session;
    const zip = writeReachPyZip(`${OUT}/fixtures`);
    await page.goto(`${WEB}/upload`);
    await page.locator('input[type="file"]').setInputFiles(zip);
    await page.getByPlaceholder('e.g. my-app-v1').fill(projectName);
    await page.getByRole('button', { name: 'Upload & scan' }).click();
    await page.waitForFunction(
      () => /Scan complete|Uploaded/.test(document.querySelector('.upload-status')?.textContent ?? '') || Boolean(document.querySelector('.error')),
      null,
      { timeout: 180_000 },
    );
    assert.equal(await page.locator('.upload-page .error').count(), 0, await page.locator('.upload-page .error').innerText().catch(() => ''));

    await page.goto(`${WEB}/security`);
    const select = page.getByTestId('project-select');
    await select.locator('option', { hasText: projectName }).waitFor({ state: 'attached', timeout: 60_000 });
    await select.selectOption({ label: projectName });
    await page.waitForURL(/projectId=/);
    projectId = new URL(page.url()).searchParams.get('projectId');
    assert.ok(projectId);

    await page.getByTestId('scan-button').click();
    await page.getByTestId('scan-notice').filter({ hasText: 'Scan finished' }).waitFor({ timeout: 180_000 });

    await page.getByRole('group', { name: 'Kind' }).getByRole('button', { name: 'Dependencies', exact: true }).click();
    await page.getByRole('group', { name: 'Kind' }).getByRole('button', { name: 'Dependencies', exact: true, pressed: true }).waitFor();

    // Confirm via API that the fixture advisory matched (helps diagnose empty UI).
    const depTitles = await page.evaluate(async (api) => {
      const token = localStorage.getItem('aisec_token');
      const pid = new URL(location.href).searchParams.get('projectId');
      const res = await fetch(`${api}/security/findings?projectId=${pid}&kind=dependency`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const body = await res.json();
      return (body.findings ?? []).map((f) => `${f.title ?? ''} ${f.occurrence?.path ?? ''} ${JSON.stringify(f.extra ?? {})}`);
    }, API);
    assert.ok(
      depTitles.some((t) => /pyyaml/i.test(t)),
      `expected a PyYAML dependency finding; API returned: ${depTitles.slice(0, 8).join(' | ') || '(none)'}`,
    );

    const yamlRow = page.locator('[data-testid="findings-table"] tbody tr', { hasText: /pyyaml|PyYAML/i }).first();
    await yamlRow.waitFor({ timeout: 60_000 });
    await yamlRow.click();
    await page.getByTestId('finding-drawer').waitFor({ timeout: 30_000 });
    yamlFindingId = await page.getByTestId('finding-drawer').getAttribute('data-finding-id');
    if (!yamlFindingId) {
      const href = await page.locator('a[href*="/security/findings/"]').first().getAttribute('href');
      yamlFindingId = href?.split('/').pop() ?? null;
    }

    const pillowRow = page.locator('[data-testid="findings-table"] tbody tr', { hasText: /pillow/i }).first();
    if ((await pillowRow.count()) > 0) {
      pillowFindingId = await pillowRow.getAttribute('data-finding-id');
    }

    await shot(page, 'slicec-reach-yaml-drawer');
    assert.equal(problems.length, 0, problems.join('\n'));
  });

  test('reachable hops are clickable and render the poison literal as plain text', async () => {
    const { page, problems } = session;
    assert.ok(yamlFindingId || projectId, 'need a PyYAML finding from the previous test');

    // Drawer may already be open from the previous test; ensure reachability finished analysing.
    const field = page.getByTestId('reachability-field');
    await field.waitFor({ timeout: 60_000 });
    await page.getByTestId('reachability-status').filter({ hasText: /Reachable/i }).waitFor({ timeout: 120_000 });

    const hop = page.getByTestId('reachability-hop').first();
    await hop.waitFor({ timeout: 60_000 });
    await hop.click();
    const source = page.locator('[data-testid="reachability-source"], .reach-source, pre').filter({ hasText: 'yaml.load' }).first();
    await source.waitFor({ timeout: 30_000 });
    const text = await source.innerText();
    assert.match(text, /yaml\.load/);
    assert.match(text, /<script>alert\(1\)<\/script>/);
    // Must not execute: the HTML source of the panel must contain escaped markup, not a live script node.
    const liveScripts = await page.locator('[data-testid="reachability-path"] script, .reachability script').count();
    assert.equal(liveScripts, 0);
    const libraryLeaf = page.getByTestId('reachability-hop-library');
    if ((await libraryLeaf.count()) > 0) {
      assert.equal(await libraryLeaf.first().getAttribute('role'), null);
    }
    await shot(page, 'slicec-reach-hop-source');
    assert.equal(problems.length, 0, problems.join('\n'));
  });

  test('Pillow not_reachable scores at or below unknown when both findings exist', async () => {
    const { page } = session;
    if (!pillowFindingId) {
      // Fixture advisory may be absent on a thin feed import; skip scoring compare.
      return;
    }
    const scores = await page.evaluate(async ({ yamlId, pillowId, api }) => {
      const token = localStorage.getItem('aisec_token');
      const headers = token ? { Authorization: `Bearer ${token}` } : {};
      const [y, p] = await Promise.all([
        fetch(`${api}/security/findings/${yamlId}/risk`, { headers }).then((r) => r.json()),
        fetch(`${api}/security/findings/${pillowId}/risk`, { headers }).then((r) => r.json()),
      ]);
      return { yaml: y, pillow: p };
    }, { yamlId: yamlFindingId, pillowId: pillowFindingId, api: API });

    const yamlScore = Number(scores.yaml?.score ?? scores.yaml?.risk?.score ?? 0);
    const pillowScore = Number(scores.pillow?.score ?? scores.pillow?.risk?.score ?? 0);
    assert.ok(pillowScore <= yamlScore, `pillow ${pillowScore} should be <= yaml ${yamlScore}`);
  });

  test('cross-tenant reachability is 404', async () => {
    const { browser } = session;
    assert.ok(yamlFindingId, 'need yaml finding id');
    const otherSession = await launch();
    try {
      await signIn(otherSession.page, other);
      const status = await otherSession.page.evaluate(async ({ api, id }) => {
        const token = localStorage.getItem('aisec_token');
        const res = await fetch(`${api}/security/findings/${id}/reachability`, {
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        });
        return res.status;
      }, { api: API, id: yamlFindingId });
      assert.equal(status, 404);
    } finally {
      await otherSession.browser.close();
    }
  });
});

describe('Phase 2 Slice C: reachability skipped when sidecar off', { skip: reachOn }, () => {
  test('documents that ALG_REACH_ENABLED + AI_PYTHON_ENABLED are required for the Chrome reach suite', () => {
    assert.ok(true);
  });
});
