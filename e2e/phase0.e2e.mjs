/**
 * Phase 0 in the browser: signing in, the console frame, and staying inside your own workspace.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { WEB, launch, seededAccounts, shot, signIn } from './helpers.mjs';

describe('Phase 0: signing in and staying in your own workspace', () => {
  const [demo, acme] = seededAccounts();
  let session;

  before(async () => {
    session = await launch();
  });

  after(async () => {
    await session?.browser.close();
  });

  test('a page opened without signing in goes to the sign-in page', async () => {
    const { page } = session;
    await page.goto(`${WEB}/security`);
    await page.waitForURL(`${WEB}/login`);
    assert.ok(await page.getByRole('button', { name: 'Enter console' }).isVisible());
  });

  test('a wrong password is refused, with a message, and no session starts', async () => {
    const { page } = session;
    await page.goto(`${WEB}/login`);
    await page.locator('input[type="email"]').fill(demo.email);
    await page.locator('input[type="password"]').fill(`${demo.password}-wrong`);
    await page.getByRole('button', { name: 'Enter console' }).click();
    await page.locator('.error').waitFor();
    assert.equal(page.url(), `${WEB}/login`);
    assert.equal(await page.evaluate(() => localStorage.getItem('aisec_token')), null);
  });

  test('signing in lands on Posture, inside the frame, with the workspace named', async () => {
    const { page } = session;
    await signIn(page, demo);
    await page.getByRole('heading', { name: 'Posture Command' }).waitFor();
    for (const group of ['Overview', 'Detect', 'Fix', 'Connect', 'Govern']) {
      assert.ok(await page.locator('.nav-group', { hasText: group }).isVisible(), `rail group ${group}`);
    }
    assert.equal(await page.locator('.nav a[aria-current="page"] > span').first().innerText(), 'Posture');
    await page.locator('.rail-tenant', { hasText: demo.tenant }).waitFor();
    assert.match(await page.locator('.app-footer').innerText(), /All rights reserved/);
    await shot(page, 'phase0-posture');
  });

  test('the rail marks the page you are on', async () => {
    const { page } = session;
    await page.locator('.nav a', { hasText: 'Security' }).click();
    await page.waitForURL(`${WEB}/security`);
    // Nav links are label-only (phase Built chips removed from operator chrome).
    assert.equal(await page.locator('.nav a[aria-current="page"] > span').first().innerText(), 'Security');
  });

  test('on a short window the rail stays one column and scrolls', async () => {
    const { page } = session;
    // 28 Sep 2026: at this height Audit and Shield used to wrap into a second column beside Overview.
    await page.setViewportSize({ width: 1366, height: 600 });
    try {
      await page.goto(`${WEB}/security`);
      await page.locator('.page-head').waitFor();
      const lefts = await page.locator('.nav a').evaluateAll((links) => links.map((a) => Math.round(a.getBoundingClientRect().left)));
      assert.equal(new Set(lefts).size, 1, `every page link starts at the same left edge (${lefts.join(', ')})`);
    } finally {
      await page.setViewportSize({ width: 1440, height: 900 });
    }
  });

  test('on a phone-sized screen the rail folds into a bar and nothing scrolls sideways', async () => {
    const { page } = session;
    await page.setViewportSize({ width: 390, height: 844 });
    try {
      for (const route of ['/', '/security']) {
        await page.goto(`${WEB}${route}`);
        await page.locator('.page-head').waitFor();
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
        assert.ok(overflow <= 1, `${route} scrolls sideways by ${overflow}px`);
        assert.ok(await page.locator('.nav a', { hasText: 'Security' }).isVisible());
      }
      await shot(page, 'phase0-phone');
    } finally {
      await page.setViewportSize({ width: 1440, height: 900 });
    }
  });

  test('one workspace never sees the other workspace\'s projects', async () => {
    const { page } = session;
    await page.goto(`${WEB}/`);
    await page.locator('.table', { hasText: demo.project }).waitFor();
    assert.equal(await page.locator('.table', { hasText: acme.project }).count(), 0);

    await page.locator('button', { hasText: 'Sign out' }).click();
    await page.waitForURL(`${WEB}/login`);
    await signIn(page, acme);
    await page.locator('.table', { hasText: acme.project }).waitFor();
    assert.equal(await page.locator('.table', { hasText: demo.project }).count(), 0);
    await page.locator('.rail-tenant', { hasText: acme.tenant }).waitFor();
  });

  test('signing out ends the session', async () => {
    const { page } = session;
    await page.locator('button', { hasText: 'Sign out' }).click();
    await page.waitForURL(`${WEB}/login`);
    assert.equal(await page.evaluate(() => localStorage.getItem('aisec_token')), null);
    await page.goto(`${WEB}/`);
    await page.waitForURL(`${WEB}/login`);
  });

  test('nothing went wrong in the page while all that happened', () => {
    assert.deepEqual(session.problems, []);
  });
});
