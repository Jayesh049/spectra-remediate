/**
 * Browser check of the six-stage walkthrough that stands in the SPECTRA hero.
 *
 *   python site-review/serve.py 8100
 *   node site-review/qa-flow.mjs            (SITE_URL overrides the address)
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright';

const SITE = process.env.SITE_URL || 'http://127.0.0.1:8100/';
const OUT = 'site-review/shots';
fs.mkdirSync(OUT, { recursive: true });

let passed = 0;
let failed = 0;
function check(name, ok, detail = '') {
  if (ok) passed += 1;
  else failed += 1;
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
}

/** Prefer the bundled browser; fall back to any installed headless shell. */
function launchOptions() {
  if (process.env.QA_CHROME) return { executablePath: process.env.QA_CHROME };
  const base = path.join(os.homedir(), 'AppData/Local/ms-playwright');
  if (!fs.existsSync(base)) return {};
  for (const dir of fs.readdirSync(base).filter((d) => d.startsWith('chromium_headless_shell')).sort().reverse()) {
    for (const sub of ['chrome-headless-shell-win64/chrome-headless-shell.exe', 'chrome-win/headless_shell.exe']) {
      const exe = path.join(base, dir, sub);
      if (fs.existsSync(exe)) return { executablePath: exe };
    }
  }
  return {};
}

/** Runs in the page: where the camera is and what the walkthrough shows. */
function readState() {
  const frame = document.querySelector('.flow-frame');
  const track = document.querySelector('.flow-track');
  const items = [...document.querySelectorAll('.flow-item')];
  const m = /translate3d\(([-\d.]+)px, ([-\d.]+)px, 0px\) scale\(([\d.]+)\)/.exec(track.style.transform);
  const [tx, ty, s] = m ? m.slice(1).map(Number) : [NaN, NaN, NaN];
  const k = items.findIndex((li) => li.dataset.state === 'active');
  const fw = frame.clientWidth;
  const fh = frame.clientHeight;
  const inFrame = items
    .slice(0, k + 1)
    .every(
      (li) =>
        tx + s * li.offsetLeft >= -1 &&
        ty + s * li.offsetTop >= -1 &&
        tx + s * (li.offsetLeft + li.offsetWidth) <= fw + 1 &&
        ty + s * (li.offsetTop + li.offsetHeight) <= fh + 1
    );
  return {
    stage: k + 1,
    scale: s,
    inFrame,
    activeCount: document.querySelectorAll('.flow-card[data-active="true"]').length,
    play: document.querySelector('.flow-play').textContent,
    done: document.querySelector('.flow-done').textContent,
    typed: document.querySelector('.flow-typed').textContent,
    transition: getComputedStyle(track).transitionDuration,
  };
}

async function openPage(browser, viewport, reducedMotion) {
  const context = await browser.newContext({ viewport, reducedMotion, deviceScaleFactor: 1 });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (msg) => msg.type() === 'error' && errors.push(msg.text()));
  await page.goto(SITE, { waitUntil: 'load' });
  await page.waitForSelector('.flow-card');
  return { context, page, errors };
}

async function motionRun(browser, label, viewport) {
  console.log(`\n${label}: ${viewport.width}x${viewport.height}`);
  const { context, page, errors } = await openPage(browser, viewport, 'no-preference');
  const F = await page.evaluate(() => window.SPECTRA_FLOW);

  const typedAtStart = (await page.evaluate(readState)).typed.length;
  const layout = await page.evaluate(() => ({
    firstSection: document.querySelector('main').firstElementChild?.id,
    hero: !!document.querySelector('.hero, .hero-static'),
    firstNav: document.querySelector('.navlinks a')?.getAttribute('href'),
    firstNavText: document.querySelector('.navlinks a')?.textContent,
    cards: [...document.querySelectorAll('.flow-card')].map((b) => ({
      type: b.getAttribute('type'),
      tag: b.tagName,
      label: b.getAttribute('aria-label'),
      h: b.offsetHeight,
    })),
  }));
  check('#flow is the first section in main and the hero is parked', layout.firstSection === 'flow' && !layout.hero);
  check('"Flow" is the first nav link, pointing at #flow', layout.firstNav === '#flow' && layout.firstNavText === 'Flow');
  check('six stage cards, each a button[type=button]', layout.cards.length === 6 && layout.cards.every((c) => c.tag === 'BUTTON' && c.type === 'button'));
  check(
    'each card is labelled "Show stage <stamp>: <label>"',
    layout.cards.every((c, i) => c.label === `${F.controls.show} ${F.stages[i].stamp}: ${F.stages[i].label}`),
    layout.cards.map((c) => c.label).join(' | ')
  );
  check('each card is at least 56px tall', layout.cards.every((c) => c.h >= 56), `min ${Math.min(...layout.cards.map((c) => c.h))}px`);

  await page.locator('.flow-frame').scrollIntoViewIfNeeded();
  await page.waitForFunction((src) => document.querySelector('.flow-typed').textContent === src, F.source, { timeout: 4000 });
  check('the eyebrow types itself out', typedAtStart < F.source.length, `${typedAtStart} of ${F.source.length} chars at first read`);

  const start = await page.evaluate(readState);
  check('exactly one card is data-active="true"', start.activeCount === 1);
  await page.screenshot({ path: path.join(OUT, `flow-${viewport.width}-playing.png`) });
  const reached = await page
    .waitForFunction(() => document.querySelectorAll('.flow-item')[1].dataset.state === 'active', null, { timeout: 7000 })
    .then(() => true)
    .catch(() => false);
  check('autoplay advances to stage 02 on its own', reached);

  await page.locator('.flow-card').first().click();
  await page.evaluate(() => document.querySelector('.flow-frame').scrollIntoView({ block: 'center', behavior: 'instant' }));
  const y0 = await page.evaluate(() => scrollY);
  const steps = [await page.evaluate(readState)];
  for (let i = 0; i < 5; i += 1) {
    // A DOM click, so Playwright's own scroll-into-view cannot hide a page jump.
    await page.evaluate(
      (label) => [...document.querySelectorAll('.flow-controls .btn')].find((b) => b.textContent === label).click(),
      F.controls.next
    );
    steps.push(await page.evaluate(readState));
  }
  const y1 = await page.evaluate(() => scrollY);
  check('changing stage never moves the page', Math.abs(y1 - y0) < 1, `scrollY ${y0} -> ${y1}`);
  check('Next walks the stages 01 to 06 in order', steps.map((s) => s.stage).join('') === '123456', steps.map((s) => s.stage).join(''));
  check(
    'every step zooms out further',
    steps.every((s, i) => i === 0 || s.scale < steps[i - 1].scale),
    steps.map((s) => s.scale.toFixed(3)).join(' > ')
  );
  check('every earlier card stays in frame at each stage', steps.every((s) => s.inFrame));

  await page.waitForTimeout(1600);
  const end = await page.evaluate(readState);
  check('"Fixed" lands at stage 06', end.done.startsWith(F.done.word), end.done);
  check('Play turns into Replay at the end', end.play === F.controls.replay, end.play);
  const glow = await page.evaluate(() => {
    const w = document.querySelector('.flow-done-word');
    return w ? { color: getComputedStyle(w).color, shadow: getComputedStyle(w).textShadow } : null;
  });
  check('"Fixed" is in the safe green with a glow', !!glow && glow.color === 'rgb(61, 154, 106)' && glow.shadow !== 'none', glow && glow.color);
  const yFixed = await page.evaluate(() => scrollY);
  check('the page is still where the visitor left it when "Fixed" lands', Math.abs(yFixed - y1) < 1, `scrollY ${y1} -> ${yFixed}`);
  await page.evaluate(() => document.querySelector('.flow-frame').scrollIntoView({ block: 'center', behavior: 'instant' }));
  await page.screenshot({ path: path.join(OUT, `flow-${viewport.width}-fixed.png`) });

  await page.locator('.flow-card').nth(2).click();
  check('clicking a card jumps straight to that stage', (await page.evaluate(readState)).stage === 3);

  const scroll = await page.evaluate(() => [document.documentElement.scrollWidth, innerWidth]);
  check('no sideways scroll', scroll[0] <= scroll[1], `${scroll[0]} <= ${scroll[1]}`);
  check('no page or console errors', errors.length === 0, errors.slice(0, 3).join(' | '));
  await context.close();
}

async function reducedRun(browser) {
  console.log('\nreduced motion: 1440x900');
  const { context, page, errors } = await openPage(browser, { width: 1440, height: 900 }, 'reduce');
  const F = await page.evaluate(() => window.SPECTRA_FLOW);
  await page.locator('.flow-frame').scrollIntoViewIfNeeded();
  const first = await page.evaluate(readState);
  check('no typing: the eyebrow is complete at once', first.typed === F.source, first.typed);
  check('no zoom motion: the camera has no transition', parseFloat(first.transition) < 0.01, first.transition);
  await page.waitForTimeout(6000);
  const still = await page.evaluate(readState);
  check('no autoplay: still on stage 01 after 6s', still.stage === 1 && still.play === F.controls.play, `stage ${still.stage}, ${still.play}`);
  // Card 06 sits outside the frame at stage 01, so reach it the keyboard way: focus brings it in.
  await page.locator('.flow-card').nth(5).focus();
  await page.waitForTimeout(150);
  const end = await page.evaluate(readState);
  check('focusing an off-frame card jumps to it', end.stage === 6, `stage ${end.stage}`);
  check('"Fixed" still appears, straight away', end.done.startsWith(F.done.word), end.done);
  await page.screenshot({ path: path.join(OUT, 'flow-reduced-fixed.png') });
  check('no page or console errors', errors.length === 0, errors.slice(0, 3).join(' | '));
  await context.close();
}

async function main() {
  console.log(`Flow walkthrough check against ${SITE}`);
  const browser = await chromium.launch(launchOptions());
  await motionRun(browser, 'desktop', { width: 1440, height: 900 });
  await motionRun(browser, 'phone', { width: 375, height: 812 });
  await reducedRun(browser);
  await browser.close();
  console.log(`\n${passed} passed, ${failed} failed · screenshots in ${OUT}/flow-*\n`);
  process.exitCode = failed ? 1 : 0;
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
