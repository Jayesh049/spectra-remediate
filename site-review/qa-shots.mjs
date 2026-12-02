/**
 * Section screenshots for the fresh-eyes pass.
 *   node site-review/qa-shots.mjs
 */
import { chromium } from 'playwright';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const BASE = process.env.QA_BASE || 'http://127.0.0.1:8100';
const EXE = process.env.QA_CHROME || path.join(os.homedir(), 'AppData/Local/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-win64/chrome-headless-shell.exe');
const OUT = path.join('site-review', 'shots');
fs.mkdirSync(OUT, { recursive: true });

const SECTIONS = [
  ['statement', '.statement'],
  ['loop', '#loop'],
  ['map', '#map'],
  ['rules', '#rules'],
  ['fixes', '#fixes'],
  ['receipt', '.receipt-sec'],
  ['ship', '.ship-grid'],
  ['local', '#local'],
  ['faq', '#faq'],
  ['start', '#start']
];

const browser = await chromium.launch(fs.existsSync(EXE) ? { executablePath: EXE } : {});

for (const [w, h, tag] of [[1440, 900, 'desktop'], [375, 812, 'phone']]) {
  const ctx = await browser.newContext({ viewport: { width: w, height: h }, hasTouch: w < 1024 });
  const page = await ctx.newPage();
  await page.goto(BASE, { waitUntil: 'load' });
  await page.waitForTimeout(2200);

  // walk the page so every IntersectionObserver fires, as a visitor would
  await page.evaluate(async () => {
    const end = document.body.scrollHeight;
    for (let y = 0; y <= end; y += Math.round(window.innerHeight * 0.5)) {
      window.scrollTo({ top: y, behavior: 'instant' });
      await new Promise((r) => setTimeout(r, 120));
    }
  });
  await page.waitForTimeout(1200);

  for (const [name, sel] of SECTIONS) {
    const el = page.locator(sel).first();
    if (!(await el.count())) { console.log(`  missing ${sel}`); continue; }
    await el.scrollIntoViewIfNeeded();
    await page.waitForTimeout(700);
    try {
      await el.screenshot({ path: path.join(OUT, `${tag}-${name}.png`) });
      console.log(`  ${tag}-${name}.png`);
    } catch (e) { console.log(`  ${tag}-${name} FAILED ${e.message.split('\n')[0]}`); }
  }

  // the hold moment, completed
  if (tag === 'desktop') {
    const node = page.locator('#holdNode');
    await node.scrollIntoViewIfNeeded();
    await page.waitForTimeout(400);
    const b = await node.boundingBox();
    await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
    await page.mouse.down();
    await page.waitForTimeout(2200);
    await page.mouse.up();
    await page.waitForTimeout(400);
    await page.locator('#map').screenshot({ path: path.join(OUT, 'desktop-map-verified.png') });
    console.log('  desktop-map-verified.png');
  }
  await ctx.close();
}
await browser.close();
console.log('done');
