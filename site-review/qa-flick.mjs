/**
 * The flick test on its own, run from a clean page load per step size, at the
 * 400ms cadence scrub-pipeline.md specifies (a beat between flicks, like a real
 * reader). Isolated because sharing a page with the rest of the suite adds
 * timing noise that looks like a pacing problem and is not one.
 *
 *   node site-review/qa-flick.mjs
 */
import { chromium } from 'playwright';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const BASE = process.env.QA_BASE || 'http://127.0.0.1:8100';
const EXE = process.env.QA_CHROME || path.join(os.homedir(), 'AppData/Local/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-win64/chrome-headless-shell.exe');

const browser = await chromium.launch(fs.existsSync(EXE) ? { executablePath: EXE } : {});
let failures = 0;

for (const step of [120, 240, 360]) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await ctx.newPage();
  await page.goto(BASE, { waitUntil: 'load' });
  await page.waitForTimeout(2500);            // poster, blob, first seek

  const { full, trace } = await page.evaluate(async (st) => {
    window.scrollTo({ top: 0, behavior: 'instant' });
    await new Promise((r) => setTimeout(r, 800));
    const hero = document.querySelector('.hero');
    const bands = [...document.querySelectorAll('.band')];
    const full = bands.map(() => 0);
    const trace = [];
    const steps = Math.ceil((hero.offsetHeight - innerHeight) / st);
    let y = 0;
    for (let i = 0; i <= steps; i++) {
      if (i) { y += st; window.scrollTo({ top: y, behavior: 'instant' }); }
      await new Promise((r) => setTimeout(r, 400));   // a beat between flicks
      const ops = bands.map((b) => +(+getComputedStyle(b).opacity).toFixed(2));
      ops.forEach((o, n) => { if (o > 0.92) full[n]++; });
      if (i % 6 === 0) trace.push(`y${Math.round(scrollY)} [${ops.join(' ')}]`);
    }
    return { full, trace };
  }, step);

  console.log(`\n--- ${step}px flicks --------------------------------------`);
  console.log(`  full-opacity samples per band: ${full.join(', ')}`);
  console.log(`  trace: ${trace.slice(0, 7).join('  ')}`);

  const skipped = full.map((c, i) => (c === 0 ? i + 1 : null)).filter(Boolean);
  if (step === 120) {
    const short = full.map((c, i) => (c < 5 ? `band${i + 1}(${c})` : null)).filter(Boolean);
    if (short.length) { console.log(`  FAIL too short to read: ${short.join(' ')}`); failures++; }
    else console.log('  PASS every beat readable for 5+ normal flicks');
  }
  if (skipped.length) { console.log(`  FAIL skippable beats: ${skipped.join(' ')}`); failures++; }
  else console.log('  PASS no beat skippable');

  await ctx.close();
}

await browser.close();
console.log(`\n${failures === 0 ? 'FLICK TEST PASSED' : failures + ' FLICK FAILURE(S)'}`);
process.exitCode = failures ? 1 : 0;
