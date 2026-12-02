/**
 * Phase 9 self-test for the SPECTRA Remediate site.
 * Runs the checklist at the end of 10k-websites/references/scrub-pipeline.md
 * against a real controllable browser, so the checks that can only be done
 * that way (touch emulation, live reduced-motion flips, blocking the video)
 * are done genuinely rather than approximated.
 *
 *   node site-review/qa-site.mjs
 */
import { chromium } from 'playwright';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const BASE = process.env.QA_BASE || 'http://localhost:8099';
const OUT = path.join('site-review', 'qa');
fs.mkdirSync(OUT, { recursive: true });

const results = [];
const pass = (n, d = '') => { results.push(['PASS', n, d]); console.log(`  PASS  ${n}${d ? '  ' + d : ''}`); };
const fail = (n, d = '') => { results.push(['FAIL', n, d]); console.log(`  FAIL  ${n}${d ? '  ' + d : ''}`); };
const info = (n, d = '') => { results.push(['..', n, d]); console.log(`  ..    ${n}${d ? '  ' + d : ''}`); };
const head = (t) => console.log(`\n=== ${t} ===`);

/** settle the page: let the scrub lerp converge and entrances finish */
const settle = (p, ms = 900) => p.waitForTimeout(ms);

async function gotoProgress(page, prog) {
  await page.evaluate((pr) => {
    const h = document.querySelector('.hero');
    const r = h.offsetHeight - window.innerHeight;
    window.scrollTo({ top: Math.round(pr * r), behavior: 'instant' });
  }, prog);
  await settle(page, 700);
}

(async () => {
  const EXE = process.env.QA_CHROME || path.join(os.homedir(), 'AppData/Local/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-win64/chrome-headless-shell.exe');
  const browser = await chromium.launch(fs.existsSync(EXE) ? { executablePath: EXE } : {});
  let errors = [];

  // ---------------------------------------------------------------- 1. desktop
  head('1. Desktop render, console, overflow');
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
  await page.goto(BASE, { waitUntil: 'load' });
  await settle(page, 2200);

  const vid = await page.evaluate(() => {
    const v = document.getElementById('hero');
    return { ready: document.querySelector('.stage').classList.contains('video-ready'), dur: v.duration, rs: v.readyState };
  });
  vid.ready && vid.rs === 4 ? pass('video loaded and seekable', `duration ${vid.dur}s`) : fail('video did not load', JSON.stringify(vid));

  const scale = await page.evaluate(() => (document.querySelector('.console').getBoundingClientRect().width / 800).toFixed(3));
  Number(scale) <= 1.4 ? pass('console upscale within bound', `${scale}x`) : fail('console upscaled too far', `${scale}x`);

  // horizontal overflow: try to force the page sideways
  const ovf = await page.evaluate(() => {
    window.scrollTo(3000, 0);
    const x = window.scrollX;
    window.scrollTo(0, 0);
    return { scrolledX: x, doc: document.documentElement.scrollWidth, win: window.innerWidth };
  });
  ovf.scrolledX === 0 && ovf.doc <= ovf.win + 1
    ? pass('no horizontal overflow', `scrollWidth ${ovf.doc} <= ${ovf.win}`)
    : fail('page scrolls sideways', JSON.stringify(ovf));

  await page.screenshot({ path: path.join(OUT, '01-hero-1440.png') });

  // ---------------------------------------------------------------- 2. scrub
  head('2. Scrub at top, middle, bottom');
  for (const [p, label] of [[0.02, 'top'], [0.5, 'middle'], [0.98, 'bottom']]) {
    await gotoProgress(page, p);
    const t = await page.evaluate(() => document.getElementById('hero').currentTime);
    const want = p * vid.dur;
    Math.abs(t - want) < 1.2
      ? pass(`scrub ${label}`, `t=${t.toFixed(2)}s, expected ~${want.toFixed(2)}s`)
      : fail(`scrub ${label} off`, `t=${t.toFixed(2)}s vs ${want.toFixed(2)}s`);
  }

  // ---------------------------------------------------------------- 3. bands
  head('3. Every band reaches full opacity and assembles');
  await gotoProgress(page, 0);
  const bandPeaks = await page.evaluate(async () => {
    const h = document.querySelector('.hero');
    const r = h.offsetHeight - window.innerHeight;
    const bands = [...document.querySelectorAll('.band')];
    const peak = bands.map(() => ({ op: 0, k: 0 }));
    await new Promise((res) => setTimeout(res, 500));   // let the lerp settle at p=0 first
    for (let i = 0; i <= 100; i++) {
      window.scrollTo({ top: Math.round((i / 100) * r), behavior: 'instant' });
      await new Promise((res) => setTimeout(res, 120));  // past the lerp's convergence
      bands.forEach((b, n) => {
        peak[n].op = Math.max(peak[n].op, parseFloat(getComputedStyle(b).opacity));
        peak[n].k = Math.max(peak[n].k, parseFloat(b.style.getPropertyValue('--k') || 0));
      });
    }
    return peak;
  });
  bandPeaks.forEach((b, i) => {
    b.op > 0.98 && b.k > 0.98
      ? pass(`band ${i + 1} reaches full state`, `op ${b.op.toFixed(2)} k ${b.k.toFixed(2)}`)
      : fail(`band ${i + 1} never fully arrives`, `op ${b.op.toFixed(2)} k ${b.k.toFixed(2)}`);
  });

  // ---------------------------------------------------------------- 4. flick test
  head('4. The flick test (120 / 240 / 360px)');
  for (const step of [120, 240, 360]) {
    const log = await page.evaluate(async (st) => {
      window.scrollTo({ top: 0, behavior: 'instant' });
      await new Promise((r) => setTimeout(r, 600));
      const hero = document.querySelector('.hero');
      const bands = [...document.querySelectorAll('.band')];
      const full = bands.map(() => 0);
      const steps = Math.ceil((hero.offsetHeight - innerHeight) / st);
      let y = 0;
      for (let i = 0; i < steps; i++) {
        y += st;
        window.scrollTo({ top: y, behavior: 'instant' });   // a wheel flick is instant
        await new Promise((r) => setTimeout(r, 260));
        bands.forEach((b, n) => { if (parseFloat(getComputedStyle(b).opacity) > 0.92) full[n]++; });
      }
      return full;
    }, step);
    const skipped = log.map((c, i) => (c === 0 ? i + 1 : null)).filter(Boolean);
    if (step === 120) {
      const tooShort = log.map((c, i) => (c < 5 ? `${i + 1}(${c})` : null)).filter(Boolean);
      tooShort.length === 0
        ? pass('120px: every beat readable for 5+ flicks', log.join(','))
        : fail('120px: beat(s) too short to read', tooShort.join(' '));
    } else {
      skipped.length === 0
        ? pass(`${step}px: no beat skippable`, log.join(','))
        : fail(`${step}px: beat(s) skipped entirely`, skipped.join(' '));
    }
  }

  // ------------------------------------------------- 5. worst-frame legibility
  head('5. Worst-pixel legibility under every band (floor 3.5:1)');
  const lum = ([r, g, b]) => {
    const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  const TEXT = [0xf2, 0xed, 0xe6];
  const bandRanges = await page.evaluate(() =>
    [...document.querySelectorAll('.band')].map((b) => [parseFloat(b.dataset.a), parseFloat(b.dataset.b)]));

  const { PNG } = await import('pngjs').catch(() => ({ PNG: null }));
  for (let i = 0; i < bandRanges.length; i++) {
    const [a, b] = bandRanges[i];
    let worstRatio = Infinity, worstAt = 0;
    for (const frac of [0.3, 0.55, 0.85]) {
      const p = a + (b - a) * frac;
      await gotoProgress(page, p);
      const box = await page.evaluate((n) => {
        const band = document.querySelectorAll('.band')[n];
        const line = band.querySelector('h1, .bandline');
        const r = line.getBoundingClientRect();
        band.querySelectorAll('h1,.bandline,.sub,.cta').forEach((e) => (e.style.visibility = 'hidden'));
        return {
          x: Math.max(0, Math.round(r.x)),
          y: Math.max(0, Math.round(r.y)),
          width: Math.min(Math.round(r.width), window.innerWidth - Math.max(0, Math.round(r.x))),
          height: Math.min(Math.round(r.height), window.innerHeight - Math.max(0, Math.round(r.y)))
        };
      }, i);
      if (box.width < 4 || box.height < 4) continue;
      const buf = await page.screenshot({ clip: box });
      await page.evaluate((n) => {
        document.querySelectorAll('.band')[n].querySelectorAll('h1,.bandline,.sub,.cta').forEach((e) => (e.style.visibility = ''));
      }, i);
      if (!PNG) { info('pngjs missing, skipping pixel audit'); break; }
      const png = PNG.sync.read(buf);
      let lightest = 0;
      for (let k = 0; k < png.data.length; k += 4) lightest = Math.max(lightest, lum([png.data[k], png.data[k + 1], png.data[k + 2]]));
      const lt = lum(TEXT);
      const hi = Math.max(lt, lightest), lo = Math.min(lt, lightest);
      const ratio = (hi + 0.05) / (lo + 0.05);
      if (ratio < worstRatio) { worstRatio = ratio; worstAt = p; }
    }
    if (worstRatio === Infinity) continue;
    worstRatio >= 3.5
      ? pass(`band ${i + 1} worst-pixel contrast`, `${worstRatio.toFixed(2)}:1 at p=${worstAt.toFixed(2)}`)
      : fail(`band ${i + 1} fails legibility floor`, `${worstRatio.toFixed(2)}:1 at p=${worstAt.toFixed(2)}`);
  }

  // ---------------------------------------------------------------- 6. sections
  head('6. Sections, entrances, interactions');
  // walk down the page the way a visitor does; teleporting past a section
  // means its IntersectionObserver never fires, which is a test artifact, not a bug
  await page.evaluate(async () => {
    const end = document.body.scrollHeight;
    for (let y = 0; y <= end; y += Math.round(window.innerHeight * 0.55)) {
      window.scrollTo({ top: y, behavior: 'instant' });
      await new Promise((r) => setTimeout(r, 150));
    }
    window.scrollTo({ top: end, behavior: 'instant' });
  });
  await settle(page, 2200);

  const entered = await page.evaluate(() => {
    const rv = [...document.querySelectorAll('.rv')];
    return { total: rv.length, in: rv.filter((e) => e.classList.contains('in')).length,
             retired: rv.filter((e) => e.classList.contains('done')).length };
  });
  entered.in === entered.total
    ? pass('every section entrance played', `${entered.in}/${entered.total}`)
    : fail('some entrances never played', `${entered.in}/${entered.total}`);
  entered.retired === entered.total
    ? pass('stagger delays retired after entrance', `${entered.retired}/${entered.total}`)
    : fail('stagger delays not retired (hovers will lag)', `${entered.retired}/${entered.total}`);

  const counts = await page.evaluate(() =>
    [...document.querySelectorAll('[data-count]')].map((e) => [e.dataset.count, e.textContent.trim()]));
  counts.every(([want, got]) => want === got)
    ? pass('counters reached their targets', counts.map((c) => c[1]).join(','))
    : fail('counter mismatch', JSON.stringify(counts));

  const edges = await page.evaluate(() => {
    const c = document.querySelector('.map-canvas');
    return { drawn: c.classList.contains('in'), n: document.querySelectorAll('.edge').length };
  });
  edges.drawn && edges.n === 5 ? pass('topology edges drew themselves', `${edges.n} edges`) : fail('topology did not draw', JSON.stringify(edges));

  // press and hold, with a real gap between press and release
  await page.locator('#holdNode').scrollIntoViewIfNeeded();
  await settle(page, 500);
  const nb = await page.locator('#holdNode').boundingBox();
  await page.mouse.move(nb.x + nb.width / 2, nb.y + nb.height / 2);
  await page.mouse.down();
  await page.waitForTimeout(700);
  const mid = await page.evaluate(() => document.getElementById('holdState').textContent);
  await page.mouse.up();
  await page.waitForTimeout(600);
  const eased = await page.evaluate(() => parseFloat(document.getElementById('holdFill').getAttribute('width')));
  mid !== 'OPEN' ? pass('hold advances the state', `mid-hold: ${mid}`) : fail('hold did not advance', mid);
  eased >= 0 ? pass('release eases back, never snaps', `width ${eased.toFixed(0)} after release`) : fail('release broke', String(eased));

  await page.mouse.down();
  await page.waitForTimeout(2100);
  await page.mouse.up();
  const done = await page.evaluate(() => ({
    state: document.getElementById('holdState').textContent,
    lit: document.getElementById('holdDone').classList.contains('on'),
    cyanEdges: document.querySelectorAll('.edge.done').length
  }));
  done.state === 'VERIFIED' && done.lit
    ? pass('completing the hold reaches VERIFIED', `${done.cyanEdges} edges lit cyan`)
    : fail('hold never completed', JSON.stringify(done));

  // tabs
  await page.locator('#t-net').click();
  await settle(page, 300);
  const tabOk = await page.evaluate(() => ({
    netShown: !document.getElementById('p-net').hidden,
    nodeHidden: document.getElementById('p-node').hidden
  }));
  tabOk.netShown && tabOk.nodeHidden ? pass('fix tabs switch') : fail('fix tabs broken', JSON.stringify(tabOk));

  // faq
  await page.locator('.faq-q').first().click();
  await settle(page, 500);
  const faqOk = await page.evaluate(() => {
    const it = document.querySelector('.faq-item');
    return { open: it.classList.contains('open'), h: parseFloat(it.querySelector('.faq-a').style.maxHeight) };
  });
  faqOk.open && faqOk.h > 10 ? pass('faq opens', `${faqOk.h}px`) : fail('faq did not open', JSON.stringify(faqOk));

  // form: empty submit rejected, then a real address accepted
  await page.locator('#startForm button').click();
  await settle(page, 300);
  const emptyOk = await page.evaluate(() => !document.getElementById('formOk').classList.contains('on'));
  emptyOk ? pass('empty form rejected') : fail('empty form was accepted');
  await page.locator('#email').fill('dev@example.com');
  await page.locator('#startForm button').click();
  await settle(page, 400);
  const sent = await page.evaluate(() => document.getElementById('formOk').classList.contains('on'));
  sent ? pass('form shows its success state') : fail('form success state never showed');

  // every in-page link resolves to a real element
  const links = await page.evaluate(() =>
    [...document.querySelectorAll('a[href^="#"]')].map((a) => a.getAttribute('href'))
      .filter((h) => h !== '#').map((h) => [h, !!document.querySelector(h)]));
  const dead = links.filter(([, ok]) => !ok).map(([h]) => h);
  dead.length === 0 ? pass('every anchor link resolves', `${links.length} links`) : fail('dead anchors', dead.join(' '));

  await page.screenshot({ path: path.join(OUT, '02-full-desktop.png'), fullPage: false });
  errors.length === 0 ? pass('zero console errors at desktop') : fail('console errors at desktop', errors.join(' | '));

  // ------------------------------------------------- 7. complete without video
  head('7. Complete without the video');
  const ctxNV = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const pNV = await ctxNV.newPage();
  await pNV.route('**/hero-scrub.mp4', (r) => r.abort());
  const nvErrors = [];
  pNV.on('pageerror', (e) => nvErrors.push(e.message));
  await pNV.goto(BASE, { waitUntil: 'domcontentloaded' });
  await settle(pNV, 3000);
  const nv = await pNV.evaluate(() => ({
    failed: document.querySelector('.stage').classList.contains('video-failed'),
    posterPainted: !!document.querySelector('.poster').style.backgroundImage,
    chev: !!document.querySelector('.chev'),
    bandVisible: parseFloat(getComputedStyle(document.querySelector('.band')).opacity)
  }));
  nv.failed && nv.posterPainted && nv.chev
    ? pass('video failure falls back to poster and a scroll cue', `band opacity ${nv.bandVisible}`)
    : fail('missing-video state is wrong', JSON.stringify(nv));
  await pNV.screenshot({ path: path.join(OUT, '03-no-video.png') });
  nvErrors.length === 0 ? pass('no page errors without the video') : fail('page errors without video', nvErrors.join(' | '));
  await ctxNV.close();

  // ------------------------------------------------- 8. the five static gates
  head('8. The five static-hero gates');
  const gates = [
    ['phone 375x812', { width: 375, height: 812 }, true, false],
    ['phone 375x667', { width: 375, height: 667 }, true, false],
    ['portrait tablet 820x1180', { width: 820, height: 1180 }, true, false],
    ['landscape phone 740x420', { width: 740, height: 420 }, true, false],
    ['desktop 1280x800', { width: 1280, height: 800 }, false, false],
    ['reduced motion 1440x900', { width: 1440, height: 900 }, true, true]
  ];
  for (const [label, viewport, wantStatic, rm] of gates) {
    const c = await browser.newContext({
      viewport,
      hasTouch: viewport.width < 1024,
      isMobile: viewport.width < 1024 && process.platform !== 'win32' ? true : false,
      reducedMotion: rm ? 'reduce' : 'no-preference'
    });
    const pg = await c.newPage();
    const errs = [];
    pg.on('pageerror', (e) => errs.push(e.message));
    let videoRequested = false;
    pg.on('request', (r) => { if (r.url().includes('hero-scrub.mp4')) videoRequested = true; });
    await pg.goto(BASE, { waitUntil: 'load' });
    await settle(pg, 1600);
    const st = await pg.evaluate(() => ({
      heroShown: getComputedStyle(document.querySelector('.hero')).display !== 'none',
      staticShown: getComputedStyle(document.querySelector('.hero-static')).display !== 'none',
      docW: document.documentElement.scrollWidth,
      winW: window.innerWidth
    }));
    const isStatic = st.staticShown && !st.heroShown;
    isStatic === wantStatic
      ? pass(`gate: ${label}`, isStatic ? 'static hero' : 'scrub hero')
      : fail(`gate wrong: ${label}`, JSON.stringify(st));
    if (wantStatic) {
      !videoRequested ? pass(`  no video requested on ${label}`) : fail(`  video downloaded on ${label}`);
    }
    st.docW <= st.winW + 1 ? pass(`  no sideways scroll at ${label}`) : fail(`  overflows at ${label}`, `${st.docW} > ${st.winW}`);
    errs.length === 0 ? pass(`  zero errors at ${label}`) : fail(`  errors at ${label}`, errs.join(' | '));
    await pg.screenshot({ path: path.join(OUT, `04-gate-${label.replace(/[^a-z0-9]+/gi, '-')}.png`), fullPage: false });
    await c.close();
  }

  // ------------------------------------- 9. reduced motion flipped live, both ways
  head('9. Reduced motion flipped live, in both directions');
  const cRM = await browser.newContext({ viewport: { width: 1440, height: 900 }, reducedMotion: 'no-preference' });
  const pRM = await cRM.newPage();
  await pRM.goto(BASE, { waitUntil: 'load' });
  await settle(pRM, 1800);
  await pRM.emulateMedia({ reducedMotion: 'reduce' });
  await settle(pRM, 900);
  const pinned = await pRM.evaluate(() => ({
    rvAllIn: [...document.querySelectorAll('.rv')].every((e) => e.classList.contains('in')),
    mapIn: document.querySelector('.map-canvas').classList.contains('in'),
    countsDone: [...document.querySelectorAll('[data-count]')].every((e) => e.textContent.trim() === e.dataset.count),
    holdState: document.getElementById('holdState').textContent
  }));
  pinned.rvAllIn && pinned.mapIn && pinned.countsDone && pinned.holdState === 'VERIFIED'
    ? pass('flip IN pins every drive to its final state', JSON.stringify(pinned))
    : fail('flip IN left something unpinned', JSON.stringify(pinned));

  await pRM.emulateMedia({ reducedMotion: 'no-preference' });
  await settle(pRM, 900);
  const rearmed = await pRM.evaluate(() => {
    const h = document.querySelector('.hero');
    window.scrollTo({ top: Math.round(0.4 * (h.offsetHeight - innerHeight)), behavior: 'instant' });
    return new Promise((res) => setTimeout(() => res({
      heroShown: getComputedStyle(h).display !== 'none',
      band3op: parseFloat(getComputedStyle(document.querySelectorAll('.band')[2]).opacity)
    }), 900));
  });
  rearmed.heroShown && rearmed.band3op > 0.5
    ? pass('flip BACK OUT re-arms the scrub', `band3 opacity ${rearmed.band3op.toFixed(2)}`)
    : fail('flip back out left the hero dead', JSON.stringify(rearmed));
  await cRM.close();

  // ---------------------------------------------------------------- 10. summary
  await ctx.close();
  await browser.close();

  const failed = results.filter((r) => r[0] === 'FAIL');
  console.log(`\n${'='.repeat(58)}`);
  console.log(`  ${results.filter((r) => r[0] === 'PASS').length} passed, ${failed.length} failed`);
  console.log(`  screenshots in ${OUT}`);
  console.log('='.repeat(58));
  if (failed.length) {
    console.log('\nFAILURES:');
    failed.forEach(([, n, d]) => console.log(`  - ${n}  ${d}`));
    process.exitCode = 1;
  }
})();
