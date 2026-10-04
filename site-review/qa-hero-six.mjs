/**
 * Phase 9 self-test for the two full-screen scroll heroes: the six-stage walkthrough (#top) and the auth.py film
 * (#watch-film), plus their tap-to-play static versions.
 *
 *   node site-review/qa-hero-six.mjs
 *   QA_SUITES=autorun node site-review/qa-hero-six.mjs      only some suites
 *                                  (copy, desktop, fit, gates, live, flick, autorun)
 *
 * Serves site/ on a private port and drives a real browser through the checklist at the end of
 * 10k-websites/references/scrub-pipeline.md, for each hero: the video loads and scrubs to the right moment,
 * the loop rests, every band arrives and reverses, the HUD and the stage scrollbar name the right stage,
 * worst-pixel legibility (captions, HUD, scrollbar labels), full-screen framed layout at common desktop
 * sizes, the five static gates with tap-to-play, a live resize, reduced motion flipped live both ways, the
 * page with its video blocked, the flick test, and the copy gate.
 *
 * The autorun suite checks that each hero runs along its scroll by itself: captions hold long enough to read,
 * a wheel scroll either way takes over from where it is and the run picks up from there, the scrollbar's
 * marks, line and keys move the hero, a run stops at its end without scrolling past, a hidden tab stops it,
 * and a reader further down the page is never pulled back.
 * Screenshots go to site-review/shots/hero-full-* and site-review/shots/film-hero-*.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SITE = path.join(repo, 'site');
const SHOTS = path.join(repo, 'site-review', 'shots');
const PORT = 8112;
const BASE = `http://127.0.0.1:${PORT}/`;
const HUD = ['ANALYZE', 'VIEW', 'GENERATE', 'REVIEW', 'DELIVER', 'REGENERATE', 'FIXED'];
const STARTS = [0, 0.15, 0.302, 0.454, 0.606, 0.758, 0.91];
const DESKTOPS = [{ width: 1440, height: 900 }, { width: 1280, height: 800 }];
const FIT_SIZES = [...DESKTOPS, { width: 1920, height: 1080 }, { width: 1920, height: 900 }, { width: 1366, height: 768 }, { width: 1280, height: 720 }];
const LEGIBILITY_FLOOR = 3.5;
const SUITES = new Set((process.env.QA_SUITES || 'copy,desktop,fit,gates,live,flick,autorun').split(','));
const FILM_COPY = [
  'One flagged query, fixed on screen',
  'auth.py from scan to fix: the joined string is flagged, then replaced with a placeholder.',
  'Line 2 is flagged as SQL injection',
  'CWE-89. The name is joined straight into the query text.',
  'A placeholder replaces the joined string',
  'The fix is written into that one line and nowhere else.',
  'The name now travels as data, never as SQL',
  'Check the before and after, then approve.',
  'One line changed, the rest left alone',
  'Take the fixed files as a separate set.',
  'Not the fix you wanted? Redo just this one',
  'Redo one fix without redoing the rest.',
  'One query closed, on real code.',
];

const html = fs.readFileSync(path.join(SITE, 'index.html'), 'utf8');

// ------------------------------------------------------------------ reporting
const results = [];
let section = '';
const head = (title) => { section = title; console.log(`\n=== ${title} ===`); };
const check = (ok, name, detail = '') => {
  results.push({ ok, section, name, detail });
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? `  ${detail}` : ''}`);
};

// ------------------------------------------------------------------ the heroes, read from the page source
function block(startMarker, endTag) {
  const i = html.indexOf(startMarker);
  if (i < 0) throw new Error(`${startMarker} not found in index.html`);
  return html.slice(i, html.indexOf(endTag, i));
}

function heroConfig(id) {
  const top = id === 'top';
  const b = block(top ? '<header class="hero hero-six" id="top"' : '<section class="hero hero-six hero-film" id="watch-film"', top ? '</header>' : '</section>');
  const attr = (name) => b.match(new RegExp(`data-${name}="([^"]+)"`))[1];
  const staticId = top ? 'heroStaticPlayer' : 'filmStaticPlayer';
  return {
    id,
    name: top ? 'walkthrough' : 'film',
    shot: top ? 'hero-full' : 'film-hero',
    block: b,
    video: attr('video'),
    poster: attr('poster'),
    knots: JSON.parse(attr('knots')),
    bands: [...b.matchAll(/data-a="([\d.]+)" data-b="([\d.]+)"/g)].map((m) => ({ a: Number(m[1]), b: Number(m[2]) })),
    staticId,
    ending: block(`id="${staticId}"`, '</section>').match(/data-poster="([^"]+)"/)[1],
    after: top ? 'main > section.statement' : '#rules',
  };
}
const HEROES = [heroConfig('top'), heroConfig('watch-film')];

/** progress to video seconds, the same piecewise-linear map the page uses */
function timeAt(knots, p) {
  for (let i = 1; i < knots.length; i += 1) {
    if (p <= knots[i][0]) {
      const [p0, t0] = knots[i - 1];
      const [p1, t1] = knots[i];
      return t0 + (t1 - t0) * ((p - p0) / Math.max(1e-6, p1 - p0));
    }
  }
  return knots[knots.length - 1][1];
}

/** the readable plateau of band i: after its ramp in, before its ramp out */
function plateau(bands, i) {
  const { a, b } = bands[i];
  const f = Math.min(0.02, (b - a) / 3);
  return [i === 0 ? a : a + f, i === bands.length - 1 ? b : b - f];
}
const plateauMid = (bands, i) => { const [s, e] = plateau(bands, i); return (s + e) / 2; };

// ------------------------------------------------------------------ contrast
const channel = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
const luminance = ([r, g, b]) => 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
const parseRgb = (css) => css.match(/[\d.]+/g).slice(0, 3).map(Number);
const contrast = (la, lb) => (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);

/** the lightest pixel of a PNG, decoded on a blank page so no image library is needed */
function lightest(decoder, buffer) {
  return decoder.evaluate(async (b64) => {
    const img = new Image();
    img.src = `data:image/png;base64,${b64}`;
    await img.decode();
    const canvas = document.createElement('canvas');
    canvas.width = img.width;
    canvas.height = img.height;
    const g = canvas.getContext('2d');
    g.drawImage(img, 0, 0);
    const d = g.getImageData(0, 0, canvas.width, canvas.height).data;
    const ch = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
    let hi = 0;
    for (let i = 0; i < d.length; i += 4) hi = Math.max(hi, 0.2126 * ch(d[i]) + 0.7152 * ch(d[i + 1]) + 0.0722 * ch(d[i + 2]));
    return hi;
  }, buffer.toString('base64'));
}

// ------------------------------------------------------------------ browser and pages
function headlessShell() {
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

async function launch() {
  if (process.env.QA_CHROME) return { browser: await chromium.launch({ executablePath: process.env.QA_CHROME }), label: process.env.QA_CHROME };
  // Edge ships H.264, which both videos use; Playwright's own Chromium builds may not.
  try {
    return { browser: await chromium.launch({ channel: 'msedge' }), label: 'Microsoft Edge (headless)' };
  } catch {
    const opts = headlessShell();
    return { browser: await chromium.launch(opts), label: opts.executablePath || 'Playwright Chromium' };
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitForServer(url, attempts = 50) {
  for (let i = 0; i < attempts; i += 1) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      /* not up yet */
    }
    await sleep(200);
  }
  throw new Error(`server at ${url} did not start`);
}

async function openPage(browser, contextOptions = {}, { blockVideo = false } = {}) {
  const context = await browser.newContext({ deviceScaleFactor: 1, ...contextOptions });
  const page = await context.newPage();
  const errors = [];
  const videos = [];
  page.on('console', (m) => {
    if (m.type() === 'error' && !(blockVideo && /Failed to load resource/.test(m.text()))) errors.push(m.text());
  });
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('request', (r) => { if (/\.mp4(\?|$)/.test(r.url())) videos.push(new URL(r.url()).pathname.slice(1)); });
  if (blockVideo) await page.route(/\.mp4(\?|$)/, (route) => route.abort());
  await page.addInitScript(() => {
    window.__raf = 0;
    const raf = window.requestAnimationFrame.bind(window);
    window.requestAnimationFrame = (cb) => { window.__raf += 1; return raf(cb); };
  });
  await page.goto(BASE, { waitUntil: 'load' });
  await page.evaluate(() => document.fonts.ready);
  return { context, page, errors, videos };
}

/** scroll a hero to progress p, let the scrub settle, then hold the run: a scroll event is the reader's hand */
async function gotoProgress(page, H, p, ms = 900) {
  await page.evaluate(([hid, pr]) => {
    const el = document.getElementById(hid);
    const top = el.getBoundingClientRect().top + scrollY;
    window.scrollTo({ top: Math.round(top + pr * (el.offsetHeight - innerHeight)), behavior: 'instant' });
  }, [H.id, p]);
  await page.waitForTimeout(ms);
  await page.evaluate(() => window.dispatchEvent(new Event('scroll')));
}

async function toSelector(page, sel, ms = 600) {
  await page.evaluate((q) => document.querySelector(q).scrollIntoView({ block: 'start', behavior: 'instant' }), sel);
  await page.waitForTimeout(ms);
}

function waitForVideo(page, H, timeout = 30000) {
  return page
    .waitForFunction((hid) => document.querySelector(`#${hid} .stage`).classList.contains('video-ready')
      && document.querySelector(`#${hid} .hero-video`).readyState >= 2, H.id, { timeout })
    .then(() => true, () => false);
}

function heroState(page, H) {
  return page.evaluate((hid) => {
    const root = document.getElementById(hid);
    const bands = [...root.querySelectorAll('.band')];
    const marks = [...root.querySelectorAll('.hs-mark')];
    const r = root.getBoundingClientRect();
    return {
      y: Math.round(scrollY),
      p: Math.min(1, Math.max(0, -r.top / (root.offsetHeight - innerHeight))),
      bottom: r.bottom,
      ih: innerHeight,
      time: root.querySelector('.hero-video').currentTime,
      op: bands.map((b) => parseFloat(getComputedStyle(b).opacity)),
      k: bands.map((b) => parseFloat(b.style.getPropertyValue('--k') || '0')),
      hud: root.querySelector('.hud-text').textContent,
      hudOk: root.querySelector('.hud').classList.contains('ok'),
      current: marks.findIndex((m) => m.getAttribute('aria-current') === 'step'),
      passed: marks.filter((m) => m.classList.contains('passed')).length,
      valuetext: root.querySelector('.hs-track').getAttribute('aria-valuetext'),
    };
  }, H.id);
}

const displays = (page) => page.evaluate(() => ({
  heroes: [...document.querySelectorAll('.hero-six')].map((el) => getComputedStyle(el).display),
  statics: [...document.querySelectorAll('.hero-six-static')].map((el) => getComputedStyle(el).display),
}));

const setHidden = (page, hidden) => page.evaluate((h) => {
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => h });
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (h ? 'hidden' : 'visible') });
  document.dispatchEvent(new Event('visibilitychange'));
}, hidden);

// ------------------------------------------------------------------ the inline (tap-to-play) players
function waitReady(page, id, timeout = 30000) {
  return page.waitForFunction((sid) => document.getElementById(sid).classList.contains('ready'), id, { timeout })
    .then(() => true, () => false);
}

async function advance(page, id, ms = 1200) {
  const read = () => page.evaluate((sid) => document.getElementById(sid).querySelector('.show-media > video').currentTime, id);
  const a = await read();
  await page.waitForTimeout(ms);
  return (await read()) - a;
}

// ------------------------------------------------------------------ 1. load, scrub, bands, HUD, scrollbar, legibility
async function desktopSuite(browser, H, decoder) {
  head(`${H.name} hero: load, scrub, bands, HUD and scrollbar at 1440x900`);
  const { context, page, errors, videos } = await openPage(browser, { viewport: { width: 1440, height: 900 } });
  await page.waitForTimeout(1200);
  if (H.id === 'top') {
    check(videos.length === 1 && videos[0] === H.video, 'at the top of the page only the walkthrough is requested', videos.join(', '));
  } else {
    check(!videos.includes(H.video), 'the film is not requested at the top of the page', videos.join(', ') || 'none');
    await gotoProgress(page, H, 0, 300);
  }
  const ready = await waitForVideo(page, H);
  const dur = await page.evaluate((hid) => document.querySelector(`#${hid} .hero-video`).duration, H.id);
  const lastKnot = H.knots[H.knots.length - 1][1];
  check(ready && Math.abs(dur - lastKnot) < 0.2, 'video loads, and the knots end at its length', `duration ${Number(dur).toFixed(2)} s, last knot ${lastKnot} s`);
  if (H.id !== 'top') {
    check(videos.filter((u) => u === H.video).length === 1, 'the film downloads once the reader reaches it, and only once', videos.join(', '));
  }
  const shown = await displays(page);
  check(shown.heroes.every((d) => d !== 'none') && shown.statics.every((d) => d === 'none'), 'desktop gets both scroll heroes', JSON.stringify(shown));

  for (let i = 0; i < H.bands.length; i += 1) {
    const p = plateauMid(H.bands, i);
    await gotoProgress(page, H, p, 1100);
    const st = await heroState(page, H);
    const want = timeAt(H.knots, p);
    const rest = Math.max(...st.op.filter((_, n) => n !== i));
    check(st.op[i] > 0.98 && st.k[i] > 0.98 && rest < 0.02, `band ${i + 1} arrives alone on its plateau`,
      `p=${p.toFixed(3)} op ${st.op[i].toFixed(2)} k ${st.k[i].toFixed(2)}, others max ${rest.toFixed(2)}`);
    check(Math.abs(st.time - want) < 0.3, `band ${i + 1} sits on its video moment`, `t=${st.time.toFixed(2)} s, knots say ${want.toFixed(2)} s`);
    check(st.hud === HUD[i] && st.hudOk === (i === H.bands.length - 1), `band ${i + 1} HUD reads ${HUD[i]}`, `${st.hud}${st.hudOk ? ' (ok)' : ''}`);
    check(st.current === i && st.passed === i, `band ${i + 1} lights its scrollbar mark`, `mark ${st.current}, ${st.passed} passed, "${st.valuetext}"`);
    await page.screenshot({ path: path.join(SHOTS, `${H.shot}-band${i + 1}.png`) });
  }

  await gotoProgress(page, H, plateauMid(H.bands, 3), 900);
  const rest = await page.evaluate(async (hid) => {
    const video = document.querySelector(`#${hid} .hero-video`);
    let seeks = 0;
    const onSeek = () => { seeks += 1; };
    video.addEventListener('seeking', onSeek);
    await new Promise((r) => setTimeout(r, 150));
    const raf0 = window.__raf;
    await new Promise((r) => setTimeout(r, 1000));
    video.removeEventListener('seeking', onSeek);
    return { frames: window.__raf - raf0, seeks };
  }, H.id);
  /* seeks are gated one at a time, so a queued seek can still land after the loop itself has rested */
  check(rest.frames <= 2 && rest.seeks <= 1, 'the scrub loop rests while the reader holds still', `${rest.frames} rAF calls, ${rest.seeks} queued seek in 1 s`);

  for (let i = H.bands.length - 1; i >= 1; i -= 1) {
    await gotoProgress(page, H, H.bands[i].a - 0.006, 900);
    const st = await heroState(page, H);
    check(st.op[i] < 0.02 && st.k[i] < 0.02, `band ${i + 1} reverses on the way back up`, `op ${st.op[i].toFixed(2)} k ${st.k[i].toFixed(2)}`);
  }

  head(`${H.name} hero: worst-pixel legibility, floor ${LEGIBILITY_FLOOR}:1`);
  const TEXT_SEL = '.band-kicker, h1, h2, .bandline, .sub, .cta';
  for (let i = 0; i < H.bands.length; i += 1) {
    const [s, e] = plateau(H.bands, i);
    const worst = {};
    for (const frac of [0.1, 0.5, 0.9]) {
      const p = s + (e - s) * frac;
      await gotoProgress(page, H, p, 800);
      const boxes = await page.evaluate(([hid, n, sel]) => {
        const band = document.querySelectorAll(`#${hid} .band`)[n];
        const out = [];
        for (const [label, q] of [['kicker', '.band-kicker'], ['headline', 'h1, h2, .bandline'], ['sub', '.sub']]) {
          const el = band.querySelector(q);
          if (!el) continue;
          const r = el.getBoundingClientRect();
          const x = Math.max(0, Math.floor(r.left));
          const y = Math.max(0, Math.floor(r.top));
          out.push({ label, color: getComputedStyle(el).color,
            clip: { x, y, width: Math.min(Math.ceil(r.width), innerWidth - x), height: Math.min(Math.ceil(r.height), innerHeight - y) } });
        }
        band.querySelectorAll(sel).forEach((el) => { el.style.visibility = 'hidden'; });
        return out;
      }, [H.id, i, TEXT_SEL]);
      for (const box of boxes) {
        if (box.clip.width < 4 || box.clip.height < 4) continue;
        const bg = await lightest(decoder, await page.screenshot({ clip: box.clip }));
        const ratio = contrast(luminance(parseRgb(box.color)), bg);
        if (!worst[box.label] || ratio < worst[box.label].ratio) worst[box.label] = { ratio, p };
      }
      await page.evaluate(([hid, n, sel]) => {
        document.querySelectorAll(`#${hid} .band`)[n].querySelectorAll(sel).forEach((el) => { el.style.visibility = ''; });
      }, [H.id, i, TEXT_SEL]);
    }
    for (const [label, w] of Object.entries(worst)) {
      check(w.ratio >= LEGIBILITY_FLOOR, `band ${i + 1} ${label}`, `${w.ratio.toFixed(2)}:1 worst, at p=${w.p.toFixed(3)}`);
    }
  }

  // the HUD chip and the scrollbar labels sit over live footage: sample plateaus and the moves between them
  const points = [];
  for (let i = 0; i < H.bands.length; i += 1) {
    points.push(plateauMid(H.bands, i));
    if (i < H.bands.length - 1) points.push((H.bands[i].b + H.bands[i + 1].a) / 2);
  }
  let hudWorst = { ratio: Infinity, p: 0 };
  let markWorst = { ratio: Infinity, p: 0, label: '' };
  for (const p of points) {
    await gotoProgress(page, H, p, 800);
    const boxes = await page.evaluate((hid) => {
      const root = document.getElementById(hid);
      const hud = root.querySelector('.hud');
      const r = hud.getBoundingClientRect();
      const out = [{ kind: 'hud', label: 'HUD', color: getComputedStyle(hud).color,
        clip: { x: Math.ceil(r.left) + 2, y: Math.ceil(r.top) + 2, width: Math.floor(r.width) - 4, height: Math.floor(r.height) - 4 } }];
      hud.querySelectorAll('*').forEach((el) => { el.style.visibility = 'hidden'; });
      hud.style.color = 'transparent';
      hud.style.textShadow = 'none';
      root.querySelectorAll('.hs-mark').forEach((m) => {
        const lab = m.querySelector('.hs-label');
        if (!lab || !lab.textContent.trim()) return;
        const lr = lab.getBoundingClientRect();
        out.push({ kind: 'mark', label: lab.textContent.trim(), color: getComputedStyle(m).color,
          clip: { x: Math.floor(lr.left), y: Math.floor(lr.top), width: Math.ceil(lr.width), height: Math.ceil(lr.height) } });
        lab.style.visibility = 'hidden';
      });
      return out;
    }, H.id);
    for (const box of boxes) {
      if (box.clip.width < 4 || box.clip.height < 4) continue;
      const bg = await lightest(decoder, await page.screenshot({ clip: box.clip }));
      const ratio = contrast(luminance(parseRgb(box.color)), bg);
      if (box.kind === 'hud' && ratio < hudWorst.ratio) hudWorst = { ratio, p };
      if (box.kind === 'mark' && ratio < markWorst.ratio) markWorst = { ratio, p, label: box.label };
    }
    await page.evaluate((hid) => {
      const root = document.getElementById(hid);
      const hud = root.querySelector('.hud');
      hud.querySelectorAll('*').forEach((el) => { el.style.visibility = ''; });
      hud.style.color = '';
      hud.style.textShadow = '';
      root.querySelectorAll('.hs-label').forEach((el) => { el.style.visibility = ''; });
    }, H.id);
  }
  check(hudWorst.ratio >= LEGIBILITY_FLOOR, 'HUD chip over the footage', `${hudWorst.ratio.toFixed(2)}:1 worst, at p=${hudWorst.p.toFixed(3)} (${points.length} samples)`);
  check(markWorst.ratio >= LEGIBILITY_FLOOR, 'scrollbar labels over the footage', `${markWorst.ratio.toFixed(2)}:1 worst (mark ${markWorst.label}), at p=${markWorst.p.toFixed(3)}`);

  check(errors.length === 0, 'zero console errors at 1440x900', errors.slice(0, 2).join(' | '));
  await context.close();
}

// ------------------------------------------------------------------ 2. full-screen, framed layout
async function fitSuite(browser) {
  head('both heroes: full-screen framed layout at common desktop sizes');
  for (const viewport of FIT_SIZES) {
    const label = `${viewport.width}x${viewport.height}`;
    const { context, page, errors } = await openPage(browser, { viewport });
    for (const H of HEROES) {
      const problems = [];
      for (const i of [0, 3, 6]) {
        await gotoProgress(page, H, plateauMid(H.bands, i), 700);
        const m = await page.evaluate(([hid, n]) => {
          const R = (r) => ({ t: r.top, b: r.bottom, l: r.left, r: r.right, w: r.width, h: r.height });
          const root = document.getElementById(hid);
          const box = (sel) => R(root.querySelector(sel).getBoundingClientRect());
          const band = root.querySelectorAll('.band')[n];
          const parts = [...band.querySelectorAll('.band-kicker, h1, h2, .bandline, .sub, .cta')].map((el) => R(el.getBoundingClientRect()));
          const frame = box('.hero-frame');
          const hud = box('.hud');
          const sb = box('.hero-scrollbar');
          return {
            con: box('.console'), frame, hud, sb, laneBottom: box('.lane').b, parts,
            navBottom: document.querySelector('.nav').getBoundingClientRect().bottom,
            maxRight: Math.max(frame.r, hud.r, sb.r, ...parts.map((pr) => pr.r)),
            w: innerWidth, h: innerHeight,
          };
        }, [H.id, i]);
        const tag = `band ${i + 1}`;
        if (i === 0) {
          /* the footage fills the height and the width, except on a window wider than 16:9, where it keeps
             its shape (never cropped into the cards) and centres itself */
          const wantW = Math.min(m.w, (m.h * 16) / 9);
          if (Math.abs(m.con.h - m.h) > 1 || Math.abs(m.con.t) > 1) problems.push(`footage ${Math.round(m.con.h)} tall at ${Math.round(m.con.t)}, not the full height`);
          if (Math.abs(m.con.w - wantW) > 2) problems.push(`footage ${Math.round(m.con.w)} wide, expected ${Math.round(wantW)}`);
          if (Math.abs(m.con.l + m.con.r - m.w) > 2) problems.push('footage is not centred');
          if (m.frame.t < m.navBottom - 1) problems.push(`frame top sits ${Math.round(m.navBottom - m.frame.t)} px under the nav`);
          if (m.frame.l < 0 || m.frame.r > m.w || m.frame.b > m.h) problems.push('frame runs off the screen');
          if (m.hud.l < m.frame.l || m.hud.t < m.frame.t || m.hud.r > m.frame.r) problems.push('HUD sits outside the frame');
          if (m.sb.t < m.frame.t || m.sb.b > m.frame.b || m.sb.r > m.frame.r) problems.push('scrollbar sits outside the frame');
        }
        for (const pr of m.parts) {
          if (pr.b > m.laneBottom + 1 || pr.b > m.frame.b) problems.push(`${tag} caption runs below its lane or the frame`);
          if (pr.l < m.sb.r && pr.r > m.sb.l && pr.t < m.sb.b && pr.b > m.sb.t) problems.push(`${tag} caption runs into the scrollbar`);
        }
        if (m.maxRight > m.w + 1) problems.push(`${tag} runs past the screen edge (${Math.round(m.maxRight)} of ${m.w})`);
      }
      check(problems.length === 0, `${H.name} hero fits at ${label}`, [...new Set(problems)].join('; '));
      if (viewport.width === 1280 && viewport.height === 720) {
        await gotoProgress(page, H, plateauMid(H.bands, 3), 600);
        await page.screenshot({ path: path.join(SHOTS, `${H.shot}-${label}.png`) });
      }
    }
    check(errors.length === 0, `zero console errors at ${label}`, errors.slice(0, 2).join(' | '));
    await context.close();
  }
}

// ------------------------------------------------------------------ 3. the five static gates, with tap to play
async function gateSuite(browser) {
  head('both heroes: the five static gates');
  const gates = [
    ['phone 375x812', { viewport: { width: 375, height: 812 }, hasTouch: true }, true],
    ['phone 375x667', { viewport: { width: 375, height: 667 }, hasTouch: true }, true],
    ['portrait tablet 820x1180', { viewport: { width: 820, height: 1180 }, hasTouch: true }, true],
    ['landscape phone 740x420', { viewport: { width: 740, height: 420 }, hasTouch: true }, true],
    ['reduced motion 1440x900', { viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' }, true],
    ['desktop 1280x800', { viewport: { width: 1280, height: 800 } }, false],
  ];
  for (const [label, options, wantStatic] of gates) {
    const { context, page, errors, videos } = await openPage(browser, options);
    await page.waitForTimeout(1500);
    const st = await page.evaluate(() => {
      const players = ['heroStaticPlayer', 'filmStaticPlayer'].map((id) => document.getElementById(id));
      return {
        heroes: [...document.querySelectorAll('.hero-six')].map((el) => getComputedStyle(el).display !== 'none'),
        statics: [...document.querySelectorAll('.hero-six-static')].map((el) => getComputedStyle(el).display !== 'none'),
        posters: players.map((pl) => pl.querySelector('.poster').style.backgroundImage),
        tap: players.map((pl) => { const b = pl.querySelector('.show-big'); return !b.hidden && b.getBoundingClientRect().width > 0; }),
        right: Math.max(0, ...[...document.querySelectorAll('.hero-six-static .wrap, .hero-six-static h1, .hero-six-static h2, .hero-six-static .sub, .hero-six-static .cta, .hero-six-static .show-media, .hero-six-static .show-bar')]
          .map((el) => el.getBoundingClientRect().right)),
        doc: document.documentElement.scrollWidth,
        w: innerWidth,
      };
    });
    const isStatic = st.statics.every(Boolean) && !st.heroes.some(Boolean);
    const isScrub = st.heroes.every(Boolean) && !st.statics.some(Boolean);
    check(wantStatic ? isStatic : isScrub, `gate: ${label}`, wantStatic ? (isStatic ? 'static versions' : JSON.stringify(st)) : (isScrub ? 'scroll heroes' : JSON.stringify(st)));
    if (wantStatic) {
      check(videos.length === 0, `  no video downloaded on ${label}`, videos.join(', '));
      check(st.posters[0].includes(HEROES[0].ending) && st.posters[1].includes(HEROES[1].ending) && st.tap.every(Boolean),
        '  both static versions show their ending frame with a tap-to-play button', st.posters.join(' | '));
      check(st.right <= st.w + 1, '  nothing in the static versions runs past the screen edge', `right edge ${Math.round(st.right)} of ${st.w}`);
      await page.screenshot({ path: path.join(SHOTS, `hero-full-static-${label.replace(/[^a-z0-9]+/gi, '-')}.png`) });
      if (label === 'phone 375x812') {
        for (const H of HEROES) {
          await toSelector(page, `#${H.staticId}`, 300);
          await page.evaluate((sid) => document.querySelector(`#${sid} .show-big`).click(), H.staticId);
          const tapped = await waitReady(page, H.staticId);
          const d = await advance(page, H.staticId, 1200);
          check(tapped && d > 0.4 && videos.filter((u) => u === H.video).length === 1,
            `  tapping play downloads the ${H.name} once and plays it`, `+${d.toFixed(2)} s; ${videos.join(', ')}`);
        }
      }
    }
    check(st.doc <= st.w + 1, `  no sideways scroll on ${label}`, `${st.doc} / ${st.w}`);
    check(errors.length === 0, `  zero console errors on ${label}`, errors.slice(0, 2).join(' | '));
    await context.close();
  }
}

// ------------------------------------------------------------------ 4. live resize, live reduced motion, no video
async function liveSuite(browser) {
  const H = HEROES[0];
  head('walkthrough hero: live resize, reduced motion flipped live, video blocked');
  const band3 = plateauMid(H.bands, 2);
  {
    const { context, page, errors } = await openPage(browser, { viewport: { width: 1440, height: 900 } });
    await waitForVideo(page, H);
    await gotoProgress(page, H, 0.5, 700);
    await page.setViewportSize({ width: 375, height: 812 });
    await page.waitForTimeout(800);
    const narrow = await displays(page);
    check(narrow.heroes.every((d) => d === 'none') && narrow.statics.every((d) => d !== 'none'), 'live resize to a phone swaps in the static versions', JSON.stringify(narrow));
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.waitForTimeout(800);
    await gotoProgress(page, H, band3, 1100);
    const back = await heroState(page, H);
    check(back.op[2] > 0.98 && Math.abs(back.time - timeAt(H.knots, band3)) < 0.3, 'resizing back re-arms the scrub',
      `band 3 op ${back.op[2].toFixed(2)}, t=${back.time.toFixed(2)} s`);
    check(errors.length === 0, 'zero console errors through the resize', errors.slice(0, 2).join(' | '));
    await context.close();
  }
  {
    const { context, page, errors } = await openPage(browser, { viewport: { width: 1440, height: 900 }, reducedMotion: 'no-preference' });
    await waitForVideo(page, H);
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.waitForTimeout(900);
    const pinned = await page.evaluate(() => ({
      heroes: [...document.querySelectorAll('.hero-six')].map((el) => getComputedStyle(el).display),
      rvAllIn: [...document.querySelectorAll('.rv')].every((el) => el.classList.contains('in')),
    }));
    check(pinned.heroes.every((d) => d === 'none') && pinned.rvAllIn, 'flip IN: static versions, every entrance pinned final', JSON.stringify(pinned));
    await page.emulateMedia({ reducedMotion: 'no-preference' });
    await page.waitForTimeout(900);
    await gotoProgress(page, H, band3, 1100);
    const back = await heroState(page, H);
    check(back.op[2] > 0.98, 'flip back OUT re-arms the scrub', `band 3 op ${back.op[2].toFixed(2)}, t=${back.time.toFixed(2)} s`);
    check(errors.length === 0, 'zero console errors through the flips', errors.slice(0, 2).join(' | '));
    await context.close();
  }
  {
    const { context, page, errors } = await openPage(browser, { viewport: { width: 1440, height: 900 } }, { blockVideo: true });
    const failed = await page
      .waitForFunction(() => document.querySelector('#top .stage').classList.contains('video-failed'), null, { timeout: 25000 })
      .then(() => true, () => false);
    const st = await page.evaluate(() => ({
      poster: document.querySelector('#top .poster').style.backgroundImage,
      chev: !!document.querySelector('#top .chev'),
      band1: parseFloat(getComputedStyle(document.querySelector('#top .band')).opacity),
    }));
    check(failed && st.poster.includes(H.poster) && st.chev && st.band1 > 0.98, 'video blocked: poster, scroll cue and first caption stand', JSON.stringify(st));
    await gotoProgress(page, H, plateauMid(H.bands, 3), 900);
    const mid = await heroState(page, H);
    check(mid.op[3] > 0.98 && mid.hud === HUD[3] && mid.current === 3, 'video blocked: captions, HUD and scrollbar still follow the scroll',
      `band 4 op ${mid.op[3].toFixed(2)}, HUD ${mid.hud}, mark ${mid.current}`);
    await page.screenshot({ path: path.join(SHOTS, 'hero-full-no-video.png') });
    check(errors.length === 0, 'zero console errors without the video', errors.slice(0, 2).join(' | '));
    await context.close();
  }
}

// ------------------------------------------------------------------ 5. the flick test
async function flickSuite(browser) {
  const runs = [[HEROES[0], DESKTOPS[0]], [HEROES[0], DESKTOPS[1]], [HEROES[1], DESKTOPS[0]]];
  for (const [H, viewport] of runs) {
    head(`${H.name} hero: flick test at ${viewport.width}x${viewport.height}, a 400 ms beat between flicks`);
    for (const step of [120, 240, 360]) {
      const { context, page } = await openPage(browser, { viewport });
      await page.waitForTimeout(1500);
      const full = await page.evaluate(async ([hid, st]) => {
        const root = document.getElementById(hid);
        let y = Math.round(root.getBoundingClientRect().top + scrollY);
        window.scrollTo({ top: y, behavior: 'instant' });
        await new Promise((r) => setTimeout(r, 800));
        const bands = [...root.querySelectorAll('.band')];
        const counts = bands.map(() => 0);
        const steps = Math.ceil((root.offsetHeight - innerHeight) / st);
        for (let i = 0; i <= steps; i += 1) {
          if (i) { y += st; window.scrollTo({ top: y, behavior: 'instant' }); }
          await new Promise((r) => setTimeout(r, 400));
          bands.forEach((b, n) => { if (parseFloat(getComputedStyle(b).opacity) > 0.92) counts[n] += 1; });
        }
        return counts;
      }, [H.id, step]);
      if (step === 120) {
        const short = full.map((c, n) => (c < 5 ? `band ${n + 1} (${c})` : null)).filter(Boolean);
        check(short.length === 0, '120 px: every beat readable for 5+ flicks', short.length ? short.join(', ') : full.join(', '));
      }
      const skipped = full.map((c, n) => (c === 0 ? n + 1 : null)).filter(Boolean);
      check(skipped.length === 0, `${step} px: no beat skippable`, skipped.length ? `skipped ${skipped.join(', ')}` : full.join(', '));
      await context.close();
    }
  }
}

// ------------------------------------------------------------------ 6. the run: by itself, and the reader takes over
const clickMark = (page, H, i) => page.evaluate(([hid, n]) => document.querySelectorAll(`#${hid} .hs-mark`)[n].click(), [H.id, i]);

async function autorunSuite(browser, H) {
  head(`${H.name} hero: it runs by itself and the reader takes over, at 1440x900`);
  const { context, page, errors } = await openPage(browser, { viewport: { width: 1440, height: 900 } });
  if (H.id !== 'top') await gotoProgress(page, H, 0, 300);
  const ready = await waitForVideo(page, H);
  const holdBand = H.id === 'top' ? 1 : 0;
  const trace = await page.evaluate(async ([hid, bi]) => {
    const root = document.getElementById(hid);
    const band = root.querySelectorAll('.band')[bi];
    const out = [];
    const t0 = performance.now();
    while (performance.now() - t0 < 10500) {
      out.push({ t: performance.now() - t0, y: scrollY, op: parseFloat(getComputedStyle(band).opacity), hud: root.querySelector('.hud-text').textContent });
      await new Promise((r) => setTimeout(r, 100));
    }
    return out;
  }, [H.id, holdBand]);
  const moved = trace[trace.length - 1].y - trace[0].y;
  check(ready && moved > 300, 'it plays by itself: the page moves along the hero', `scrollY ${Math.round(trace[0].y)} to ${Math.round(trace[trace.length - 1].y)}`);
  let run = 0;
  let best = 0;
  let hudOk = true;
  for (let i = 1; i < trace.length; i += 1) {
    if (trace[i].op > 0.92) {
      run += trace[i].t - trace[i - 1].t;
      best = Math.max(best, run);
      if (trace[i].hud !== HUD[holdBand]) hudOk = false;
    } else run = 0;
  }
  check(best >= 2500 && hudOk, `a caption holds long enough to read (band ${holdBand + 1}), and the HUD follows`,
    `${(best / 1000).toFixed(1)} s at full opacity, HUD ${hudOk ? HUD[holdBand] : 'wrong'}`);

  await page.mouse.move(700, 400);
  const w0 = await heroState(page, H);
  await page.mouse.wheel(0, 600);
  await page.waitForTimeout(400);   /* the browser animates a wheel scroll; let it land before reading */
  const w1 = await heroState(page, H);
  await page.waitForTimeout(700);
  const w2 = await heroState(page, H);
  await page.waitForTimeout(1500);
  const w3 = await heroState(page, H);
  check(w1.y - w0.y > 450 && Math.abs(w2.y - w1.y) <= 12 && w3.y > w2.y + 20,
    'a wheel scroll moves it from where it is, holds while the reader is there, then runs on from the new place',
    `before ${w0.y}, after the wheel ${w1.y}, holding ${w2.y}, running ${w3.y}`);
  /* the screenshot waits until after the timed window: it takes long enough to outlast the hold */
  await page.screenshot({ path: path.join(SHOTS, `${H.shot}-1440x900.png`) });

  const u0 = await heroState(page, H);
  await page.mouse.wheel(0, -600);
  await page.waitForTimeout(250);
  const u1 = await heroState(page, H);
  await page.waitForTimeout(2300);
  const u2 = await heroState(page, H);
  check(u0.y - u1.y > 450 && u2.y > u1.y + 20, 'scrolling back up moves it back from where it is, and it runs forward again from there',
    `before ${u0.y}, after the wheel ${u1.y}, running ${u2.y}`);

  await clickMark(page, H, 3);
  await page.waitForTimeout(350);
  const j1 = await heroState(page, H);
  await page.waitForTimeout(1600);
  const j2 = await heroState(page, H);
  check(Math.abs(j1.p - STARTS[3]) < 0.01 && j2.hud === 'REVIEW' && j2.current === 3 && j2.y > j1.y,
    'a scrollbar mark jumps to its stage and the run carries on from there', `p ${j1.p.toFixed(3)}, then y ${j1.y} to ${j2.y}, HUD ${j2.hud}`);

  const tb = await page.locator(`#${H.id} .hs-track`).boundingBox();
  const tx = tb.x + tb.width / 2;
  await page.mouse.click(tx, tb.y + tb.height * 0.5);
  await page.waitForTimeout(300);
  const c1 = await heroState(page, H);
  check(Math.abs(c1.p - 0.5) < 0.01, 'a click on the scrollbar line moves the hero there', `p ${c1.p.toFixed(3)}`);
  await page.mouse.move(tx, tb.y + tb.height * 0.2);
  await page.mouse.down();
  for (let k = 1; k <= 12; k += 1) {
    await page.mouse.move(tx, tb.y + tb.height * (0.2 + 0.6 * (k / 12)));
    await page.waitForTimeout(30);
  }
  await page.mouse.up();
  await page.waitForTimeout(300);
  const d1 = await heroState(page, H);
  check(Math.abs(d1.p - 0.8) < 0.01, 'dragging the scrollbar scrubs the hero', `p ${d1.p.toFixed(3)}`);
  await page.focus(`#${H.id} .hs-track`);
  const k0 = await heroState(page, H);
  await page.keyboard.press('ArrowDown');
  await page.waitForTimeout(300);
  const k1 = await heroState(page, H);
  check(Math.abs(k1.p - k0.p - 0.02) < 0.004 && /Stage|Fixed/.test(k1.valuetext), 'ArrowDown on the scrollbar steps forward, with a spoken stage',
    `p ${k0.p.toFixed(3)} to ${k1.p.toFixed(3)}, "${k1.valuetext}"`);

  await clickMark(page, H, 6);
  await page.waitForTimeout(5200);
  const e1 = await heroState(page, H);
  await page.waitForTimeout(1500);
  const e2 = await heroState(page, H);
  check(e1.p > 0.998 && Math.abs(e1.bottom - e1.ih) < 2 && e2.y === e1.y && e1.hud === 'FIXED',
    'the run stops on its settle beat without scrolling past the hero', `p ${e1.p.toFixed(3)}, hero bottom ${Math.round(e1.bottom)} of ${e1.ih}, HUD ${e1.hud}`);

  await page.mouse.wheel(0, -900);
  await page.waitForTimeout(300);
  const b0 = await heroState(page, H);
  await page.waitForTimeout(2400);
  const b1 = await heroState(page, H);
  check(b1.y > b0.y + 20, 'scrolling back into it after the end runs it on from there', `y ${b0.y} to ${b1.y}`);

  await setHidden(page, true);
  await page.waitForTimeout(300);
  const h0 = await heroState(page, H);
  await page.waitForTimeout(1000);
  const h1 = await heroState(page, H);
  await setHidden(page, false);
  await page.waitForTimeout(800);
  const h2 = await heroState(page, H);
  check(h1.y === h0.y && h2.y > h1.y, 'a hidden tab stops it, and it runs on when the tab returns', `hidden ${h0.y} to ${h1.y}; back ${h2.y}`);

  await toSelector(page, H.after, 400);
  const p0 = await heroState(page, H);
  await page.waitForTimeout(3000);
  const p1 = await heroState(page, H);
  check(p1.y === p0.y, 'a reader further down the page is never pulled back', `scrollY ${p0.y} to ${p1.y}`);
  check(errors.length === 0, 'zero console errors while it runs', errors.slice(0, 2).join(' | '));
  await context.close();
}

async function autorunSmoke(browser) {
  const H = HEROES[0];
  head('walkthrough hero: 1280x800 smoke run');
  const { context, page, errors } = await openPage(browser, { viewport: { width: 1280, height: 800 } });
  await waitForVideo(page, H);
  await page.waitForTimeout(2600);
  const a = await heroState(page, H);
  await page.waitForTimeout(1500);
  const b = await heroState(page, H);
  check(b.y > a.y, 'runs by itself at 1280x800', `y ${a.y} to ${b.y}`);
  check(errors.length === 0, 'zero console errors at 1280x800', errors.slice(0, 2).join(' | '));
  await context.close();
}

// ------------------------------------------------------------------ 7. the copy gate
function copyGate() {
  head('copy gate: site/index.html');
  const lines = html.split('\n');
  const hits = (re) => lines.flatMap((line, n) => (re.test(line) ? [`L${n + 1}`] : []));
  const dashes = hits(/—|&mdash;/);
  check(dashes.length === 0, 'zero em dashes', dashes.join(' '));
  const stock = hits(/\b(leverage|seamless(ly)?|empower(s|ing)?|unlock(s|ing)?|robust|actionable|data-driven|solutions)\b/i);
  check(stock.length === 0, 'zero stock words', stock.join(' '));
  const tells = hits(/\b(delve|elevate|game[- ]chang|cutting[- ]edge|next[- ]level|revolutioni[sz]|supercharg|world[- ]class|best[- ]in[- ]class|unleash|effortless|transformative|synerg|paradigm|holistic|state[- ]of[- ]the[- ]art|look no further|in today's|harness(es|ing)? the|streamlin)/i);
  check(tells.length === 0, 'AI-tell sweep clean', tells.join(' '));
  const flow = fs.readFileSync(path.join(SITE, 'content', 'flow.js'), 'utf8');
  const copy = [...HEROES[0].block.matchAll(/<span class="vh">([^<]+)<\/span>|<p class="sub">([^<]+)<\/p>/g)].map((m) => m[1] || m[2]);
  const missing = copy.filter((t) => !flow.includes(t) && !flow.includes(t.replace(/\.$/, '')));
  check(copy.length === 14 && missing.length === 0, 'walkthrough captions are verbatim from content/flow.js',
    missing.length ? `not in flow.js: ${missing.join(' / ')}` : `${copy.length} lines`);
  const absent = FILM_COPY.filter((t) => !HEROES[1].block.includes(t));
  check(absent.length === 0, 'film captions ship verbatim', absent.join(' / ') || `${FILM_COPY.length} lines`);
  const markLabels = HEROES.flatMap((H) => [...H.block.matchAll(/aria-label="Stage \d+ ([^"]+)"/g)].map((m) => m[1]));
  const staticLabels = HEROES.flatMap((H) => [...block(`id="${H.staticId}"`, '</section>').matchAll(/<b>\d+<\/b>([^<]+)<\/button>/g)].map((m) => m[1]));
  const labels = [...markLabels, ...staticLabels];
  const off = [...new Set(labels)].filter((l) => !flow.includes(`label: '${l}'`));
  check(labels.length === 24 && off.length === 0, 'stage labels on both heroes and both static versions match content/flow.js',
    off.join(', ') || `${labels.length} labels`);
}

// ------------------------------------------------------------------ run
async function main() {
  fs.mkdirSync(SHOTS, { recursive: true });
  for (const H of HEROES) {
    if (H.bands.length !== 7) throw new Error(`expected 7 bands in the ${H.name} hero, found ${H.bands.length}`);
  }
  const server = spawn('python', [path.join(repo, 'site-review', 'serve.py'), String(PORT)], { cwd: repo, stdio: 'ignore' });
  const { browser, label } = await launch();
  console.log(`browser: ${label}`);
  try {
    await waitForServer(BASE);
    const decoder = await browser.newPage();
    if (SUITES.has('copy')) copyGate();
    if (SUITES.has('desktop')) for (const H of HEROES) await desktopSuite(browser, H, decoder);
    if (SUITES.has('fit')) await fitSuite(browser);
    if (SUITES.has('gates')) await gateSuite(browser);
    if (SUITES.has('live')) await liveSuite(browser);
    if (SUITES.has('flick')) await flickSuite(browser);
    if (SUITES.has('autorun')) {
      for (const H of HEROES) await autorunSuite(browser, H);
      await autorunSmoke(browser);
    }
  } finally {
    await browser.close();
    server.kill();
  }

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${'='.repeat(60)}`);
  console.log(`  ${results.length - failed.length} passed, ${failed.length} failed`);
  console.log('  screenshots in site-review/shots/hero-full-* and film-hero-*');
  console.log('='.repeat(60));
  if (failed.length) {
    console.log('\nFAILURES:');
    failed.forEach((r) => console.log(`  - [${r.section}] ${r.name}  ${r.detail}`));
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
