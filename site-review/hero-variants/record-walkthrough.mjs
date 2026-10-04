/**
 * Records the site's six-stage walkthrough as a 1920x1080 frame sequence for the full-screen hero video.
 *
 *   node site-review/hero-variants/record-walkthrough.mjs
 *
 * The walkthrough section is parked in index.html, so the page is served with the section and its
 * script un-parked in the response only (page.route); the site's files are not changed. The frame is
 * made full-bleed with an injected stylesheet, and the camera is held close: each stage's card fills
 * most of the frame height with its neighbours at the edges, and only the closing beat pulls back to
 * the whole chain. Smoothness comes from slowing the page's animation timeline
 * (CDP Animation.setPlaybackRate) and capturing at a fixed period, so every frame sits exactly 1/30 s
 * of animation time after the last one.
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const FRAMES = path.join(repo, '.tmp', 'hero-variants', 'walkthrough-frames');
const TIMELINE = path.join(repo, 'site-review', 'hero-variants', 'walkthrough-timeline.json');
const PORT = 8111;
const BASE = `http://127.0.0.1:${PORT}/`;
const W = 1920;
const H = 1080; // the hero plays this full screen, covering the viewport
const FPS = 30;
const RATE = 0.05; // animation time runs at 5% of real time while frames are captured
const PERIOD_MS = 1000 / FPS / RATE; // real time between frames

// Timeline in frames at 30 fps: rest on stage 01, a camera move plus a hold per stage,
// then the pull back to the whole chain and a rest on it.
const OPEN_REST = Math.round(0.8 * FPS);
const MOVE = Math.round(0.9 * FPS);
const HOLD = Math.round(1.4 * FPS);
const PULLBACK = Math.round(0.9 * FPS);
const CLOSE_REST = Math.round(1.5 * FPS);

// The hero plays full screen with the nav over its top edge and the captions over its lower part, so
// the camera frames everything inside the safe area between the two. The active card gets this much
// air above and below and never more than this share of the frame width, so the done card before it
// and the next card after it stay in view. The chain keeps wide side margins because a 16:10 screen
// crops about 5% off each side of a 16:9 video.
const SAFE_TOP = 0.085;
const SAFE_BOTTOM = 0.3;
const CARD_MARGIN_Y = 28;
const CARD_MAX_SHARE_W = 0.58;
const CHAIN_MARGIN_X = 130;

const CAPTURE_CSS = `
  html, body { overflow: hidden !important; background: #070605 !important; }
  .skip, .nav, .env, footer, noscript, .hero, .hero-static { display: none !important; }
  main > :not(#flow) { display: none !important; }
  #flow { padding: 0 !important; margin: 0 !important; }
  #flowRoot > :not(.flow) { display: none !important; }
  .rv .part { opacity: 1 !important; transform: none !important; }
  .flow { margin: 0 !important; }
  .flow-controls, .flow-now, .flow-done { display: none !important; }
  .flow-frame { position: fixed !important; inset: 0 !important; width: 100vw !important; height: 100vh !important;
                border: 0 !important; box-shadow: none !important; z-index: 5; }
  .flow-frame.ticked::before, .flow-frame.ticked::after { display: none !important; }
`;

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

/** index.html with the parked walkthrough section and its script tag switched back on */
async function unparkedPage() {
  const html = await (await fetch(BASE)).text();
  const section = /<!--\s*(<section class="sec flow-sec" id="flow"[\s\S]*?<\/section>)\s*-->/;
  const script = /<!--\s*(<script src="content\/flow\.js"><\/script>)[^>]*-->/;
  if (!section.test(html) || !script.test(html)) throw new Error('parked walkthrough markers not found in index.html');
  return html.replace(section, '$1').replace(script, '$1');
}

/** installs the close camera in the page: window.__closeOn(i) and window.__chain() */
function installCamera(opts) {
  const { safeTop, safeBottom, marginY, maxShareW, chainMarginX } = opts;
  const safeH = () => frame.clientHeight * (1 - safeTop - safeBottom);
  const frame = document.querySelector('.flow-frame');
  const track = document.querySelector('.flow-track');
  const items = [...track.querySelectorAll('.flow-item')];
  const boxOf = (list) => {
    const x = Math.min(...list.map((li) => li.offsetLeft));
    const y = Math.min(...list.map((li) => li.offsetTop));
    return {
      x, y,
      w: Math.max(...list.map((li) => li.offsetLeft + li.offsetWidth)) - x,
      h: Math.max(...list.map((li) => li.offsetTop + li.offsetHeight)) - y,
    };
  };
  let want = null;
  let busy = false;
  // the renderer re-places its own camera on every click; this puts the close camera straight back
  // in the same task, so the CSS transition runs from the old framing to the close one
  const apply = () => {
    if (!want || busy) return;
    busy = true;
    if (track.style.transform !== want.norm) {
      track.style.transform = want.t;
      want.norm = track.style.transform;
    }
    if (track.style.getPropertyValue('--flow-inv').trim() !== want.inv) track.style.setProperty('--flow-inv', want.inv);
    observer.takeRecords();
    busy = false;
  };
  const observer = new MutationObserver(apply);
  observer.observe(track, { attributes: true, attributeFilter: ['style'] });
  const aim = (box, scale) => {
    const fw = frame.clientWidth;
    const fh = frame.clientHeight;
    const x = fw / 2 - scale * (box.x + box.w / 2);
    const y = (fh * (safeTop + 1 - safeBottom)) / 2 - scale * (box.y + box.h / 2);
    want = { t: `translate3d(${x.toFixed(2)}px, ${y.toFixed(2)}px, 0px) scale(${scale.toFixed(4)})`, inv: Math.min(1 / scale, 3).toFixed(3) };
    apply();
    return { scale: +scale.toFixed(3), card: [box.w, box.h] };
  };
  window.__closeOn = (i) => {
    const box = boxOf([items[i]]);
    return aim(box, Math.min((safeH() - 2 * marginY) / box.h, (frame.clientWidth * maxShareW) / box.w));
  };
  window.__chain = () => {
    const box = boxOf(items);
    return aim(box, Math.min((frame.clientWidth - 2 * chainMarginX) / box.w, (safeH() - 2 * marginY) / box.h));
  };
}

async function main() {
  fs.rmSync(FRAMES, { recursive: true, force: true });
  fs.mkdirSync(FRAMES, { recursive: true });

  const server = spawn('python', [path.join(repo, 'site-review', 'serve.py'), String(PORT)], { cwd: repo, stdio: 'ignore' });
  const browser = await chromium.launch(launchOptions());
  try {
    await waitForServer(BASE);
    const html = await unparkedPage();
    const page = await browser.newPage({ viewport: { width: W, height: H }, deviceScaleFactor: 1 });
    const errors = [];
    page.on('pageerror', (e) => errors.push(e.message));
    await page.route(BASE, (route) => route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: html }));
    await page.route(/\.mp4(\?|$)/, (route) => route.abort()); // the hero is hidden; keep its video off the wire

    await page.goto(BASE, { waitUntil: 'load' });
    await page.waitForSelector('.flow-card');
    await page.addStyleTag({ content: CAPTURE_CSS });
    await page.evaluate(() => document.fonts.ready);
    await sleep(800); // the resize observer re-measures the full-bleed frame
    await page.evaluate(installCamera, { safeTop: SAFE_TOP, safeBottom: SAFE_BOTTOM, marginY: CARD_MARGIN_Y, maxShareW: CARD_MAX_SHARE_W, chainMarginX: CHAIN_MARGIN_X });
    // Autoplay begins the first time the frame is on screen, which is only once the capture stylesheet
    // lifts it over the hidden hero. Wait for that, then take over from it.
    await page.waitForFunction(() => document.querySelector('.flow').dataset.playing === 'true', null, { timeout: 10000 }).catch(() => {});
    // Stage 01, which also stops the autoplay; the page's own click handler does the work.
    const first = await page.evaluate(() => { document.querySelectorAll('.flow-card')[0].click(); return window.__closeOn(0); });
    await sleep(2500); // the camera settles on the close framing at normal speed

    const state = await page.evaluate(() => ({
      frame: [document.querySelector('.flow-frame').clientWidth, document.querySelector('.flow-frame').clientHeight],
      playing: document.querySelector('.flow').dataset.playing,
      active: document.querySelector('.flow-card[data-active="true"]').getAttribute('aria-label'),
      transform: document.querySelector('.flow-track').style.transform,
    }));
    console.log('capture state', JSON.stringify({ ...state, camera: first }));
    if (state.frame[0] !== W || state.frame[1] !== H || state.playing !== 'false') {
      throw new Error(`capture layout not ready: ${JSON.stringify(state)}`);
    }

    const cdp = await page.context().newCDPSession(page);
    await cdp.send('Animation.enable');
    await cdp.send('Animation.setPlaybackRate', { playbackRate: RATE });

    let frame = 0;
    const timeline = { fps: FPS, width: W, height: H, camera: 'close', safe_area: { top: SAFE_TOP, bottom: SAFE_BOTTOM }, stages: [] };
    const capture = async (count) => {
      for (let i = 0; i < count; i += 1) {
        const started = Date.now();
        await page.screenshot({ path: path.join(FRAMES, `f${String(frame).padStart(5, '0')}.png`), type: 'png' });
        frame += 1;
        if (frame % 60 === 0) console.log(`  frame ${frame}`);
        await sleep(Math.max(0, PERIOD_MS - (Date.now() - started)));
      }
    };

    timeline.stages.push({ stage: 1, start_frame: 0, hold_start_frame: 0 });
    await capture(OPEN_REST);
    for (let stage = 2; stage <= 6; stage += 1) {
      const cam = await page.evaluate((i) => { document.querySelectorAll('.flow-card')[i].click(); return window.__closeOn(i); }, stage - 1);
      console.log(`  stage ${stage} camera ${JSON.stringify(cam)}`);
      timeline.stages.push({ stage, start_frame: frame, hold_start_frame: frame + MOVE });
      await capture(MOVE + HOLD);
    }
    const chain = await page.evaluate(() => window.__chain());
    console.log(`  pull back ${JSON.stringify(chain)}`);
    timeline.pullback_start_frame = frame;
    await capture(PULLBACK);
    timeline.close_rest_start_frame = frame;
    await capture(CLOSE_REST);
    timeline.total_frames = frame;
    timeline.duration_s = frame / FPS;
    for (const s of timeline.stages) {
      s.start_s = +(s.start_frame / FPS).toFixed(3);
      s.hold_start_s = +(s.hold_start_frame / FPS).toFixed(3);
    }
    timeline.pullback_start_s = +(timeline.pullback_start_frame / FPS).toFixed(3);
    timeline.close_rest_start_s = +(timeline.close_rest_start_frame / FPS).toFixed(3);

    await cdp.send('Animation.setPlaybackRate', { playbackRate: 1 });
    fs.writeFileSync(TIMELINE, JSON.stringify(timeline, null, 2));
    console.log(`captured ${frame} frames (${timeline.duration_s.toFixed(2)} s), page errors: ${errors.length}`);
    if (errors.length) console.log(errors.slice(0, 3).join('\n'));
  } finally {
    await browser.close();
    server.kill();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
