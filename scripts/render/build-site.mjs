/**
 * Prepare the marketing hero for Render static publish.
 *
 * The hero is not "just HTML":
 *   site/index.html          — markup, CSS, and the scroll/auto-run JS engine
 *   site/config.js           — console entry URL (stamped here)
 *   site/content/flow.js     — stage copy for the card walkthrough
 *   site/assets/*.mp4|jpg    — walkthrough + film footage the engine streams
 *
 * Without the assets, captions show but stage cards never advance (video never loads).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const siteDir = path.join(root, 'site');

const REQUIRED = [
  'index.html',
  'config.js',
  'content/flow.js',
  'assets/hero-six-walkthrough.mp4',
  'assets/hero-six-walkthrough-poster.jpg',
  'assets/hero-six-walkthrough-ending.jpg',
  'assets/hero-six-film.mp4',
  'assets/hero-six-film-poster.jpg',
  'assets/hero-six-film-ending.jpg',
  'assets/hero-scrub.mp4',
  'assets/hero-poster.jpg',
  'assets/hero-ending.jpg',
];

const missing = [];
for (const rel of REQUIRED) {
  const abs = path.join(siteDir, rel);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isFile() || fs.statSync(abs).size < 32) {
    missing.push(rel);
  }
}
if (missing.length) {
  console.error('Hero publish aborted — required files missing or empty under site/:');
  for (const rel of missing) console.error(`  - ${rel}`);
  console.error('These must be committed and present in the GitHub clone Render builds from.');
  process.exit(1);
}

// Live console (frontend). Render may add a suffix like -fxmi — set SPECTRA_APP_ORIGIN to the real URL.
const appOrigin = (process.env.SPECTRA_APP_ORIGIN || 'https://spectra-remediate-web-fxmi.onrender.com').replace(/\/$/, '');
const config = `/**
 * Injected at Render build time by scripts/render/build-site.mjs.
 */
(function (global) {
  'use strict';
  var origin =
    (global.SPECTRA_APP_ORIGIN && String(global.SPECTRA_APP_ORIGIN).replace(/\\/\$/, '')) ||
    ${JSON.stringify(appOrigin)};
  global.SPECTRA_APP_ENTRY = origin + '/login?next=' + encodeURIComponent('/remediate');
  global.SPECTRA_APP_ORIGIN = origin;
})(typeof window !== 'undefined' ? window : globalThis);
`;
fs.writeFileSync(path.join(siteDir, 'config.js'), config);

console.log(`site config → console at ${appOrigin}`);
console.log('hero bundle verified:');
for (const rel of REQUIRED) {
  const bytes = fs.statSync(path.join(siteDir, rel)).size;
  const label = bytes >= 1024 * 1024 ? `${(bytes / (1024 * 1024)).toFixed(1)} MB` : `${Math.round(bytes / 1024)} KB`;
  console.log(`  ${rel.padEnd(42)} ${label}`);
}
