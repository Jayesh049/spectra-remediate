/**
 * A wall around the marketing site.
 *
 * `site/` is a finished asset: a scroll-scrub hero with knot-mapped video, an auto-run that yields
 * to the reader, and a legibility standard it has to keep meeting. It is not part of the product
 * build, nothing in `apps/` imports it, and no console change should ever alter it by accident.
 *
 * This records what every file in `site/` hashes to, and fails when that changes. A deliberate
 * change to the marketing page is one command; an accidental one is a red build.
 *
 *   npm run site:check            verify the site is exactly as recorded
 *   npm run site:check -- --update  record today's files as the new truth (after a deliberate edit)
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const siteDir = path.join(repo, 'site');
// The manifest lives outside `site/`, so the guard never changes what is served.
const manifestPath = path.join(repo, 'site-review', 'site-manifest.json');

function walk(dir, prefix = '') {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const abs = path.join(dir, entry.name);
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...walk(abs, rel));
    else if (entry.isFile()) out.push(rel);
  }
  return out;
}

function hashOf(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function currentState() {
  const files = walk(siteDir);
  const entries = {};
  for (const rel of files) {
    const abs = path.join(siteDir, rel);
    entries[rel] = { bytes: fs.statSync(abs).size, sha256: hashOf(abs) };
  }
  return entries;
}

function readManifest() {
  if (!fs.existsSync(manifestPath)) return null;
  try {
    return JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  } catch {
    return null;
  }
}

function writeManifest(entries) {
  const manifest = {
    note: 'The marketing site is a separate deployable. These hashes are what CI compares against; update them only when the marketing page is meant to change.',
    recordedAt: new Date().toISOString(),
    files: entries,
  };
  fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
  return manifest;
}

const update = process.argv.includes('--update');
const entries = currentState();
const totalBytes = Object.values(entries).reduce((sum, e) => sum + e.bytes, 0);

if (update) {
  writeManifest(entries);
  console.log(`recorded ${Object.keys(entries).length} files (${(totalBytes / 1024 ** 2).toFixed(1)} MB) in site-review/site-manifest.json`);
  process.exit(0);
}

/**
 * The other half of the wall: nothing in the product may read from `site/`. If the console ever
 * imports the marketing page, the two stop being separable and a console deploy starts being able
 * to break the page that sells the product.
 */
function productReferencesSite() {
  const offenders = [];
  const roots = ['apps', 'packages'].map((name) => path.join(repo, name)).filter((dir) => fs.existsSync(dir));
  const sourceFile = /\.(?:ts|tsx|js|jsx|mjs|cjs|json)$/;
  const reference = /(?:from|require\(|import\()\s*['"][^'"]*\.\.\/(?:\.\.\/)*site\//;

  const walkSource = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === '.next' || entry.name === 'dist') continue;
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walkSource(abs);
        continue;
      }
      if (!sourceFile.test(entry.name)) continue;
      const text = fs.readFileSync(abs, 'utf8');
      if (reference.test(text)) offenders.push(path.relative(repo, abs).replace(/\\/g, '/'));
    }
  };

  for (const root of roots) walkSource(root);
  return offenders;
}

const importers = productReferencesSite();
if (importers.length) {
  console.error('The product reads from the marketing site, which must stay separable:\n');
  for (const file of importers) console.error(`  ${file}`);
  console.error('\nServe the site on its own (npm run site) rather than importing it.');
  process.exit(1);
}

const manifest = readManifest();
if (!manifest) {
  writeManifest(entries);
  console.log(`no manifest yet: recorded ${Object.keys(entries).length} files (${(totalBytes / 1024 ** 2).toFixed(1)} MB)`);
  process.exit(0);
}

const recorded = manifest.files ?? {};
const problems = [];

for (const [rel, entry] of Object.entries(recorded)) {
  const now = entries[rel];
  if (!now) problems.push(`missing: ${rel}`);
  else if (now.sha256 !== entry.sha256) problems.push(`changed: ${rel} (${entry.bytes} -> ${now.bytes} bytes)`);
}
for (const rel of Object.keys(entries)) {
  if (!recorded[rel]) problems.push(`added: ${rel}`);
}

if (problems.length) {
  console.error('The marketing site is not what was recorded:\n');
  for (const problem of problems) console.error(`  ${problem}`);
  console.error('\nIf the change was deliberate, run: npm run site:check -- --update');
  process.exit(1);
}

console.log(
  `marketing site intact: ${Object.keys(entries).length} files, ${(totalBytes / 1024 ** 2).toFixed(1)} MB, recorded ${manifest.recordedAt}`
);
