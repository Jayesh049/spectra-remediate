/**
 * CI dependency licence gate (WP-0.2).
 *
 * Parses package-lock.json and rejects any dependency licensed solely under strict copyleft
 * terms (GPL, AGPL, SSPL, EUPL). Permissive licences (MIT, BSD, Apache-2.0, ISC, MPL-2.0,
 * 0BSD, Unlicense, CC0-1.0, Python-2.0, BlueOak-1.0.0) and LGPL are allowed.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const lockPath = path.join(repo, 'package-lock.json');
const lock = JSON.parse(fs.readFileSync(lockPath, 'utf8'));

const STRICT_COPYLEFT = /\b(?:AGPL|GPL|SSPL|EUPL)(?:-\d+(?:\.\d+)?(?:-only|-or-later)?)?\b/i;

function isDisallowed(licenseRaw) {
  if (!licenseRaw) return false;
  const text = Array.isArray(licenseRaw) ? licenseRaw.join(' OR ') : String(licenseRaw);
  // Strip LGPL occurrences before checking for strict GPL.
  const withoutLgpl = text.replace(/\bLGPL(?:-\d+(?:\.\d+)?(?:-only|-or-later)?)?\b/gi, 'LGPL_OK');
  if (!STRICT_COPYLEFT.test(withoutLgpl)) return false;
  // Dual-licensed packages with an OR permissive option (e.g. "(MIT OR GPL-2.0)") are acceptable.
  if (/\bOR\b/i.test(withoutLgpl)) {
    const branches = withoutLgpl.replace(/[()]/g, '').split(/\s+OR\s+/i);
    if (branches.some((b) => !STRICT_COPYLEFT.test(b))) return false;
  }
  return true;
}

const violations = [];
let checked = 0;

for (const [pkgPath, entry] of Object.entries(lock.packages ?? {})) {
  if (!pkgPath) continue;
  checked += 1;
  const lic = entry.license;
  if (isDisallowed(lic)) {
    violations.push(`${pkgPath}: ${String(lic)}`);
  }
}

if (violations.length) {
  console.error('Disallowed copyleft dependencies found in package-lock.json:');
  for (const v of violations) console.error(`  ${v}`);
  process.exit(1);
}

console.log(`npm licences OK: ${checked} packages checked in package-lock.json, 0 strict copyleft violations`);
