/**
 * Refresh the advisory snapshot from OSV (Phase 1b, step 6).
 *
 * The scanner never reaches the network: it reads a local snapshot. This script builds that
 * snapshot on a trusted machine, from OSV's public per-ecosystem exports:
 *
 *   https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip
 *
 * Usage
 *   node scripts/osv-refresh.mjs --sizes              how big each download is (HEAD requests only)
 *   node scripts/osv-refresh.mjs                      download every ecosystem, then build the snapshot
 *   node scripts/osv-refresh.mjs --ecosystems Maven,Go
 *   node scripts/osv-refresh.mjs --from-cache         rebuild from zips already downloaded
 *
 * The zips are kept in <data>/cache and the snapshot is written to <data>/osv-snapshot.json, where
 * <data> is local app data (see dataDir). The seed in data/osv/snapshot.json stays as the fallback.
 * The ZIP reader and the CVSS calculator are written here so the refresh needs no new dependency.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

/**
 * Local application data, outside any synced folder (the repository may live in OneDrive), unless
 * AISE_OSV_DIR says otherwise. The scanner's loadSnapshot looks in the same place.
 */
function dataDir() {
  if (process.env.AISE_OSV_DIR) return process.env.AISE_OSV_DIR;
  if (process.env.LOCALAPPDATA) return path.join(process.env.LOCALAPPDATA, 'spectra', 'osv');
  return path.join(os.homedir(), '.cache', 'spectra', 'osv');
}
const CACHE = path.join(dataDir(), 'cache');
const OUTPUT = path.join(dataDir(), 'osv-snapshot.json');
const BUCKET = 'https://osv-vulnerabilities.storage.googleapis.com';
const ECOSYSTEMS = ['npm', 'PyPI', 'Maven', 'NuGet', 'Go', 'crates.io', 'Packagist', 'RubyGems'];

// ---------------------------------------------------------------------------------------------
// ZIP: enough of the format to read OSV's exports, ZIP64 included (npm has more than 65,535 entries).
// ---------------------------------------------------------------------------------------------

export function* zipEntries(buffer) {
  let eocd = -1;
  for (let i = buffer.length - 22; i >= Math.max(0, buffer.length - 65557); i--) {
    if (buffer.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error('not a zip file');
  let count = buffer.readUInt16LE(eocd + 10);
  let offset = buffer.readUInt32LE(eocd + 16);
  const locator = eocd - 20;
  if ((count === 0xffff || offset === 0xffffffff) && locator >= 0 && buffer.readUInt32LE(locator) === 0x07064b50) {
    const zip64 = Number(buffer.readBigUInt64LE(locator + 8));
    count = Number(buffer.readBigUInt64LE(zip64 + 32));
    offset = Number(buffer.readBigUInt64LE(zip64 + 48));
  }

  for (let n = 0; n < count; n++) {
    if (buffer.readUInt32LE(offset) !== 0x02014b50) throw new Error('broken central directory');
    const method = buffer.readUInt16LE(offset + 10);
    let compressed = buffer.readUInt32LE(offset + 20);
    const nameLength = buffer.readUInt16LE(offset + 28);
    const extraLength = buffer.readUInt16LE(offset + 30);
    const commentLength = buffer.readUInt16LE(offset + 32);
    let local = buffer.readUInt32LE(offset + 42);
    const name = buffer.toString('utf8', offset + 46, offset + 46 + nameLength);

    // ZIP64 extra field: sizes and offset that did not fit in 32 bits.
    let extra = offset + 46 + nameLength;
    const extraEnd = extra + extraLength;
    while (extra + 4 <= extraEnd) {
      const id = buffer.readUInt16LE(extra);
      const size = buffer.readUInt16LE(extra + 2);
      if (id === 0x0001) {
        let field = extra + 4;
        if (buffer.readUInt32LE(offset + 24) === 0xffffffff) field += 8; // uncompressed size
        if (compressed === 0xffffffff) {
          compressed = Number(buffer.readBigUInt64LE(field));
          field += 8;
        }
        if (local === 0xffffffff) local = Number(buffer.readBigUInt64LE(field));
      }
      extra += 4 + size;
    }
    offset = extraEnd + commentLength;

    if (name.endsWith('/')) continue;
    const dataStart = local + 30 + buffer.readUInt16LE(local + 26) + buffer.readUInt16LE(local + 28);
    const raw = buffer.subarray(dataStart, dataStart + compressed);
    yield { name, data: method === 8 ? zlib.inflateRawSync(raw) : raw };
  }
}

// ---------------------------------------------------------------------------------------------
// CVSS 3.x base score, from the vector OSV carries.
// ---------------------------------------------------------------------------------------------

function roundUp(value) {
  const whole = Math.round(value * 100000);
  return whole % 10000 === 0 ? whole / 100000 : (Math.floor(whole / 10000) + 1) / 10;
}

export function cvss3BaseScore(vector) {
  const metrics = Object.fromEntries(vector.split('/').slice(1).map((part) => part.split(':')));
  const changed = metrics.S === 'C';
  const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[metrics.AV];
  const AC = { L: 0.77, H: 0.44 }[metrics.AC];
  const PR = { N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }[metrics.PR];
  const UI = { N: 0.85, R: 0.62 }[metrics.UI];
  const cia = (x) => ({ H: 0.56, L: 0.22, N: 0 })[x];
  if ([AV, AC, PR, UI, cia(metrics.C), cia(metrics.I), cia(metrics.A)].some((v) => v === undefined)) return null;
  const iss = 1 - (1 - cia(metrics.C)) * (1 - cia(metrics.I)) * (1 - cia(metrics.A));
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * AV * AC * PR * UI;
  return roundUp(Math.min(changed ? 1.08 * (impact + exploitability) : impact + exploitability, 10));
}

/** The label GitHub advisories carry, when there is no CVSS 3 vector to compute from. */
const LABEL_SCORE = { CRITICAL: 9.5, HIGH: 7.5, MODERATE: 5.5, MEDIUM: 5.5, LOW: 3 };

// ---------------------------------------------------------------------------------------------
// OSV record to snapshot advisory
// ---------------------------------------------------------------------------------------------

function rangesOf(affected) {
  const ranges = [];
  for (const range of affected.ranges ?? []) {
    if (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') continue;
    let current = null;
    for (const event of range.events ?? []) {
      if (event.introduced !== undefined) {
        if (current) ranges.push(current);
        current = { introduced: event.introduced };
      } else if (event.fixed !== undefined || event.last_affected !== undefined) {
        const end = event.fixed !== undefined ? { fixed: event.fixed } : { lastAffected: event.last_affected };
        ranges.push({ ...(current ?? { introduced: '0' }), ...end });
        current = null;
      }
    }
    if (current) ranges.push(current);
  }
  return ranges;
}

export function advisoriesOf(record, ecosystem) {
  const out = [];
  // A withdrawn advisory was retracted by its publisher; the advisory store leaves it out too (Phase 2).
  if (record.withdrawn) return out;
  const vector = (record.severity ?? []).find((s) => /^CVSS_V3/.test(s.type))?.score;
  const cvss = vector ? cvss3BaseScore(vector) : LABEL_SCORE[String(record.database_specific?.severity ?? '').toUpperCase()] ?? null;
  const malicious = record.id.startsWith('MAL-');

  for (const affected of record.affected ?? []) {
    if (affected.package?.ecosystem !== ecosystem) continue;
    const ranges = rangesOf(affected);
    const versions = affected.versions ?? [];
    // Long version lists repeat what the ranges say; malicious packages list the exact bad versions.
    const keepVersions = malicious || !ranges.length ? versions : versions.length <= 20 ? versions : [];
    if (!ranges.length && !keepVersions.length) continue;
    const fixed = ranges.map((r) => r.fixed).filter(Boolean);
    out.push({
      id: record.id,
      ...(record.aliases?.length ? { aliases: record.aliases } : {}),
      ecosystem,
      package: affected.package.name,
      summary: (record.summary || record.details || record.id).split('\n')[0].slice(0, 300),
      ...(cvss !== null ? { cvss } : {}),
      ...(ranges.length ? { ranges } : {}),
      ...(keepVersions.length ? { versions: keepVersions } : {}),
      ...(fixed.length ? { fixedVersion: fixed[fixed.length - 1] } : {}),
      ...(record.published ? { published: record.published } : {}),
    });
  }
  return out;
}

// ---------------------------------------------------------------------------------------------

function megabytes(bytes) {
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

async function sizes(ecosystems) {
  let total = 0;
  for (const ecosystem of ecosystems) {
    const response = await fetch(`${BUCKET}/${encodeURIComponent(ecosystem)}/all.zip`, { method: 'HEAD' });
    const bytes = Number(response.headers.get('content-length') ?? 0);
    total += bytes;
    console.log(`${ecosystem.padEnd(10)} ${megabytes(bytes).padStart(10)}   ${BUCKET}/${encodeURIComponent(ecosystem)}/all.zip`);
  }
  console.log(`${'total'.padEnd(10)} ${megabytes(total).padStart(10)}`);
}

async function download(ecosystem) {
  const url = `${BUCKET}/${encodeURIComponent(ecosystem)}/all.zip`;
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  const buffer = Buffer.from(await response.arrayBuffer());
  fs.mkdirSync(CACHE, { recursive: true });
  fs.writeFileSync(path.join(CACHE, `${ecosystem}.zip`), buffer);
  return buffer;
}

async function main() {
  const args = process.argv.slice(2);
  const pick = args.indexOf('--ecosystems');
  const ecosystems = pick >= 0 ? args[pick + 1].split(',') : ECOSYSTEMS;
  for (const e of ecosystems) if (!ECOSYSTEMS.includes(e)) throw new Error(`unknown ecosystem ${e}`);

  if (args.includes('--sizes')) return sizes(ecosystems);

  const advisories = [];
  const sources = [];
  for (const ecosystem of ecosystems) {
    const cached = path.join(CACHE, `${ecosystem}.zip`);
    const buffer = args.includes('--from-cache') ? fs.readFileSync(cached) : await download(ecosystem);
    let records = 0;
    for (const entry of zipEntries(buffer)) {
      if (!entry.name.endsWith('.json')) continue;
      records += 1;
      try {
        advisories.push(...advisoriesOf(JSON.parse(entry.data.toString('utf8')), ecosystem));
      } catch (error) {
        console.warn(`${ecosystem}/${entry.name}: ${error.message}`);
      }
    }
    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    sources.push(`${ecosystem} ${records} records, all.zip sha256 ${sha256.slice(0, 16)}`);
    console.log(`${ecosystem.padEnd(10)} ${String(records).padStart(7)} records  ${megabytes(buffer.length)}`);
  }

  const snapshot = { generatedAt: new Date().toISOString(), source: `OSV exports (${BUCKET}): ${sources.join('; ')}`, advisories };
  fs.writeFileSync(OUTPUT, JSON.stringify(snapshot));
  console.log(`wrote ${OUTPUT}: ${advisories.length} advisories, ${megabytes(fs.statSync(OUTPUT).size)}`);
  console.log('Set SPECTRA_OSV_REFRESHED=1 in this session if a report should say it was checked against current intelligence.');
  console.log('Set SPECTRA_OSV_REFRESHED=1 in this session if a report should say it was checked against current intelligence.');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(error.message);
    process.exit(1);
  });
}
