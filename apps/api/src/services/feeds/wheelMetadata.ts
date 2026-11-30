/**
 * The import names of a PyPI package, read from its wheel without downloading the whole wheel
 * (Phase 2, WP-2.1, T-P2-ADV-05).
 *
 * `pip install beautifulsoup4` is `import bs4`. A wheel says which top-level names it installs: in
 * `<name>-<version>.dist-info/top_level.txt` when the build wrote one, otherwise the names in
 * `RECORD`, which every wheel has. The wheel is a ZIP file, so the central directory sits at its end
 * and one entry can be read with two small HTTP Range requests, not a full download.
 *
 * Reading is pure apart from the two range calls, which are passed in, so tests run against
 * in-memory archives and the network is used only by the CLI with --download.
 */
import zlib from 'node:zlib';
import { normalisePackage } from './importNames';

/** The two calls the reader needs. The real one is an HTTP HEAD and Range GET; tests serve bytes from memory. */
export interface RangeReader {
  size(url: string): Promise<number>;
  read(url: string, start: number, length: number): Promise<Buffer>;
}

export interface CentralEntry {
  name: string;
  method: number;
  compressed: number;
  local: number;
}

/** Names that are never a package's import name, even when a wheel ships them at the top level. */
const NOT_IMPORTABLE = new Set(['tests', 'test', 'docs', 'doc', 'examples', 'example', 'benchmarks', 'scripts']);
const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/;
const LIMIT_TAIL = 65557; // the end-of-central-directory record plus the longest possible comment

/** The newest wheel's name and URL from PyPI's JSON API for a project, preferring a universal wheel. */
export function pickWheel(json: { urls?: Array<{ packagetype?: string; filename?: string; url?: string }> }): { filename: string; url: string } | null {
  const wheels = (json.urls ?? []).filter((u) => u.packagetype === 'bdist_wheel' && u.filename?.endsWith('.whl') && u.url);
  const universal = wheels.find((w) => w.filename!.endsWith('-py3-none-any.whl') || w.filename!.endsWith('-py2.py3-none-any.whl'));
  const chosen = universal ?? wheels[0];
  return chosen ? { filename: chosen.filename!, url: chosen.url! } : null;
}

/** Central directory of the archive at `url`, ZIP64 included. */
export async function centralDirectory(url: string, reader: RangeReader): Promise<CentralEntry[]> {
  const total = await reader.size(url);
  const tailStart = Math.max(0, total - LIMIT_TAIL);
  const tail = await reader.read(url, tailStart, total - tailStart);

  let eocd = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error(`${url}: not a zip file`);

  let count = tail.readUInt16LE(eocd + 10);
  let size = tail.readUInt32LE(eocd + 12);
  let offset = tail.readUInt32LE(eocd + 16);
  const locator = eocd - 20;
  if ((count === 0xffff || size === 0xffffffff || offset === 0xffffffff) && locator >= 0 && tail.readUInt32LE(locator) === 0x07064b50) {
    const record = Number(tail.readBigUInt64LE(locator + 8));
    const zip64 = await reader.read(url, record, 56);
    if (zip64.readUInt32LE(0) !== 0x06064b50) throw new Error(`${url}: broken ZIP64 record`);
    count = Number(zip64.readBigUInt64LE(32));
    size = Number(zip64.readBigUInt64LE(40));
    offset = Number(zip64.readBigUInt64LE(48));
  }

  const directory = await reader.read(url, offset, size);
  const entries: CentralEntry[] = [];
  let at = 0;
  for (let n = 0; n < count; n++) {
    if (directory.readUInt32LE(at) !== 0x02014b50) throw new Error(`${url}: broken central directory`);
    const method = directory.readUInt16LE(at + 10);
    let compressed = directory.readUInt32LE(at + 20);
    const nameLength = directory.readUInt16LE(at + 28);
    const extraLength = directory.readUInt16LE(at + 30);
    const commentLength = directory.readUInt16LE(at + 32);
    let local = directory.readUInt32LE(at + 42);
    const name = directory.toString('utf8', at + 46, at + 46 + nameLength);

    let extra = at + 46 + nameLength;
    const extraEnd = extra + extraLength;
    while (extra + 4 <= extraEnd) {
      const id = directory.readUInt16LE(extra);
      const fieldSize = directory.readUInt16LE(extra + 2);
      if (id === 0x0001) {
        let field = extra + 4;
        if (directory.readUInt32LE(at + 24) === 0xffffffff) field += 8;
        if (compressed === 0xffffffff) {
          compressed = Number(directory.readBigUInt64LE(field));
          field += 8;
        }
        if (local === 0xffffffff) local = Number(directory.readBigUInt64LE(field));
      }
      extra += 4 + fieldSize;
    }
    entries.push({ name, method, compressed, local });
    at = extraEnd + commentLength;
  }
  return entries;
}

const MAX_WHEEL_MEMBER_BYTES = 10 * 1024 * 1024;
const HTTP_TIMEOUT_MS = 20_000;

/** The bytes of one archive member, inflated. */
export async function readMember(url: string, reader: RangeReader, entry: CentralEntry): Promise<Buffer> {
  const header = await reader.read(url, entry.local, 30);
  if (header.readUInt32LE(0) !== 0x04034b50) throw new Error(`${url}: broken local header for ${entry.name}`);
  const dataStart = entry.local + 30 + header.readUInt16LE(26) + header.readUInt16LE(28);
  const raw = await reader.read(url, dataStart, entry.compressed);
  if (entry.method === 0) return raw;
  if (entry.method === 8) return zlib.inflateRawSync(raw, { maxOutputLength: MAX_WHEEL_MEMBER_BYTES });
  throw new Error(`${url}: ${entry.name} uses compression method ${entry.method}, which is not read`);
}

/** The top-level import name a RECORD path implies, or null when the path installs no importable name. */
export function topLevelOfRecordPath(recordPath: string): string | null {
  if (recordPath.startsWith('/') || recordPath.startsWith('..') || recordPath.includes('/../')) return null;
  const parts = recordPath.split('/');
  const first = parts[0];
  if (first.endsWith('.dist-info') || first.endsWith('.data') || first === '__pycache__') return null;
  let name: string | null;
  if (parts.length > 1) name = first;
  else if (first.endsWith('.py')) name = first.slice(0, -3);
  else if (/\.(so|pyd)$/.test(first)) name = first.split('.')[0];
  else name = null;
  if (!name || !IDENTIFIER.test(name) || NOT_IMPORTABLE.has(name)) return null;
  return name;
}

/**
 * The top-level import names a wheel installs. top_level.txt wins when it lists any name; otherwise
 * RECORD decides. Returns the names and which file they came from.
 */
export function importNamesOf(files: { topLevel?: string; record?: string }): { names: string[]; source: 'top_level.txt' | 'RECORD' | null } {
  const fromTopLevel = (files.topLevel ?? '')
    .split(/\r?\n/)
    .map((line) => line.trim().split('/')[0])
    .filter((name) => IDENTIFIER.test(name) && !NOT_IMPORTABLE.has(name));
  if (fromTopLevel.length) return { names: [...new Set(fromTopLevel)].sort(), source: 'top_level.txt' };

  const names = new Set<string>();
  for (const line of (files.record ?? '').split(/\r?\n/)) {
    const match = /^"?([^",]+)"?,/.exec(line);
    if (!match) continue;
    const name = topLevelOfRecordPath(match[1]);
    if (name) names.add(name);
  }
  return names.size ? { names: [...names].sort(), source: 'RECORD' } : { names: [], source: null };
}

/** Import names for one wheel, read remotely. */
export async function readWheelImportNames(url: string, reader: RangeReader): Promise<{ names: string[]; source: 'top_level.txt' | 'RECORD' | null }> {
  const entries = await centralDirectory(url, reader);
  const find = (suffix: string) => entries.find((e) => e.name.endsWith(suffix) && /^[^/]+\.dist-info\//.test(e.name) && e.name.split('/').length === 2);
  const topLevelEntry = find('/top_level.txt');
  const recordEntry = find('/RECORD');
  const text = async (entry: CentralEntry | undefined) => (entry ? (await readMember(url, reader, entry)).toString('utf8') : undefined);
  return importNamesOf({ topLevel: await text(topLevelEntry), record: await text(recordEntry) });
}

export interface MetadataImportRow {
  ecosystem: 'PyPI';
  package: string;
  importName: string;
}

export interface MetadataDeps {
  /** PyPI's JSON API for a project. */
  fetchJson(url: string): Promise<unknown>;
  reader: RangeReader;
}

/**
 * Import names for each PyPI package, from its newest wheel. A package whose wheel cannot be read is
 * reported, not guessed at: the scanner then uses the default rule for it.
 */
export async function collectWheelImportNames(
  packages: readonly string[],
  deps: MetadataDeps
): Promise<{ rows: MetadataImportRow[]; failures: Array<{ package: string; reason: string }>; sources: Record<string, number> }> {
  const rows: MetadataImportRow[] = [];
  const failures: Array<{ package: string; reason: string }> = [];
  const sources: Record<string, number> = {};
  const seen = new Set<string>();
  const uniquePackages: string[] = [];
  for (const pkg of packages) {
    const norm = normalisePackage('PyPI', pkg);
    if (seen.has(norm)) continue;
    seen.add(norm);
    uniquePackages.push(pkg);
  }
  for (const pkg of uniquePackages) {
    try {
      const json = (await deps.fetchJson(`https://pypi.org/pypi/${encodeURIComponent(pkg)}/json`)) as Parameters<typeof pickWheel>[0];
      const wheel = pickWheel(json);
      if (!wheel) {
        failures.push({ package: pkg, reason: 'no wheel for the latest release' });
        continue;
      }
      const { names, source } = await readWheelImportNames(wheel.url, deps.reader);
      if (!names.length || !source) {
        failures.push({ package: pkg, reason: `${wheel.filename} names no importable package` });
        continue;
      }
      sources[source] = (sources[source] ?? 0) + 1;
      for (const importName of names) rows.push({ ecosystem: 'PyPI', package: normalisePackage('PyPI', pkg), importName });
    } catch (error) {
      failures.push({ package: pkg, reason: error instanceof Error ? error.message : String(error) });
    }
  }
  return { rows, failures, sources };
}

/** The real reader: HEAD for the size, a Range GET for each read. */
export function httpRangeReader(fetchImpl: typeof fetch = fetch): RangeReader {
  return {
    async size(url) {
      const response = await fetchImpl(url, { method: 'HEAD', signal: AbortSignal.timeout(HTTP_TIMEOUT_MS) });
      const length = Number(response.headers.get('content-length'));
      if (!response.ok || !Number.isFinite(length)) throw new Error(`${url}: HEAD ${response.status}, no content length`);
      return length;
    },
    async read(url, start, length) {
      if (length <= 0) return Buffer.alloc(0);
      const response = await fetchImpl(url, {
        headers: { Range: `bytes=${start}-${start + length - 1}` },
        signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
      });
      if (response.status !== 206) throw new Error(`${url}: the server ignored the Range request (${response.status})`);
      const body = Buffer.from(await response.arrayBuffer());
      if (body.length !== length) throw new Error(`${url}: expected ${length} bytes at ${start}, got ${body.length}`);
      return body;
    },
  };
}
