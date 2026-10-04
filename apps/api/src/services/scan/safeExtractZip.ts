/**
 * Unpacking an uploaded ZIP we do not trust (uploads up to 10 GB, 28 Sep 2026).
 *
 * The same rules as safeExtract applies to tarballs, in the same order: a path that escapes refuses
 * the archive; links, special and encrypted files are never written; a file over the per-file limit
 * is skipped and counted; too many members or nesting too deep refuses the archive; unpacking has a
 * deadline. Two more, because a ZIP declares everything up front:
 *
 *   - the whole plan (what will be written, and how much) is made from the directory before the
 *     first byte lands on disk, so an archive that promises too much is refused, not half unpacked,
 *     and there must be room on the disk for it;
 *   - vendored and build folders (node_modules, .git, bin/Debug, dist...) are not unpacked. The
 *     scanner never reads them, and in a real upload they are most of the bytes: one 497 MB project
 *     here was 1.66 GB of node_modules and 15 MB of its own code. Their top folders are recorded so the
 *     coverage report still says they were skipped. The upload itself is kept whole as original.zip.
 */
import fs from 'node:fs';
import path from 'node:path';
import { isVendored } from './inventory';
import { UnsafeArchiveError, type IngestLimits } from './limits';
import { safeMemberPath, type ExtractResult } from './safeExtract';
import { ZipArchive } from './zipReader';

export interface ZipExtractResult extends ExtractResult {
  /** The top folders of vendored or build output that were not unpacked (`node_modules`, `web/node_modules`). */
  vendored: string[];
}

/** Room kept free on the disk beyond what the archive needs. */
const DISK_MARGIN_BYTES = 512 * 1024 ** 2;

/** Vendored folders named in the result; past this, a project of loose .min.js files would bloat the record. */
const MAX_VENDORED_NAMED = 1000;

export async function safeExtractZip(archive: string, dest: string, limits: IngestLimits): Promise<ZipExtractResult> {
  const started = Date.now();
  const archiveBytes = fs.statSync(archive).size;
  if (archiveBytes > limits.maxArchiveBytes) {
    throw new UnsafeArchiveError('archive_too_large', `the archive is larger than ${formatBytes(limits.maxArchiveBytes)}`);
  }

  fs.mkdirSync(dest, { recursive: true });
  const destReal = fs.realpathSync(dest);
  const result: ZipExtractResult = { files: 0, members: 0, bytes: 0, skipped: 0, skippedReasons: {}, durationMs: 0, rootPrefix: null, vendored: [] };
  const skip = (reason: string) => {
    result.skipped += 1;
    result.skippedReasons[reason] = (result.skippedReasons[reason] ?? 0) + 1;
  };

  const zip = await ZipArchive.open(archive, limits.maxMembers);
  try {
    // 1. The plan, from the directory alone.
    const plan: Array<{ entry: (typeof zip.entries)[number]; target: string }> = [];
    const topLevel = new Set<string>();
    const vendoredRoots = new Set<string>();
    // A ZIP may name the same file twice, or twice in different case, which is one file on Windows
    // and macOS. The first one wins; the others are skipped, never written over it.
    const planned = new Set<string>();
    for (const entry of zip.entries) {
      result.members += 1;
      const raw = entry.name.replace(/\\/g, '/');
      if (raw.startsWith('/') || /^[a-zA-Z]:\//.test(raw) || raw.split('/').includes('..')) {
        throw new UnsafeArchiveError('path_escape', `a member points outside the archive root: ${JSON.stringify(entry.name)}`);
      }
      const rel = safeMemberPath(raw.replace(/\/+$/, ''));
      if (!rel) {
        if (!entry.isDirectory) skip('unsafe_name');
        continue;
      }
      if (rel.split('/').length > limits.maxDepth) {
        throw new UnsafeArchiveError('too_deep', `a member is nested deeper than ${limits.maxDepth} directories`);
      }
      const target = path.join(destReal, rel);
      if (!insideDestination(destReal, target)) {
        throw new UnsafeArchiveError('path_escape', `a member resolves outside the destination: ${JSON.stringify(entry.name)}`);
      }
      topLevel.add(rel.split('/')[0]);

      if (entry.isDirectory) continue;
      if (isVendored(rel)) {
        if (vendoredRoots.size < MAX_VENDORED_NAMED) vendoredRoots.add(vendoredRoot(rel));
        skip('vendored');
        continue;
      }
      if (entry.isSymlink) {
        skip('link');
        continue;
      }
      if (entry.encrypted) {
        skip('encrypted');
        continue;
      }
      if (entry.method !== 0 && entry.method !== 8) {
        skip('unsupported_compression');
        continue;
      }
      if (entry.size > limits.maxFileBytes) {
        skip('file_too_large');
        continue;
      }
      if (planned.has(rel.toLowerCase())) {
        skip('duplicate');
        continue;
      }
      planned.add(rel.toLowerCase());
      result.bytes += entry.size;
      if (result.bytes > limits.maxTotalBytes) {
        throw new UnsafeArchiveError('unpacked_too_large', `the archive unpacks to more than ${formatBytes(limits.maxTotalBytes)}`);
      }
      plan.push({ entry, target });
    }
    result.rootPrefix = topLevel.size === 1 ? [...topLevel][0] : null;
    result.vendored = [...vendoredRoots].sort();

    // 2. Room on the disk for what will be written.
    const free = freeBytes(destReal);
    if (free !== null && free < result.bytes + DISK_MARGIN_BYTES) {
      throw new UnsafeArchiveError('no_space', `the server needs ${formatBytes(result.bytes + DISK_MARGIN_BYTES)} free to unpack this and has ${formatBytes(free)}`);
    }

    // 3. Write, member by member, against the deadline.
    const made = new Set<string>();
    for (const { entry, target } of plan) {
      if (Date.now() - started > limits.unpackDeadlineMs) {
        throw new UnsafeArchiveError('unpack_deadline', 'unpacking took longer than the deadline');
      }
      try {
        const dir = path.dirname(target);
        if (!made.has(dir)) {
          fs.mkdirSync(dir, { recursive: true });
          made.add(dir);
        }
        await zip.extract(entry, target);
      } catch (error) {
        // A file and a folder with the same name ("a" and "a/b"): nothing was written for this one.
        const code = (error as NodeJS.ErrnoException).code;
        if (code === 'EEXIST' || code === 'ENOTDIR' || code === 'EISDIR') {
          skip('duplicate');
          continue;
        }
        throw error;
      }
      result.files += 1;
    }
  } finally {
    await zip.close();
  }

  result.durationMs = Date.now() - started;
  return result;
}

function insideDestination(dest: string, target: string): boolean {
  const rel = path.relative(dest, target);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/** `web/node_modules/react/index.js` is recorded as `web/node_modules`. */
export function vendoredRoot(rel: string): string {
  const parts = rel.split('/');
  for (let i = 1; i <= parts.length; i++) {
    const prefix = parts.slice(0, i).join('/');
    if (isVendored(`${prefix}/x`)) return prefix;
  }
  return rel;
}

function freeBytes(dir: string): number | null {
  try {
    const stats = fs.statfsSync(dir);
    return Number(stats.bavail) * Number(stats.bsize);
  } catch {
    return null; // not every platform reports it; the write itself will fail loudly if the disk fills
  }
}

export function formatBytes(bytes: number): string {
  if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(bytes % 1024 ** 3 === 0 ? 0 : 1)} GB`;
  if (bytes >= 1024 ** 2) return `${Math.round(bytes / 1024 ** 2)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}
