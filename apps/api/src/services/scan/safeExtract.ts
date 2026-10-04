/**
 * Unpacking a repository we do not trust (Phase 1, WP-1.1).
 *
 * The rules, in the order they are applied to every member:
 *   1. a path that is absolute, or climbs with `..`, or resolves outside the destination, refuses
 *      the whole archive: it is not a mistake, it is an attempt;
 *   2. links are never created, and devices, sockets and fifos are never written;
 *   3. a file over the per-file limit is skipped, counted, and the archive continues;
 *   4. the declared sizes are added up as the headers are read, so an archive that claims more than
 *      the total limit is refused before the first byte lands on disk;
 *   5. too many members, or nesting past the depth limit, refuses the archive;
 *   6. unpacking has a deadline of its own.
 */
import fs from 'node:fs';
import path from 'node:path';
import { UnsafeArchiveError, type IngestLimits, DEFAULT_LIMITS } from './limits';
import { readTar, type TarEntry } from './tarReader';

export interface ExtractResult {
  /** Files written to disk. */
  files: number;
  /** Members seen in the archive, of every kind. */
  members: number;
  /** Bytes written. */
  bytes: number;
  /** Members deliberately not written: links, devices, oversized files. */
  skipped: number;
  skippedReasons: Record<string, number>;
  /** How long unpacking took. */
  durationMs: number;
  /** The single top-level directory GitHub tarballs wrap everything in, when there is one. */
  rootPrefix: string | null;
}

/** Repository-relative path, or null when the member must not be written. */
export function safeMemberPath(name: string): string | null {
  if (!name || name === '.' || name === './') return null;
  const normalised = name.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!normalised || normalised.startsWith('/') || /^[a-zA-Z]:[\\/]/.test(normalised)) return null;
  // Control characters (newlines, tabs, nulls) break every tool that later opens the path, and
  // are a signal in themselves. The member is skipped; the scan carries on.
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(normalised)) return null;
  if (process.platform === 'win32' && /[<>:"|?*]/.test(normalised.replace(/^[a-zA-Z]:/, ''))) return null;
  const parts = normalised.split('/').filter((p) => p !== '' && p !== '.');
  if (!parts.length) return null;
  if (parts.some((p) => p === '..')) return null;
  // Windows device names and trailing dots or spaces break tools that later open these paths.
  if (parts.some((p) => /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i.test(p))) return null;
  if (parts.some((p) => /[. ]$/.test(p))) return null;
  return parts.join('/');
}

function insideDestination(dest: string, target: string): boolean {
  const rel = path.relative(dest, target);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/**
 * Unpack `archive` into `dest`. Throws `UnsafeArchiveError` when the archive as a whole is refused;
 * individual members that cannot be written safely are skipped and counted.
 */
export async function safeExtract(
  archive: string,
  dest: string,
  limits: IngestLimits = DEFAULT_LIMITS
): Promise<ExtractResult> {
  const started = Date.now();
  fs.mkdirSync(dest, { recursive: true });
  const destReal = fs.realpathSync(dest);

  const result: ExtractResult = {
    files: 0,
    members: 0,
    bytes: 0,
    skipped: 0,
    skippedReasons: {},
    durationMs: 0,
    rootPrefix: null,
  };
  const topLevel = new Set<string>();

  const skip = (reason: string) => {
    result.skipped += 1;
    result.skippedReasons[reason] = (result.skippedReasons[reason] ?? 0) + 1;
    return false;
  };

  let handle: number | null = null;
  let written = 0;

  const closeHandle = () => {
    if (handle !== null) {
      fs.closeSync(handle);
      handle = null;
    }
  };

  try {
    await readTar(
      archive,
      {
        async onEntry(entry: TarEntry) {
          if (Date.now() - started > limits.unpackDeadlineMs) {
            throw new UnsafeArchiveError('unpack_deadline', 'unpacking took longer than the deadline');
          }

          result.members += 1;
          if (result.members > limits.maxMembers) {
            throw new UnsafeArchiveError('too_many_files', `the archive has more than ${limits.maxMembers} members`);
          }

          const raw = entry.name.replace(/\\/g, '/');
          if (raw.startsWith('/') || raw.split('/').includes('..')) {
            throw new UnsafeArchiveError('path_escape', `a member points outside the archive root: ${JSON.stringify(entry.name)}`);
          }

          const rel = safeMemberPath(entry.name);
          if (!rel) return skip('unsafe_name');
          if (rel.split('/').length > limits.maxDepth) {
            throw new UnsafeArchiveError('too_deep', `a member is nested deeper than ${limits.maxDepth} directories`);
          }

          const target = path.join(destReal, rel);
          if (!insideDestination(destReal, target)) {
            throw new UnsafeArchiveError('path_escape', `a member resolves outside the destination: ${JSON.stringify(entry.name)}`);
          }

          topLevel.add(rel.split('/')[0]);

          if (entry.type === 'symlink' || entry.type === 'hardlink') return skip('link');
          if (entry.type === 'other') return skip('special_file');

          if (entry.type === 'directory') {
            fs.mkdirSync(target, { recursive: true });
            return false;
          }

          if (entry.size > limits.maxFileBytes) return skip('file_too_large');

          // The declared sizes are added up before anything is written, so an archive that promises
          // more than the limit is refused rather than half unpacked.
          if (result.bytes + entry.size > limits.maxTotalBytes) {
            throw new UnsafeArchiveError('unpacked_too_large', 'the archive unpacks to more than the size limit');
          }
          result.bytes += entry.size;

          fs.mkdirSync(path.dirname(target), { recursive: true });
          // 'wx' refuses to follow or overwrite anything already at that path.
          handle = fs.openSync(target, 'wx', 0o600);
          written = 0;
          return true;
        },

        onData(chunk: Buffer) {
          if (handle === null) return;
          written += chunk.length;
          fs.writeSync(handle, chunk);
        },

        onEntryEnd(entry: TarEntry) {
          closeHandle();
          if (written !== entry.size) {
            throw new UnsafeArchiveError('truncated', `the archive ends inside ${JSON.stringify(entry.name)}`);
          }
          result.files += 1;
        },
      },
      { maxArchiveBytes: limits.maxArchiveBytes }
    );
  } finally {
    closeHandle();
  }

  result.durationMs = Date.now() - started;
  result.rootPrefix = topLevel.size === 1 ? [...topLevel][0] : null;
  return result;
}
