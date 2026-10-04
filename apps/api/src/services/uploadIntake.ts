/**
 * Receiving an upload (a ZIP, or a folder file by file) without holding it in memory (28 Sep 2026).
 *
 * Every part is streamed to a staging folder on the artifacts disk as it arrives, counted against the
 * upload limit (10 GB by default, AISE_MAX_UPLOAD_BYTES), and refused the moment it passes it. A
 * request that says up front it is too large, or that the disk has no room for, is refused before a
 * byte is read. Folder uploads leave vendored and build folders out (node_modules, .git, bin/Debug),
 * which the scanner never reads and which are usually most of the bytes.
 *
 * Shared by POST /projects/upload and POST /remediation/sessions, so both accept the same uploads.
 */
import fs from 'node:fs';
import path from 'node:path';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { FastifyRequest } from 'fastify';
import type { MultipartFile } from '@fastify/multipart';
import { getArtifactsDir } from '../db/client';
import { safeRelativePath } from './remediation/workspace';
import { isVendored } from './scan/inventory';
import { maxUploadBytes } from './scan/limits';
import { formatBytes, vendoredRoot } from './scan/safeExtractZip';

/** Files in one folder upload, vendored folders not counted. */
export const MAX_FOLDER_FILES = 100_000;

/** Room kept free beyond an upload and its unpacked copy (the upload needs twice its size, plus this). */
const DISK_MARGIN_BYTES = 512 * 1024 ** 2;

export class UploadRefused extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'UploadRefused';
  }
}

export type ReceivedUpload =
  | { kind: 'zip'; zipPath: string; filename: string; bytes: number; fields: Record<string, string> }
  | { kind: 'folder'; dir: string; files: number; bytes: number; vendored: string[]; fields: Record<string, string> }
  | { kind: 'none'; fields: Record<string, string> };

/**
 * Read a multipart upload into `staging` (from uploadStagingDir). The caller removes the staging
 * folder when it is done, whatever happened. `archiveField` names the part that carries a ZIP; with
 * `folders`, parts named `file` are files of a folder, each after a `path` field with its path.
 */
export async function receiveUpload(
  req: FastifyRequest,
  staging: string,
  options: { archiveField: string | ((fieldname: string) => boolean); folders: boolean }
): Promise<ReceivedUpload> {
  const limit = maxUploadBytes();
  refuseEarly(req, limit);

  // A refusal found while the upload is arriving is only answered once all of it has been read:
  // a reply sent while the browser is still sending reaches the page as "the connection closed",
  // never as the reason. What arrives after the refusal is read and thrown away, not written.
  let refusal: UploadRefused | null = null;
  const refuse = async (part: MultipartFile, reason: UploadRefused) => {
    refusal ??= reason;
    await drain(part);
  };

  const fields: Record<string, string> = {};
  const isArchive = typeof options.archiveField === 'string' ? (f: string) => f === options.archiveField : options.archiveField;
  let zip: { zipPath: string; filename: string } | null = null;
  const folderDir = path.join(staging, 'folder');
  const vendored = new Set<string>();
  let pendingPath: string | null = null;
  let files = 0;
  let total = 0;

  for await (const part of req.parts()) {
    if (part.type === 'field') {
      if (part.fieldname === 'path') pendingPath = String(part.value ?? '');
      else fields[part.fieldname] = String(part.value ?? '').slice(0, 2000);
      continue;
    }

    if (refusal) {
      await drain(part);
      continue;
    }

    if (isArchive(part.fieldname)) {
      if (zip) {
        await drain(part); // one archive per upload; a second one is ignored
        continue;
      }
      if (!/\.zip$/i.test(part.filename)) {
        await refuse(part, new UploadRefused(400, 'NOT_A_ZIP', 'The archive must be a .zip file.'));
        continue;
      }
      const zipPath = path.join(staging, 'upload.zip');
      const received = await streamTo(part, zipPath, limit - total);
      total += received.written;
      if (received.over) refusal ??= tooLarge(limit);
      else zip = { zipPath, filename: part.filename };
      continue;
    }

    if (options.folders && part.fieldname === 'file') {
      const rel = safeRelativePath(pendingPath ?? part.filename);
      pendingPath = null;
      if (!rel) {
        await refuse(part, new UploadRefused(400, 'UNSAFE_PATH', `Refused a file with an unsafe path: ${part.filename}`));
        continue;
      }
      if (isVendored(rel)) {
        vendored.add(vendoredRoot(rel));
        await drain(part);
        continue;
      }
      files += 1;
      if (files > MAX_FOLDER_FILES) {
        await refuse(
          part,
          new UploadRefused(413, 'TOO_MANY_FILES', `Folders are limited to ${MAX_FOLDER_FILES.toLocaleString('en-GB')} files (vendored folders such as node_modules are not counted). Upload a ZIP instead.`)
        );
        continue;
      }
      const dest = path.join(folderDir, rel);
      // The same path twice, or twice in different case (one file on Windows and macOS), or a file
      // where a folder is: the first one wins and the rest are not written.
      if (!makeParent(dest) || fs.existsSync(dest)) {
        files -= 1;
        await drain(part);
        continue;
      }
      const received = await streamTo(part, dest, limit - total);
      total += received.written;
      if (received.over) refusal ??= tooLarge(limit);
      continue;
    }

    await drain(part); // a part we did not ask for
  }

  if (refusal) throw refusal;

  if (zip) return { kind: 'zip', ...zip, bytes: total, fields };
  if (files) return { kind: 'folder', dir: folderDir, files, bytes: total, vendored: [...vendored].sort(), fields };
  return { kind: 'none', fields };
}

function tooLarge(limit: number, bytes?: number): UploadRefused {
  const size = bytes ? `This upload is ${formatBytes(bytes)}; ` : '';
  return new UploadRefused(413, 'UPLOAD_TOO_LARGE', `${size}uploads are limited to ${formatBytes(limit)}.`);
}

/** The request's own size, before any of it is read: over the limit, or more than the disk can hold. */
function refuseEarly(req: FastifyRequest, limit: number): void {
  const declared = Number(req.headers['content-length']);
  if (!Number.isFinite(declared) || declared <= 0) return;
  // Multipart framing and the form fields add a little around the files themselves.
  if (declared > limit + 1024 ** 2) throw tooLarge(limit, declared);
  try {
    const stats = fs.statfsSync(getArtifactsDir());
    const free = Number(stats.bavail) * Number(stats.bsize);
    if (free < declared * 2 + DISK_MARGIN_BYTES) {
      throw new UploadRefused(507, 'NO_SPACE', `The server has ${formatBytes(free)} free, not enough to receive and unpack a ${formatBytes(declared)} upload.`);
    }
  } catch (error) {
    if (error instanceof UploadRefused) throw error;
  }
}

/**
 * Write one part to `dest` while it fits in `room` (what is left of the upload limit). Past that the
 * rest of the part is still read, so the request keeps flowing, but nothing more is written: the
 * caller refuses the upload once the whole request has arrived.
 */
async function streamTo(part: MultipartFile, dest: string, room: number): Promise<{ written: number; over: boolean }> {
  let written = 0;
  let over = false;
  const counter = new Transform({
    transform(chunk: Buffer, _encoding, done) {
      written += chunk.length;
      if (written > room) {
        over = true;
        done();
      } else done(null, chunk);
    },
  });
  await pipeline(part.file, counter, fs.createWriteStream(dest, { flags: 'wx' }));
  // The multipart plugin's own ceiling (the same limit, set in app.ts) cuts the part short instead.
  return { written: Math.min(written, room), over: over || part.file.truncated };
}

/**
 * How big an upload the server can take right now: the upload limit, or less when the disk has
 * less room than receiving and unpacking it needs. The console asks before it sends anything.
 */
export function uploadCapacity(): { maxUploadBytes: number; freeBytes: number | null; acceptsUpTo: number; maxFolderFiles: number } {
  const limit = maxUploadBytes();
  let free: number | null = null;
  try {
    const stats = fs.statfsSync(getArtifactsDir());
    free = Number(stats.bavail) * Number(stats.bsize);
  } catch {
    // Not every platform reports it; the upload itself then finds out.
  }
  const byDisk = free === null ? limit : Math.max(0, Math.floor((free - DISK_MARGIN_BYTES) / 2));
  return { maxUploadBytes: limit, freeBytes: free, acceptsUpTo: Math.min(limit, byDisk), maxFolderFiles: MAX_FOLDER_FILES };
}

function makeParent(file: string): boolean {
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    return true;
  } catch {
    return false;
  }
}

async function drain(part: MultipartFile): Promise<void> {
  part.file.resume();
  await new Promise<void>((resolve) => part.file.once('end', resolve).once('error', () => resolve()));
}
