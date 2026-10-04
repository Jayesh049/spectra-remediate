/**
 * A tar reader written here rather than taken from a package (Phase 1, WP-1.1).
 *
 * The archive is the attack surface, so the code that opens it is ours, small enough to read in one
 * sitting, and refuses on the header before a single byte is written. It reads plain and gzipped
 * tar, understands the ustar and GNU long-name headers that GitHub tarballs use, and reports links
 * and devices as what they are so the caller can skip them.
 */
import { createReadStream } from 'node:fs';
import { createGunzip } from 'node:zlib';
import { pipeline } from 'node:stream/promises';
import { Writable } from 'node:stream';
import { UnsafeArchiveError } from './limits';

const BLOCK = 512;

export type EntryType = 'file' | 'directory' | 'symlink' | 'hardlink' | 'other';

export interface TarEntry {
  name: string;
  size: number;
  type: EntryType;
  linkName: string;
  mode: number;
}

/**
 * Called for every entry. Return `false` to skip the body, `true` to receive it in `onData`.
 * Throwing stops the whole read, which is how a refusal travels out.
 */
export interface TarHandlers {
  onEntry(entry: TarEntry): boolean | Promise<boolean>;
  onData?(chunk: Buffer, entry: TarEntry): void | Promise<void>;
  onEntryEnd?(entry: TarEntry): void | Promise<void>;
}

function parseOctal(buf: Buffer, offset: number, length: number): number {
  let raw = buf.subarray(offset, offset + length).toString('latin1');
  const nul = raw.indexOf('\0');
  if (nul >= 0) raw = raw.slice(0, nul);
  raw = raw.trim();
  if (!raw) return 0;
  // GNU base-256 encoding for large values: the top bit of the first byte is set.
  if (buf[offset] & 0x80) {
    let value = 0;
    for (let i = offset; i < offset + length; i++) value = value * 256 + (buf[i] & (i === offset ? 0x7f : 0xff));
    return value;
  }
  const value = Number.parseInt(raw, 8);
  return Number.isFinite(value) ? value : 0;
}

function parseString(buf: Buffer, offset: number, length: number): string {
  const raw = buf.subarray(offset, offset + length);
  const nul = raw.indexOf(0);
  return (nul >= 0 ? raw.subarray(0, nul) : raw).toString('utf8');
}

function typeOf(flag: string): EntryType {
  switch (flag) {
    case '0':
    case '\0':
    case '7':
      return 'file';
    case '5':
      return 'directory';
    case '2':
      return 'symlink';
    case '1':
      return 'hardlink';
    default:
      return 'other';
  }
}

function checksumMatches(header: Buffer): boolean {
  const declared = parseOctal(header, 148, 8);
  let signed = 0;
  let unsigned = 0;
  for (let i = 0; i < BLOCK; i++) {
    const byte = i >= 148 && i < 156 ? 0x20 : header[i];
    unsigned += byte;
    signed += byte > 127 ? byte - 256 : byte;
  }
  return declared === unsigned || declared === signed;
}

/**
 * Walks a tar archive, calling the handlers. The archive is streamed, so nothing is held in memory
 * beyond one block, and a refusal (a thrown error) stops the read immediately.
 */
export async function readTar(archivePath: string, handlers: TarHandlers, opts: { gzip?: boolean; maxArchiveBytes?: number } = {}): Promise<void> {
  const gzip = opts.gzip ?? /\.t?gz$|\.tar\.gz$/i.test(archivePath);
  const maxArchiveBytes = opts.maxArchiveBytes ?? Number.POSITIVE_INFINITY;

  let pending: Buffer = Buffer.alloc(0);
  let readBytes = 0;

  // State across chunks: either reading headers or streaming one entry's body. `tail` holds the
  // same entry in an object so the check after the stream ends can still see it.
  const tail: { entry: TarEntry | null; remaining: number; extension: boolean; wanted: boolean } = {
    entry: null,
    remaining: 0,
    extension: false,
    wanted: false,
  };
  let current: TarEntry | null = null;
  let wanted = false;
  let remaining = 0;
  let padding = 0;
  let emptyBlocks = 0;
  let longName: string | null = null;
  let pendingExtension: 'longname' | 'pax' | null = null;
  let extensionBuffer: Buffer[] = [];

  const sink = new Writable({
    async write(chunk: Buffer, _enc, done) {
      try {
        readBytes += chunk.length;
        if (readBytes > maxArchiveBytes) {
          throw new UnsafeArchiveError('archive_too_large', 'the archive itself is over the size limit');
        }
        pending = pending.length ? Buffer.concat([pending, chunk]) : chunk;

        for (;;) {
          if (current) {
            if (remaining > 0) {
              if (!pending.length) break;
              const take = Math.min(remaining, pending.length);
              const body = pending.subarray(0, take);
              pending = pending.subarray(take);
              remaining -= take;
              tail.remaining = remaining;
              if (pendingExtension) extensionBuffer.push(Buffer.from(body));
              else if (wanted && handlers.onData) await handlers.onData(body, current);
              continue;
            }
            if (padding > 0) {
              if (!pending.length) break;
              const take = Math.min(padding, pending.length);
              pending = pending.subarray(take);
              padding -= take;
              continue;
            }
            if (pendingExtension) {
              const text = Buffer.concat(extensionBuffer).toString('utf8');
              if (pendingExtension === 'longname') longName = text.replace(/\0+$/, '');
              else {
                const match = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(text);
                if (match) longName = match[1];
              }
              extensionBuffer = [];
              pendingExtension = null;
            } else if (wanted && handlers.onEntryEnd) {
              await handlers.onEntryEnd(current);
            }
            current = null;
            tail.entry = null;
            continue;
          }

          if (pending.length < BLOCK) break;
          const header = pending.subarray(0, BLOCK);
          pending = pending.subarray(BLOCK);

          if (header.every((b) => b === 0)) {
            emptyBlocks += 1;
            if (emptyBlocks >= 2) return done();
            continue;
          }
          emptyBlocks = 0;

          if (!checksumMatches(header)) {
            throw new UnsafeArchiveError('bad_header', 'the archive has a corrupt or forged header');
          }

          const flag = String.fromCharCode(header[156]);
          const prefix = parseString(header, 345, 155);
          const base = parseString(header, 0, 100);
          const name = longName ?? (prefix ? `${prefix}/${base}` : base);
          const size = parseOctal(header, 124, 12);
          const entry: TarEntry = {
            name,
            size,
            type: typeOf(flag),
            linkName: parseString(header, 157, 100),
            mode: parseOctal(header, 100, 8),
          };

          remaining = size;
          padding = size % BLOCK === 0 ? 0 : BLOCK - (size % BLOCK);
          current = entry;
          tail.entry = entry;

          if (flag === 'L') {
            pendingExtension = 'longname';
            wanted = false;
            tail.extension = true;
            continue;
          }
          if (flag === 'x' || flag === 'X') {
            pendingExtension = 'pax';
            wanted = false;
            tail.extension = true;
            continue;
          }
          if (flag === 'g') {
            // A global header applies to the rest of the archive; nothing here needs it.
            pendingExtension = null;
            wanted = false;
            continue;
          }

          longName = null;
          wanted = (await handlers.onEntry(entry)) === true;
          tail.wanted = wanted;
          tail.extension = false;
        }
        done();
      } catch (error) {
        done(error as Error);
      }
    },
  });

  const source = createReadStream(archivePath);
  if (gzip) await pipeline(source, createGunzip(), sink);
  else await pipeline(source, sink);

  // The stream ended while an entry was still expected: the archive was cut short, or is lying
  // about its sizes. Either way it is not something to hand on as if it had unpacked.
  if (tail.entry && (tail.remaining > 0 || tail.extension)) {
    throw new UnsafeArchiveError('truncated', `the archive ends inside ${JSON.stringify(tail.entry.name)}`);
  }
  if (tail.entry && tail.wanted && handlers.onEntryEnd) await handlers.onEntryEnd(tail.entry);
}
