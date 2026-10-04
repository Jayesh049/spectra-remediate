/**
 * Reading a ZIP archive from disk, one member at a time (uploads up to 10 GB, 28 Sep 2026).
 *
 * A ZIP keeps its table of contents (the central directory) at the end of the file, so an upload is
 * written to disk first and read from there: never held in memory whole. ZIP64 is supported, which an
 * archive needs past 4 GB or 65,535 members. Only the two compression methods in real use are read
 * (stored and deflate); anything else is reported as unsupported and skipped by the caller.
 *
 * Every member's bytes are checked against what the directory declared for it: a member that
 * inflates to more than its declared size is refused mid-stream (that is how a zip bomb works), and
 * one that ends short or fails its CRC is a damaged archive.
 */
import fs from 'node:fs';
import { Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import zlib from 'node:zlib';
import { UnsafeArchiveError } from './limits';

export interface ZipEntry {
  /** The name as stored, before any cleaning. */
  name: string;
  /** 0 stored, 8 deflate; anything else is unsupported. */
  method: number;
  compressedSize: number;
  /** The uncompressed size the directory declares. */
  size: number;
  crc32: number;
  localHeaderOffset: number;
  isDirectory: boolean;
  isSymlink: boolean;
  encrypted: boolean;
}

const EOCD = 0x06054b50;
const ZIP64_LOCATOR = 0x07064b50;
const ZIP64_EOCD = 0x06064b50;
const CENTRAL = 0x02014b50;
const LOCAL = 0x04034b50;

/** An open archive: its directory, and a handle to read members through. */
export class ZipArchive {
  private constructor(
    readonly path: string,
    private readonly fd: fs.promises.FileHandle,
    readonly size: number,
    readonly entries: ZipEntry[]
  ) {}

  /** Open an archive and read its directory. Refuses one with more members than `maxMembers`. */
  static async open(path: string, maxMembers: number): Promise<ZipArchive> {
    const fd = await fs.promises.open(path, 'r');
    try {
      const { size } = await fd.stat();
      const entries = await readDirectory(fd, size, maxMembers);
      return new ZipArchive(path, fd, size, entries);
    } catch (error) {
      await fd.close();
      throw error;
    }
  }

  async close(): Promise<void> {
    await this.fd.close();
  }

  /**
   * Write one member to `target` (which must not exist). The output may never exceed the declared
   * size; it must match it exactly, and match the declared CRC.
   */
  async extract(entry: ZipEntry, target: string): Promise<number> {
    const header = await readAt(this.fd, entry.localHeaderOffset, 30);
    if (header.readUInt32LE(0) !== LOCAL) throw damaged(`no local header for ${JSON.stringify(entry.name)}`);
    const dataStart = entry.localHeaderOffset + 30 + header.readUInt16LE(26) + header.readUInt16LE(28);
    if (dataStart + entry.compressedSize > this.size) throw damaged(`${JSON.stringify(entry.name)} runs past the end of the archive`);

    let written = 0;
    let crc = 0;
    const guard = new Transform({
      transform(chunk: Buffer, _encoding, done) {
        written += chunk.length;
        if (written > entry.size) {
          done(new UnsafeArchiveError('size_mismatch', `${JSON.stringify(entry.name)} unpacks to more than its declared size`));
          return;
        }
        crc = zlib.crc32(chunk, crc);
        done(null, chunk);
      },
    });

    // 'wx' refuses to follow or overwrite anything already at that path.
    const out = fs.createWriteStream(target, { flags: 'wx', mode: 0o600 });
    if (entry.compressedSize === 0) {
      out.end();
      await new Promise<void>((resolve, reject) => out.on('finish', resolve).on('error', reject));
    } else {
      // Through the raw descriptor: a stream per member on the FileHandle itself would leave a
      // listener behind on it for each of thousands of members.
      const source = fs.createReadStream('', { fd: this.fd.fd, start: dataStart, end: dataStart + entry.compressedSize - 1, autoClose: false });
      const steps = entry.method === 8 ? [source, zlib.createInflateRaw(), guard, out] : [source, guard, out];
      await pipeline(steps as unknown as [NodeJS.ReadableStream, NodeJS.WritableStream]);
    }

    if (written !== entry.size) throw damaged(`${JSON.stringify(entry.name)} ends before its declared size`);
    if ((crc >>> 0) !== (entry.crc32 >>> 0)) throw damaged(`${JSON.stringify(entry.name)} fails its checksum`);
    return written;
  }
}

function damaged(message: string): UnsafeArchiveError {
  return new UnsafeArchiveError('damaged', `the archive is damaged: ${message}`);
}

async function readAt(fd: fs.promises.FileHandle, position: number, length: number): Promise<Buffer> {
  const buffer = Buffer.alloc(length);
  const { bytesRead } = await fd.read(buffer, 0, length, position);
  if (bytesRead !== length) throw damaged('it ends early');
  return buffer;
}

/** The central directory: where it is (ZIP64 when the classic fields overflow), then every entry. */
async function readDirectory(fd: fs.promises.FileHandle, size: number, maxMembers: number): Promise<ZipEntry[]> {
  if (size < 22) throw new UnsafeArchiveError('not_a_zip', 'the file is not a ZIP archive');
  const tailLength = Math.min(size, 22 + 0xffff);
  const tail = await readAt(fd, size - tailLength, tailLength);
  let eocd = -1;
  for (let i = tailLength - 22; i >= 0; i--) {
    if (tail.readUInt32LE(i) === EOCD) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new UnsafeArchiveError('not_a_zip', 'the file is not a ZIP archive (no end of central directory)');

  let count = tail.readUInt16LE(eocd + 10);
  let directorySize = tail.readUInt32LE(eocd + 12);
  let directoryOffset = tail.readUInt32LE(eocd + 16);

  // ZIP64: a locator just before the classic record points at the 64-bit one.
  if (eocd >= 20 && tail.readUInt32LE(eocd - 20) === ZIP64_LOCATOR) {
    const recordOffset = Number(tail.readBigUInt64LE(eocd - 20 + 8));
    const record = await readAt(fd, recordOffset, 56);
    if (record.readUInt32LE(0) !== ZIP64_EOCD) throw damaged('broken ZIP64 end record');
    count = Number(record.readBigUInt64LE(32));
    directorySize = Number(record.readBigUInt64LE(40));
    directoryOffset = Number(record.readBigUInt64LE(48));
  }

  if (count > maxMembers) throw new UnsafeArchiveError('too_many_files', `the archive has more than ${maxMembers} members`);
  // A directory entry is at least 46 bytes; one that claims to be much larger than its members need is not honest.
  if (directoryOffset + directorySize > size || directorySize > count * (46 + 0xffff * 3) + 46) {
    throw damaged('the central directory does not fit the file');
  }

  const directory = await readAt(fd, directoryOffset, directorySize);
  const entries: ZipEntry[] = [];
  let pos = 0;
  for (let n = 0; n < count; n++) {
    if (pos + 46 > directory.length || directory.readUInt32LE(pos) !== CENTRAL) throw damaged('broken central directory');
    const madeBy = directory.readUInt16LE(pos + 4);
    const flags = directory.readUInt16LE(pos + 8);
    const method = directory.readUInt16LE(pos + 10);
    const crc32 = directory.readUInt32LE(pos + 16);
    let compressedSize = directory.readUInt32LE(pos + 20);
    let size = directory.readUInt32LE(pos + 24);
    const nameLength = directory.readUInt16LE(pos + 28);
    const extraLength = directory.readUInt16LE(pos + 30);
    const commentLength = directory.readUInt16LE(pos + 32);
    const external = directory.readUInt32LE(pos + 38);
    let localHeaderOffset = directory.readUInt32LE(pos + 42);

    const nameBytes = directory.subarray(pos + 46, pos + 46 + nameLength);
    // Bit 11: UTF-8 names. Without it the name is in the old DOS code page; latin1 keeps ASCII intact.
    const name = nameBytes.toString(flags & 0x800 ? 'utf8' : 'latin1');

    // ZIP64 extra field: the 64-bit values of whichever fields overflowed, in this order.
    let extra = pos + 46 + nameLength;
    const extraEnd = extra + extraLength;
    while (extra + 4 <= extraEnd) {
      const id = directory.readUInt16LE(extra);
      const length = directory.readUInt16LE(extra + 2);
      if (id === 0x0001) {
        let field = extra + 4;
        if (size === 0xffffffff) {
          size = Number(directory.readBigUInt64LE(field));
          field += 8;
        }
        if (compressedSize === 0xffffffff) {
          compressedSize = Number(directory.readBigUInt64LE(field));
          field += 8;
        }
        if (localHeaderOffset === 0xffffffff) localHeaderOffset = Number(directory.readBigUInt64LE(field));
      }
      extra += 4 + length;
    }

    const unixMode = (madeBy >> 8) === 3 ? (external >>> 16) & 0o170000 : 0;
    entries.push({
      name,
      method,
      compressedSize,
      size,
      crc32,
      localHeaderOffset,
      isDirectory: /[\\/]$/.test(name),
      isSymlink: unixMode === 0o120000,
      encrypted: (flags & 1) === 1,
    });
    pos = extraEnd + commentLength;
  }
  return entries;
}
