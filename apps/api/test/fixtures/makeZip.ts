/**
 * Builds the ZIP archives the upload tests use (uploads up to 10 GB, 28 Sep 2026).
 *
 * Written byte by byte rather than with a library, because the point is archives no honest library
 * would make: a member that inflates past its declared size, a name that climbs out with "..", a
 * symbolic link, a directory forced into ZIP64 form. Generated at run time, never committed.
 */
import fs from 'node:fs';
import zlib from 'node:zlib';

export interface ZipMember {
  name: string;
  body?: Buffer | string;
  /** 0 stored, 8 deflate (the default), anything else to test an unsupported method. */
  method?: number;
  symlink?: boolean;
  encrypted?: boolean;
  /** Claim an uncompressed size the body does not have. */
  declaredSize?: number;
  /** Claim a checksum the body does not have. */
  crc32?: number;
}

/** Write `members` as a ZIP at `target`. With `zip64`, every size and offset goes in ZIP64 records. */
export function writeZip(target: string, members: ZipMember[], opts: { zip64?: boolean } = {}): string {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;

  for (const member of members) {
    const data = Buffer.isBuffer(member.body) ? member.body : Buffer.from(member.body ?? '');
    const method = member.method ?? 8;
    const stored = method === 8 ? zlib.deflateRawSync(data) : data;
    const crc = member.crc32 ?? zlib.crc32(data);
    const size = member.declaredSize ?? data.length;
    const name = Buffer.from(member.name, 'utf8');
    const flags = 0x800 | (member.encrypted ? 1 : 0);
    const version = opts.zip64 ? 45 : 20;

    const localExtra = opts.zip64 ? zip64Extra([size, stored.length]) : Buffer.alloc(0);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(version, 4);
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0x21, 12);
    local.writeUInt32LE(crc >>> 0, 14);
    local.writeUInt32LE(opts.zip64 ? 0xffffffff : stored.length, 18);
    local.writeUInt32LE(opts.zip64 ? 0xffffffff : size, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(localExtra.length, 28);
    locals.push(local, name, localExtra, stored);

    const centralExtra = opts.zip64 ? zip64Extra([size, stored.length, offset]) : Buffer.alloc(0);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    // Made by: 3 is Unix, which is what says the external attributes carry a file mode.
    central.writeUInt16LE(member.symlink ? (3 << 8) | version : version, 4);
    central.writeUInt16LE(version, 6);
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0x21, 14);
    central.writeUInt32LE(crc >>> 0, 16);
    central.writeUInt32LE(opts.zip64 ? 0xffffffff : stored.length, 20);
    central.writeUInt32LE(opts.zip64 ? 0xffffffff : size, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(centralExtra.length, 30);
    central.writeUInt32LE(member.symlink ? (0o120777 << 16) >>> 0 : 0, 38);
    central.writeUInt32LE(opts.zip64 ? 0xffffffff : offset, 42);
    centrals.push(central, name, centralExtra);

    offset += 30 + name.length + localExtra.length + stored.length;
  }

  const directory = Buffer.concat(centrals);
  const tail: Buffer[] = [];
  if (opts.zip64) {
    const record = Buffer.alloc(56);
    record.writeUInt32LE(0x06064b50, 0);
    record.writeBigUInt64LE(44n, 4);
    record.writeUInt16LE(45, 12);
    record.writeUInt16LE(45, 14);
    record.writeBigUInt64LE(BigInt(members.length), 24);
    record.writeBigUInt64LE(BigInt(members.length), 32);
    record.writeBigUInt64LE(BigInt(directory.length), 40);
    record.writeBigUInt64LE(BigInt(offset), 48);
    const locator = Buffer.alloc(20);
    locator.writeUInt32LE(0x07064b50, 0);
    locator.writeBigUInt64LE(BigInt(offset + directory.length), 8);
    locator.writeUInt32LE(1, 16);
    tail.push(record, locator);
  }
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(opts.zip64 ? 0xffff : members.length, 8);
  end.writeUInt16LE(opts.zip64 ? 0xffff : members.length, 10);
  end.writeUInt32LE(opts.zip64 ? 0xffffffff : directory.length, 12);
  end.writeUInt32LE(opts.zip64 ? 0xffffffff : offset, 16);
  tail.push(end);

  fs.writeFileSync(target, Buffer.concat([...locals, directory, ...tail]));
  return target;
}

function zip64Extra(values: number[]): Buffer {
  const extra = Buffer.alloc(4 + values.length * 8);
  extra.writeUInt16LE(0x0001, 0);
  extra.writeUInt16LE(values.length * 8, 2);
  values.forEach((value, i) => extra.writeBigUInt64LE(BigInt(value), 4 + i * 8));
  return extra;
}

/** A multipart/form-data body, for sending an upload through app.inject. */
export function multipart(parts: Array<{ name: string; value: string } | { name: string; filename: string; data: Buffer }>): {
  payload: Buffer;
  headers: Record<string, string>;
} {
  const boundary = `----spectra-test-${Date.now()}`;
  const chunks: Buffer[] = [];
  for (const part of parts) {
    if ('value' in part) {
      chunks.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${part.name}"\r\n\r\n${part.value}\r\n`));
    } else {
      chunks.push(
        Buffer.from(
          `--${boundary}\r\nContent-Disposition: form-data; name="${part.name}"; filename="${part.filename}"\r\nContent-Type: application/octet-stream\r\n\r\n`
        ),
        part.data,
        Buffer.from('\r\n')
      );
    }
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`));
  return { payload: Buffer.concat(chunks), headers: { 'content-type': `multipart/form-data; boundary=${boundary}` } };
}
