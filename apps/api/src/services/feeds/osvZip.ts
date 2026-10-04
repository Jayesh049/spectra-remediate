/**
 * Reading OSV's per-ecosystem exports (all.zip) and scoring their CVSS vectors.
 *
 * A TypeScript copy of the reader and calculator in scripts/osv-refresh.mjs, which the API cannot
 * import (it is an ES module outside src). The two are pinned together by a parity test, so a fix in
 * one has to be made in the other.
 */
import zlib from 'node:zlib';

export interface ZipEntry {
  name: string;
  data: Buffer;
}

/** Enough of the ZIP format to read OSV's exports, ZIP64 included (npm has more than 65,535 entries). */
export function* zipEntries(buffer: Buffer): Generator<ZipEntry> {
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

function roundUp(value: number): number {
  const whole = Math.round(value * 100000);
  return whole % 10000 === 0 ? whole / 100000 : (Math.floor(whole / 10000) + 1) / 10;
}

/** CVSS 3.x base score from a vector, or null when the vector is not one this can read. */
export function cvss3BaseScore(vector: string): number | null {
  const metrics = Object.fromEntries(vector.split('/').slice(1).map((part) => part.split(':'))) as Record<string, string>;
  const changed = metrics.S === 'C';
  const AV = ({ N: 0.85, A: 0.62, L: 0.55, P: 0.2 } as Record<string, number>)[metrics.AV];
  const AC = ({ L: 0.77, H: 0.44 } as Record<string, number>)[metrics.AC];
  const PR = ({ N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 } as Record<string, number>)[metrics.PR];
  const UI = ({ N: 0.85, R: 0.62 } as Record<string, number>)[metrics.UI];
  const cia = (x: string): number | undefined => ({ H: 0.56, L: 0.22, N: 0 } as Record<string, number>)[x];
  const C = cia(metrics.C);
  const I = cia(metrics.I);
  const A = cia(metrics.A);
  if (AV === undefined || AC === undefined || PR === undefined || UI === undefined || C === undefined || I === undefined || A === undefined) {
    return null;
  }
  const iss = 1 - (1 - C) * (1 - I) * (1 - A);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * AV * AC * PR * UI;
  return roundUp(Math.min(changed ? 1.08 * (impact + exploitability) : impact + exploitability, 10));
}

/** The label GitHub advisories carry, when there is no CVSS 3 vector to compute from. */
export const LABEL_SCORE: Record<string, number> = { CRITICAL: 9.5, HIGH: 7.5, MODERATE: 5.5, MEDIUM: 5.5, LOW: 3 };
