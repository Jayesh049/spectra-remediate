/**
 * WP-A5.1 / starter ingest_limits — bounded compressed + decompressed ingest bodies.
 * Caps: 4 MiB on the wire, 32 MiB after gunzip (streaming refuse via maxOutputLength).
 */
import zlib from 'node:zlib';

export const INGEST_MAX_COMPRESSED_BYTES = 4 * 1024 * 1024;
export const INGEST_MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024;

export class IngestPayloadTooLargeError extends Error {
  readonly status = 413;
  readonly code = 'ingest_payload_too_large';
  constructor(message = 'Ingest payload exceeds size limits') {
    super(message);
    this.name = 'IngestPayloadTooLargeError';
  }
}

export class IngestPayloadCorruptError extends Error {
  readonly status = 400;
  readonly code = 'ingest_payload_corrupt';
  constructor(message = 'Ingest payload could not be decoded') {
    super(message);
    this.name = 'IngestPayloadCorruptError';
  }
}

export function assertCompressedByteLength(bytes: number): void {
  if (bytes > INGEST_MAX_COMPRESSED_BYTES) {
    throw new IngestPayloadTooLargeError(
      `compressed body ${bytes} exceeds ${INGEST_MAX_COMPRESSED_BYTES} bytes`,
    );
  }
}

function encodingList(contentEncoding: string | string[] | undefined): string {
  if (!contentEncoding) return '';
  return Array.isArray(contentEncoding) ? contentEncoding.join(',') : contentEncoding;
}

/** True when Content-Encoding requests gzip (possibly among others). */
export function wantsGzip(contentEncoding: string | string[] | undefined): boolean {
  return /(?:^|[\s,])gzip(?:[\s,]|$)/i.test(encodingList(contentEncoding));
}

/**
 * Enforce compressed cap; optionally gunzip with hard decompressed cap.
 * Returns UTF-8 bytes ready for JSON.parse.
 */
export function decodeIngestRawBody(
  raw: Buffer,
  contentEncoding?: string | string[],
): Buffer {
  assertCompressedByteLength(raw.byteLength);
  if (!wantsGzip(contentEncoding)) return raw;
  try {
    return zlib.gunzipSync(raw, { maxOutputLength: INGEST_MAX_DECOMPRESSED_BYTES });
  } catch (e) {
    const err = e as NodeJS.ErrnoException;
    if (err?.code === 'ERR_BUFFER_TOO_LARGE') {
      throw new IngestPayloadTooLargeError(
        `decompressed body exceeds ${INGEST_MAX_DECOMPRESSED_BYTES} bytes`,
      );
    }
    throw new IngestPayloadCorruptError('gzip body corrupt or incomplete');
  }
}
