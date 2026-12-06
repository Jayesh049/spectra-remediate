/**
 * T-P3-ING-LIM — bounded compressed / decompressed ingest (WP-A5.1).
 * T-P3-ING-EPS — per-tenant events-per-second soft cap (WP-3.4 eng stub).
 */
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { afterEach, describe, test } from 'node:test';
import {
  assertCompressedByteLength,
  decodeIngestRawBody,
  INGEST_MAX_COMPRESSED_BYTES,
  INGEST_MAX_DECOMPRESSED_BYTES,
  IngestPayloadCorruptError,
  IngestPayloadTooLargeError,
  wantsGzip,
} from '../src/services/traffic/ingestLimits';
import {
  assertIngestEpsOk,
  IngestRateLimitedError,
  resetIngestEps,
} from '../src/services/traffic/ingestEps';

describe('T-P3-ING-LIM ingest bounds', () => {
  test('T-P3-ING-LIM-01 compressed over 4 MiB refused', () => {
    assert.throws(
      () => assertCompressedByteLength(INGEST_MAX_COMPRESSED_BYTES + 1),
      (e: unknown) => e instanceof IngestPayloadTooLargeError,
    );
    assert.doesNotThrow(() => assertCompressedByteLength(INGEST_MAX_COMPRESSED_BYTES));
  });

  test('T-P3-ING-LIM-02 gzip bomb over 32 MiB refused', () => {
    const bomb = zlib.gzipSync(Buffer.alloc(INGEST_MAX_DECOMPRESSED_BYTES + 1024, 1));
    assert.ok(bomb.byteLength <= INGEST_MAX_COMPRESSED_BYTES);
    assert.throws(
      () => decodeIngestRawBody(bomb, 'gzip'),
      (e: unknown) => e instanceof IngestPayloadTooLargeError,
    );
  });

  test('T-P3-ING-LIM-03 valid gzip JSON decodes under caps', () => {
    const payload = Buffer.from(JSON.stringify({ events: [{ method: 'GET', path: '/x', status: 200 }] }));
    const gz = zlib.gzipSync(payload);
    const out = decodeIngestRawBody(gz, 'gzip');
    assert.equal(out.toString('utf8'), payload.toString('utf8'));
    assert.ok(wantsGzip('gzip'));
    assert.ok(!wantsGzip(undefined));
  });

  test('T-P3-ING-LIM-04 corrupt gzip → corrupt error', () => {
    assert.throws(
      () => decodeIngestRawBody(Buffer.from('not-gzip'), 'gzip'),
      (e: unknown) => e instanceof IngestPayloadCorruptError,
    );
  });
});

describe('T-P3-ING-EPS per-tenant soft cap', () => {
  afterEach(() => resetIngestEps());

  test('T-P3-ING-EPS-01 allows under max then refuses', () => {
    const now = 1_700_000_000_000;
    assert.deepEqual(
      assertIngestEpsOk({ tenantId: 't-eps', eventCount: 3, nowMs: now, maxEps: 5 }),
      { used: 3, limit: 5 },
    );
    assert.throws(
      () => assertIngestEpsOk({ tenantId: 't-eps', eventCount: 3, nowMs: now, maxEps: 5 }),
      (e: unknown) => e instanceof IngestRateLimitedError && (e as IngestRateLimitedError).code === 'ingest_rate_limited',
    );
  });

  test('T-P3-ING-EPS-02 new second window resets counter', () => {
    const t0 = 1_700_000_000_000;
    assertIngestEpsOk({ tenantId: 't-eps2', eventCount: 5, nowMs: t0, maxEps: 5 });
    assert.doesNotThrow(() =>
      assertIngestEpsOk({ tenantId: 't-eps2', eventCount: 5, nowMs: t0 + 1000, maxEps: 5 }),
    );
  });
});
