/**
 * T-P8-MET — pack fingerprint helpers (no finance numbers in product path).
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { buildMetricsPackMeta, packsReconcileWithinTolerance } from '../src/services/exit/metricsPack';

describe('exit metrics pack (T-P8-MET)', () => {
  test('T-P8-MET-01 pack SHA256 is stable for same payload', () => {
    const a = buildMetricsPackMeta({
      windowStart: '2026-01-01',
      windowEnd: '2026-01-31',
      canonicalPayload: '{"rows":[]}',
      rowCountClaim: 0,
    });
    const b = buildMetricsPackMeta({
      windowStart: '2026-01-01',
      windowEnd: '2026-01-31',
      canonicalPayload: '{"rows":[]}',
      rowCountClaim: 0,
    });
    assert.equal(a.sha256, b.sha256);
    assert.ok(!JSON.stringify(a).toLowerCase().includes('mrr'));
  });

  test('T-P8-MET-02 different payloads diverge', () => {
    const a = buildMetricsPackMeta({
      windowStart: '2026-02-01',
      windowEnd: '2026-02-28',
      canonicalPayload: '{"rows":1}',
      rowCountClaim: 1,
    });
    const b = buildMetricsPackMeta({
      windowStart: '2026-02-01',
      windowEnd: '2026-02-28',
      canonicalPayload: '{"rows":2}',
      rowCountClaim: 2,
    });
    assert.notEqual(a.sha256, b.sha256);
    assert.equal(packsReconcileWithinTolerance(a, b, 0), false);
    assert.equal(packsReconcileWithinTolerance(a, b, 1), true);
  });

  test('T-P8-MET-03 packId embeds window month only', () => {
    const a = buildMetricsPackMeta({
      windowStart: '2026-03-01',
      windowEnd: '2026-03-31',
      canonicalPayload: '{}',
      rowCountClaim: 0,
    });
    assert.ok(a.packId.startsWith('pack-2026-03-'));
  });

  test('T-P8-MET-04 identical SHA256 reconciles regardless of row claim delta', () => {
    const a = buildMetricsPackMeta({
      windowStart: '2026-04-01',
      windowEnd: '2026-04-30',
      canonicalPayload: '{"x":1}',
      rowCountClaim: 10,
    });
    const b = { ...a, rowCountClaim: 999 };
    assert.equal(packsReconcileWithinTolerance(a, b, 0), true);
  });

  test('T-P8-MET-05 meta JSON never includes revenue or books fields', () => {
    const a = buildMetricsPackMeta({
      windowStart: '2026-05-01',
      windowEnd: '2026-05-31',
      canonicalPayload: '{"books":true,"arr":1}',
      rowCountClaim: 1,
    });
    const keys = Object.keys(a).map((k) => k.toLowerCase());
    assert.ok(!keys.includes('arr'));
    assert.ok(!keys.includes('books'));
    assert.ok(!keys.includes('revenue'));
    assert.ok(!keys.includes('mrr'));
    assert.equal(a.sha256.length, 64);
    assert.ok(!a.canonicalPayload);
  });

  test('T-P8-MET-06 ≤2% row delta tolerance helper', () => {
    const a = buildMetricsPackMeta({
      windowStart: '2026-06-01',
      windowEnd: '2026-06-30',
      canonicalPayload: 'a',
      rowCountClaim: 100,
    });
    const b = buildMetricsPackMeta({
      windowStart: '2026-06-01',
      windowEnd: '2026-06-30',
      canonicalPayload: 'b',
      rowCountClaim: 102,
    });
    assert.equal(packsReconcileWithinTolerance(a, b, 2), true);
    assert.equal(packsReconcileWithinTolerance(a, b, 1), false);
  });

  test('T-P8-MET-07 window bounds preserved on meta', () => {
    const a = buildMetricsPackMeta({
      windowStart: '2026-07-01',
      windowEnd: '2026-07-31',
      canonicalPayload: 'july',
      rowCountClaim: 7,
    });
    assert.equal(a.windowStart, '2026-07-01');
    assert.equal(a.windowEnd, '2026-07-31');
    assert.equal(a.rowCountClaim, 7);
  });

  test('T-P8-MET-08 empty payload still fingerprints', () => {
    const a = buildMetricsPackMeta({
      windowStart: '2026-08-01',
      windowEnd: '2026-08-31',
      canonicalPayload: '',
      rowCountClaim: 0,
    });
    assert.equal(a.sha256.length, 64);
    assert.ok(a.packId.includes('2026-08'));
  });
});
