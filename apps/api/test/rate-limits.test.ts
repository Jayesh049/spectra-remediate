/**
 * T-P6-RATE — WP-6.3 per-playbook max_actions_per_hour + page-on-halt stub.
 */
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import {
  assertRateOkOrPage,
  listPages,
  parsePlaybookLimits,
  rateOk,
  recordAction,
  resetRateLimits,
} from '../src/services/response/rateLimits';

describe('T-P6 rate limits stub (WP-6.3)', () => {
  afterEach(() => resetRateLimits());

  test('T-P6-RATE-01 parses maxActionsPerHour / max_actions_per_hour', () => {
    assert.deepEqual(parsePlaybookLimits({ limits: { maxActionsPerHour: 3 } }), {
      maxActionsPerHour: 3,
    });
    assert.deepEqual(parsePlaybookLimits({ limits: { max_actions_per_hour: 2 } }), {
      maxActionsPerHour: 2,
    });
    assert.deepEqual(parsePlaybookLimits({}), {});
  });

  test('T-P6-RATE-02 allows under limit then refuses and pages', () => {
    const limits = { maxActionsPerHour: 1 };
    const base = { tenantId: 't1', playbookId: 'pb1', limits };
    assert.equal(rateOk(base).ok, true);
    recordAction(base);
    assert.equal(rateOk(base).ok, false);
    assert.throws(
      () => assertRateOkOrPage(base),
      (e: unknown) =>
        (e as { code?: string; halted?: boolean; pageQueued?: boolean }).code === 'rate_limit' &&
        (e as { halted?: boolean }).halted === true &&
        (e as { pageQueued?: boolean }).pageQueued === true,
    );
    assert.equal(listPages('t1').length, 1);
    assert.equal(listPages('t1')[0]?.reason, 'rate_limit');
  });

  test('T-P6-RATE-03 unlimited when limits omitted', () => {
    const base = { tenantId: 't1', playbookId: 'pb2', limits: {} };
    for (let i = 0; i < 5; i++) recordAction(base);
    assert.equal(rateOk(base).ok, true);
    assert.equal(listPages('t1').length, 0);
  });
});
