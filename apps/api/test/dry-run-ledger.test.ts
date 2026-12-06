/**
 * T-P6-DR-LEDGER — eng dry-run agree/disagree stub (never exitClaim).
 */
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import {
  dryRunLedgerCsv,
  dryRunLedgerExport,
  dryRunLedgerSummary,
  listDryRunLedger,
  recordDryRunVote,
  resetDryRunLedger,
} from '../src/services/response/dryRunLedger';

describe('T-P6 dry-run ledger stub', () => {
  afterEach(() => resetDryRunLedger());

  test('T-P6-DR-LEDGER-01 records agree/disagree without partnerExitClaim', () => {
    recordDryRunVote({ planId: 'p1', vote: 'agree', reason: 'ok' });
    recordDryRunVote({ planId: 'p2', vote: 'disagree', reason: 'too aggressive' });
    const summary = dryRunLedgerSummary();
    assert.equal(summary.entries, 2);
    assert.equal(summary.agree, 1);
    assert.equal(summary.disagree, 1);
    assert.equal(summary.partnerExitClaim, false);
    assert.match(summary.note, /T-P6-DR-01/);
    assert.equal(listDryRunLedger().length, 2);
  });

  test('T-P6-DR-LEDGER-02 refuses empty planId', () => {
    assert.throws(
      () => recordDryRunVote({ planId: '  ', vote: 'agree' }),
      (e: unknown) => (e as { code?: string }).code === 'plan_required',
    );
  });

  test('T-P6-DR-LEDGER-03 export csv/json keeps partnerExitClaim false', () => {
    recordDryRunVote({ planId: 'p-export', vote: 'agree', reason: 'ship' });
    const pack = dryRunLedgerExport();
    assert.equal(pack.partnerExitClaim, false);
    assert.equal(pack.summary.partnerExitClaim, false);
    assert.match(pack.csv, /^id,planId,vote/);
    assert.match(pack.csv, /p-export/);
    assert.equal(dryRunLedgerCsv().split('\n').filter(Boolean).length, 2);
  });
});
