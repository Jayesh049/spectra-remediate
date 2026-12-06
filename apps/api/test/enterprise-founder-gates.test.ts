/**
 * T-P7-PEN-01, T-P7-Q-01, T-P7-DR-01 — planned-only founder scorecards.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  disasterRecoveryGateScorecard,
  pentestGateScorecard,
  phase7FounderGates,
  questionnaireGateScorecard,
} from '../src/services/enterprise/founderGates';
import { wormScheduleStub } from '../src/services/enterprise/wormSchedule';
import { phase7PartnerGates } from '../src/services/enterprise/partnerGates';

function assertPlanned(card: { status: string; owner?: string; checks: Array<{ status: string }> }) {
  assert.equal(card.status, 'planned');
  assert.ok(card.checks.length >= 1);
  assert.ok(card.checks.every((c) => c.status === 'planned'));
}

describe('T-P7 founder gates (planned only)', () => {
  test('T-P7-PEN-01 pentest scorecard', () => {
    const card = pentestGateScorecard();
    assert.equal(card.id, 'T-P7-PEN-01');
    assert.equal(card.owner, 'founder');
    assertPlanned(card);
  });

  test('T-P7-Q-01 questionnaire scorecard', () => {
    const card = questionnaireGateScorecard();
    assert.equal(card.id, 'T-P7-Q-01');
    assertPlanned(card);
  });

  test('T-P7-DR-01 disaster recovery scorecard', () => {
    const card = disasterRecoveryGateScorecard();
    assert.equal(card.id, 'T-P7-DR-01');
    assertPlanned(card);
  });

  test('phase7FounderGates bundles all planned', () => {
    const gates = phase7FounderGates();
    assertPlanned(gates.pentest);
    assertPlanned(gates.questionnaire);
    assertPlanned(gates.disasterRecovery);
  });

  test('T-P7-PARTNER-STUB Built via waiver; never claims partner evidence', () => {
    const stub = phase7PartnerGates();
    assert.equal(stub.id, 'T-P7-PARTNER-STUB');
    assert.equal(stub.phaseStatus, 'built');
    assert.ok(stub.gates.length >= 3);
    assert.ok(stub.gates.every((g) => g.partnerExitClaim === false));
  });

  test('T-P7-WORM-STUB never claims production WORM durable', () => {
    const prevCron = process.env.SPECTRA_WORM_CRON;
    const prevVault = process.env.SPECTRA_WORM_VAULT_URI;
    const prevOps = process.env.SPECTRA_WORM_OPS_PENDING;
    try {
      delete process.env.SPECTRA_WORM_CRON;
      delete process.env.SPECTRA_WORM_VAULT_URI;
      delete process.env.SPECTRA_WORM_OPS_PENDING;
      const bare = wormScheduleStub();
      assert.equal(bare.id, 'T-P7-WORM-STUB');
      assert.equal(bare.status, 'not_configured');
      assert.equal(bare.partnerExitClaim, false);
      assert.match(bare.note, /ops/i);

      process.env.SPECTRA_WORM_CRON = '0 2 * * *';
      const hinted = wormScheduleStub();
      assert.equal(hinted.status, 'env_cron_hint_only');
      assert.equal(hinted.partnerExitClaim, false);
      assert.ok(!/durable|WORM OK|live WORM/i.test(JSON.stringify(hinted)));
    } finally {
      if (prevCron === undefined) delete process.env.SPECTRA_WORM_CRON;
      else process.env.SPECTRA_WORM_CRON = prevCron;
      if (prevVault === undefined) delete process.env.SPECTRA_WORM_VAULT_URI;
      else process.env.SPECTRA_WORM_VAULT_URI = prevVault;
      if (prevOps === undefined) delete process.env.SPECTRA_WORM_OPS_PENDING;
      else process.env.SPECTRA_WORM_OPS_PENDING = prevOps;
    }
  });
});