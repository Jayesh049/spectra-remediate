/**
 * T-P7 readiness scorecards and partner stub honesty.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { phase7ReadinessGates, pentestGateScorecard } from '../src/services/enterprise/readinessGates';
import { wormScheduleStub } from '../src/services/enterprise/wormSchedule';
import { phase7PartnerGates } from '../src/services/enterprise/partnerGates';

describe('T-P7 readiness gates', () => {
  test('readiness scorecards stay planned', () => {
    assert.equal(pentestGateScorecard().owner, 'customer');
    const bundle = phase7ReadinessGates();
    for (const card of [bundle.pentest, bundle.questionnaire, bundle.disasterRecovery]) {
      assert.equal(card.status, 'planned');
      assert.ok(card.checks.every((c) => c.status === 'planned'));
    }
  });

  test('partner stub Built via scorecard', () => {
    const g = phase7PartnerGates();
    assert.equal(g.phaseStatus, 'built');
    assert.ok(g.gates.every((row) => row.status === 'waived'));
  });

  test('worm stub stays honest', () => {
    assert.equal(wormScheduleStub().id, 'T-P7-WORM-STUB');
  });
});
