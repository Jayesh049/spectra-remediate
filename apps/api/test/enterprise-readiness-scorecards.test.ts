import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  enterpriseDrScorecard,
  pentestScorecard,
  questionnaireScorecard,
} from '../src/services/enterprise/readinessScorecards';

describe('T-P7 planned readiness scorecards', () => {
  test('T-P7-PEN-01 stays planned', () => {
    const s = pentestScorecard();
    assert.equal(s.status, 'planned');
    assert.ok(s.checks.every((c) => c.status === 'planned'));
  });

  test('T-P7-Q-01 stays planned', () => {
    assert.equal(questionnaireScorecard().status, 'planned');
  });

  test('T-P7-DR-01 stays planned', () => {
    assert.equal(enterpriseDrScorecard().status, 'planned');
  });
});
