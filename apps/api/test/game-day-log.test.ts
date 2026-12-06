/**
 * Phase 6 game-day log stub — 0 unapproved + full rollback summary.
 */
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  gameDaySummary,
  listGameDayLog,
  recordGameDay,
  resetGameDayLog,
} from '../src/services/response/gameDayLog';

describe('game-day log stub', () => {
  test('T-P6-GAME-01 summary fails empty; passes with clean exercises', () => {
    resetGameDayLog();
    assert.equal(gameDaySummary().pass, false);
    recordGameDay({
      scenarioId: 'gd-block-ttl',
      mode: 'dry_run',
      killSwitchEngaged: false,
      unapprovedApplies: 0,
      rollbackOk: true,
    });
    recordGameDay({
      scenarioId: 'gd-kill-live',
      mode: 'live',
      killSwitchEngaged: true,
      unapprovedApplies: 0,
      rollbackOk: true,
    });
    const s = gameDaySummary();
    assert.equal(s.exercises, 2);
    assert.equal(s.unapprovedApplies, 0);
    assert.equal(s.rollbackRate, 1);
    assert.equal(s.pass, true);
    assert.equal(listGameDayLog().length, 2);
    resetGameDayLog();
  });

  test('T-P6-GAME-02 unapproved apply fails summary', () => {
    resetGameDayLog();
    recordGameDay({
      scenarioId: 'gd-bad',
      mode: 'live',
      killSwitchEngaged: false,
      unapprovedApplies: 1,
      rollbackOk: true,
    });
    assert.equal(gameDaySummary().pass, false);
    resetGameDayLog();
  });

  test('T-P6-GAME-03 apply-shaped records without rollbackOk fail summary', () => {
    resetGameDayLog();
    recordGameDay({
      scenarioId: 'apply:ex-1',
      mode: 'live',
      killSwitchEngaged: false,
      unapprovedApplies: 0,
      rollbackOk: false,
      note: 'auto from playbook apply (not a rollback)',
    });
    recordGameDay({
      scenarioId: 'apply:ex-2',
      mode: 'dry_run',
      killSwitchEngaged: false,
      unapprovedApplies: 0,
      rollbackOk: false,
    });
    const s = gameDaySummary();
    assert.equal(s.exercises, 2);
    assert.equal(s.unapprovedApplies, 0);
    assert.ok(s.rollbackRate !== null && s.rollbackRate < 1);
    assert.equal(s.pass, false);
    resetGameDayLog();
  });

  test('T-P6-GAME-04 kill-undo rollbackOk true can pass summary', () => {
    resetGameDayLog();
    recordGameDay({
      scenarioId: 'kill-undo:tenant',
      mode: 'live',
      killSwitchEngaged: true,
      unapprovedApplies: 0,
      rollbackOk: true,
      note: 'auto from kill switch undo',
    });
    const s = gameDaySummary();
    assert.equal(s.exercises, 1);
    assert.equal(s.rollbackRate, 1);
    assert.equal(s.pass, true);
    resetGameDayLog();
  });
});
