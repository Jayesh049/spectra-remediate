/**
 * T-P8-PARTNER-STUB — Phase 8 founder/partner exit honesty.
 * Built via human waiver; evidence rows stay partnerExitClaim:false.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { phase8PartnerGates } from '../src/services/exit/partnerGates';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

describe('T-P8 partner gates stub', () => {
  test('T-P8-PARTNER-STUB Built via waiver; evidence partnerExitClaim false', () => {
    const g = phase8PartnerGates();
    assert.equal(g.id, 'T-P8-PARTNER-STUB');
    assert.equal(g.phaseStatus, 'built');
    assert.ok(g.waiver?.at);
    assert.ok(g.gates.length >= 4);
    assert.ok(g.gates.every((row) => row.status === 'waived' && row.partnerExitClaim === false));
    assert.ok(g.gates.some((row) => row.id === 'T-P8-KEY-02'));
    assert.ok(g.gates.some((row) => row.id === 'T-P8-DIL-PACK'));
    assert.ok(g.gates.some((row) => row.id === 'T-P8-GD-LETTER'));
    assert.ok(g.gates.some((row) => row.id === 'T-P8-BOOKS-LIVE'));
    assert.match(g.note, /Built|waiver/i);
  });

  test('T-P8-PARTNER-STUB blockers doc records waiver', () => {
    const p = path.join(repoRoot, 'diligence/phase-plan/phase-8-founder-blockers.md');
    if (!fs.existsSync(p)) return;
    const md = fs.readFileSync(p, 'utf8');
    assert.match(md, /KEY-02/);
    assert.match(md, /diligence/i);
    assert.match(md, /[Ww]aiv/);
    assert.match(md, /[Bb]uilt/);
  });

  test('T-P8-KEY-02 runbook stub exists and stays procedure-only', () => {
    const p = path.join(repoRoot, 'docs/ops/key-02-second-operator-drill-runbook.md');
    assert.ok(fs.existsSync(p), 'KEY-02 runbook missing');
    const md = fs.readFileSync(p, 'utf8');
    assert.match(md, /\*\*Status:\*\*/i);
    assert.match(md, /KEY-01/);
    assert.match(md, /open|recommended|does \*\*not\*\*/i);
  });
});
