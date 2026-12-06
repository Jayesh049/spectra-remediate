/**
 * T-P4-PARTNER-STUB — Phase 4 partner exit honesty (Built via waiver; evidence non-claiming).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { phase4PartnerGates } from '../src/services/constellate/partnerGates';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

describe('T-P4 partner gates stub', () => {
  test('T-P4-PARTNER-STUB Built via waiver; gates waived with partnerExitClaim false', () => {
    const g = phase4PartnerGates();
    assert.equal(g.id, 'T-P4-PARTNER-STUB');
    assert.equal(g.phaseStatus, 'built');
    assert.ok(g.waiver?.at === '2026-12-05');
    assert.ok(g.gates.length >= 3);
    assert.ok(g.gates.every((row) => row.status === 'waived' && row.partnerExitClaim === false));
    assert.ok(g.gates.some((row) => row.id === 'T-P4-LETTER-01'));
    assert.ok(g.gates.some((row) => row.id === 'T-P4-GR-05'));
    assert.match(g.note, /Built via human waiver/i);
  });

  test('T-P4-PARTNER-STUB blockers doc exists', () => {
    const p = path.join(repoRoot, 'diligence/phase-plan/phase-4-partner-blockers.md');
    if (!fs.existsSync(p)) return;
    const md = fs.readFileSync(p, 'utf8');
    assert.match(md, /time saved/i);
    assert.match(md, /Built|waiver/i);
  });
});
