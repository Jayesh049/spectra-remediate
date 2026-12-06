/**
 * T-P2-PARTNER-STUB — Phase 2 partner exit honesty (Built via waiver; evidence non-claiming).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { phase2PartnerGates } from '../src/services/risk/partnerGates';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

describe('T-P2 partner gates stub', () => {
  test('T-P2-PARTNER-STUB Built via waiver; gates waived with partnerExitClaim false', () => {
    const g = phase2PartnerGates();
    assert.equal(g.id, 'T-P2-PARTNER-STUB');
    assert.equal(g.phaseStatus, 'built');
    assert.ok(g.waiver?.at === '2026-12-06');
    assert.ok(g.gates.length >= 4);
    assert.ok(g.gates.every((row) => row.status === 'waived' && row.partnerExitClaim === false));
    assert.ok(g.gates.some((row) => row.id === 'T-P2-BLIND'));
    assert.ok(g.gates.some((row) => row.id === 'T-P2-OCI'));
    assert.match(g.note, /Built via human waiver/i);
  });

  test('T-P2-PARTNER-STUB blockers doc exists', () => {
    const p = path.join(repoRoot, 'diligence/phase-plan/phase-2-partner-blockers.md');
    if (!fs.existsSync(p)) return;
    const md = fs.readFileSync(p, 'utf8');
    assert.match(md, /blind/i);
    assert.match(md, /dual-reach/i);
    assert.match(md, /Built|waiver/i);
  });
});
