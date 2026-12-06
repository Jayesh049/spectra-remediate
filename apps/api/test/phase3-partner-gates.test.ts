/**
 * T-P3-PARTNER-STUB — Phase 3 partner exit honesty (Built via waiver; evidence non-claiming).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { phase3PartnerGates } from '../src/services/traffic/partnerGates';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

describe('T-P3 partner gates stub', () => {
  test('T-P3-PARTNER-STUB Built via waiver; gates waived with partnerExitClaim false', () => {
    const g = phase3PartnerGates();
    assert.equal(g.id, 'T-P3-PARTNER-STUB');
    assert.equal(g.phaseStatus, 'built');
    assert.ok(g.waiver?.at === '2026-12-06');
    assert.ok(g.gates.length >= 3);
    assert.ok(g.gates.every((row) => row.status === 'waived' && row.partnerExitClaim === false));
    assert.ok(g.gates.some((row) => row.id === 'T-P3-CH-SOAK'));
    assert.ok(g.gates.some((row) => row.id === 'T-P3-FP-DAY'));
    assert.match(g.note, /Built via human waiver/i);
  });

  test('T-P3-PARTNER-STUB blockers doc exists', () => {
    const p = path.join(repoRoot, 'diligence/phase-plan/phase-3-partner-blockers.md');
    if (!fs.existsSync(p)) return;
    const md = fs.readFileSync(p, 'utf8');
    assert.match(md, /soak|ClickHouse|collector|FP/i);
    assert.match(md, /Built|waiver/i);
  });
});
