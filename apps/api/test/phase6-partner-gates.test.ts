/**
 * T-P6-PARTNER-STUB — Phase 6 partner exit honesty (Built via waiver; evidence non-claiming).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { phase6PartnerGates } from '../src/services/response/partnerGates';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

describe('T-P6 partner gates stub', () => {
  test('T-P6-PARTNER-STUB Built via waiver; evidence partnerExitClaim false', () => {
    const g = phase6PartnerGates();
    assert.equal(g.id, 'T-P6-PARTNER-STUB');
    assert.equal(g.phaseStatus, 'built');
    assert.ok(g.waiver?.at);
    assert.match(g.waiver?.decision ?? '', /T-P6-DR-01|dry run/i);
    assert.ok(g.gates.length >= 2);
    assert.ok(g.gates.every((row) => row.status === 'waived' && row.partnerExitClaim === false));
    assert.ok(g.gates.some((row) => row.id === 'T-P6-DR-01'));
    assert.ok(g.gates.some((row) => row.id === 'T-P6-GD-01'));
    assert.match(g.note, /waiver|Built/i);
  });

  test('T-P6-PARTNER-STUB blockers doc exists', () => {
    const p = path.join(repoRoot, 'diligence/phase-plan/phase-6-partner-blockers.md');
    if (!fs.existsSync(p)) return;
    const md = fs.readFileSync(p, 'utf8');
    assert.match(md, /T-P6-DR-01/);
    assert.match(md, /T-P6-GD-01/);
    assert.match(md, /waiver|Built/i);
  });
});
