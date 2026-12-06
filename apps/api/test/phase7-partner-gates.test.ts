/**
 * T-P7-PARTNER-STUB — Phase 7 partner/founder exit honesty (Built via human waiver).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { phase7PartnerGates } from '../src/services/enterprise/partnerGates';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

describe('T-P7 partner gates stub', () => {
  test('T-P7-PARTNER-STUB Built via waiver; evidence rows partnerExitClaim false', () => {
    const g = phase7PartnerGates();
    assert.equal(g.id, 'T-P7-PARTNER-STUB');
    assert.equal(g.phaseStatus, 'built');
    assert.ok(g.waiver?.at);
    assert.ok(g.gates.length >= 4);
    assert.ok(g.gates.every((row) => row.status === 'waived' && row.partnerExitClaim === false));
    assert.ok(g.gates.some((row) => row.id === 'T-P7-OIDC-LIVE'));
    assert.ok(g.gates.some((row) => row.id === 'T-P7-WORM-OPS'));
    assert.match(g.note, /waiver|Built/i);
  });

  test('T-P7-PARTNER-STUB blockers doc records waiver', () => {
    const p = path.join(repoRoot, 'diligence/phase-plan/phase-7-partner-blockers.md');
    if (!fs.existsSync(p)) return;
    const md = fs.readFileSync(p, 'utf8');
    assert.match(md, /OIDC|SAML/i);
    assert.match(md, /WORM/i);
    assert.match(md, /waiver|Built/i);
  });
});
