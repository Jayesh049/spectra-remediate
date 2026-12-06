/**
 * AttackLab labelled fixtures — Preview; proves pulse spike math + detectEvents gold per ruleId.
 * Does not claim FP/day exit numbers or 5k-eps partner soak.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { detectEvents } from '../src/services/edgemap/detectors';
import { buildPulseBaselines, pulseSpike } from '../src/services/edgemap/pulse';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const fixturePath = path.join(repoRoot, 'labs', 'AttackLab', 'fixtures', 'labelled-routes.json');

type FixtureEvent = {
  method: string;
  path: string;
  status: number;
  count: number;
  ua?: string;
  ip?: string;
  tsStepMs?: number;
};

type FixtureCase = {
  id: string;
  label: string;
  expectRuleIds?: string[];
  authBurst?: { threshold?: number; windowMs?: number };
  events: FixtureEvent[];
};

const REQUIRED_RULE_IDS = [
  'rule.sqli_probe',
  'rule.xss_probe',
  'rule.path_traversal',
  'rule.scanner_ua',
  'rule.auth_fail',
  'rule.auth_burst',
] as const;

function expandEvents(c: FixtureCase) {
  const expanded = [];
  const baseTs = Date.now();
  let offset = 0;
  for (const e of c.events) {
    const step = e.tsStepMs ?? 1;
    for (let i = 0; i < e.count; i += 1) {
      expanded.push({
        method: e.method,
        path: e.path,
        status: e.status,
        ua: e.ua,
        ip: e.ip,
        ts: baseTs - offset,
      });
      offset += step;
    }
  }
  return expanded;
}

describe('AttackLab fixtures (Preview)', () => {
  test('T-A5-PULSE-lab labelled set loads and spike cases fire', () => {
    const doc = JSON.parse(fs.readFileSync(fixturePath, 'utf8')) as { cases: FixtureCase[] };
    assert.ok(doc.cases.length >= 5);
    for (const c of doc.cases) {
      const expanded = expandEvents(c);
      const agg = buildPulseBaselines(expanded);
      assert.ok(agg.size >= 1, c.id);
      if (c.label === 'spike') {
        const row = [...agg.values()][0];
        assert.equal(pulseSpike({ requests: 20 }, row.requests, { floor: 20, factor: 5 }), true, c.id);
      }
    }
  });

  test('T-A5-ATTACKLAB-detectors every ruleId has attack gold and benign stays quiet', () => {
    const doc = JSON.parse(fs.readFileSync(fixturePath, 'utf8')) as { cases: FixtureCase[] };
    const covered = new Set<string>();

    for (const c of doc.cases) {
      if (!Array.isArray(c.expectRuleIds)) continue;
      const expanded = expandEvents(c);
      const hits = detectEvents(expanded, c.authBurst);
      const hitIds = new Set(hits.map((h) => h.ruleId));

      for (const ruleId of c.expectRuleIds) {
        assert.ok(hitIds.has(ruleId), `${c.id} missing expected ${ruleId}; got ${[...hitIds].join(',')}`);
        covered.add(ruleId);
      }

      if (c.expectRuleIds.length === 0 && (c.label === 'benign' || c.id === 'lab-benign-no-detectors')) {
        assert.equal(hits.length, 0, `${c.id} expected zero detector hits, got ${hits.map((h) => h.ruleId).join(',')}`);
      }
    }

    for (const ruleId of REQUIRED_RULE_IDS) {
      assert.ok(covered.has(ruleId), `AttackLab fixtures missing gold case for ${ruleId}`);
    }
  });
});
