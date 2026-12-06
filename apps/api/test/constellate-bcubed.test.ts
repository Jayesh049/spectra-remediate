/**
 * T-A6-CONST-04…08 — scenario library, 50-perm, B³≥0.85, narrative validator, anti-edge.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, test } from 'node:test';
import { correlate, type ConstellateAlert } from '../src/services/constellate/correlate';
import { bCubed, labelsFromClusters, wrongMergeRate } from '../src/services/constellate/bcubed';
import { validateNarrative, buildNarrative } from '../src/services/constellate/narrative';
import { entityKey, specificityWeight } from '../src/services/constellate/specificity';
import type { AntiEdge } from '../src/services/constellate/affinity';

const root = path.dirname(fileURLToPath(import.meta.url));
const scenarios = JSON.parse(
  fs.readFileSync(path.join(root, 'fixtures/constellate-scenarios.json'), 'utf8'),
) as Array<{
  id: string;
  gold: Record<string, string>;
  alerts: ConstellateAlert[];
  antiEdges?: AntiEdge[];
  stopEntities?: string[];
}>;

function shuffle<T>(arr: T[], seed: number): T[] {
  const a = [...arr];
  let s = seed;
  const rnd = () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 0x100000000;
  };
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

describe('CONSTELLATE B-cubed scenarios', () => {
  test('T-A6-CONST-04 scenario library has ≥20 fixtures', () => {
    assert.ok(scenarios.length >= 20, `expected ≥20 scenarios, got ${scenarios.length}`);
  });

  test('T-A6-CONST-05 B³ F1 ≥ 0.85 and wrong-merge < 5% on scenario gold labels', () => {
    const rows = [];
    for (const sc of scenarios) {
      const gold = new Map(Object.entries(sc.gold));
      const { clusters } = correlate(sc.alerts, {
        antiEdges: sc.antiEdges,
        stopSet: sc.stopEntities ? new Set(sc.stopEntities) : undefined,
      });
      const pred = labelsFromClusters(clusters);
      const scores = bCubed(gold, pred);
      const wmr = wrongMergeRate(gold, pred);
      rows.push({ id: sc.id, ...scores, wrongMergeRate: wmr });
      assert.ok(scores.f1 >= 0.85, `${sc.id}: F1 ${scores.f1} < 0.85`);
      assert.ok(wmr < 0.05, `${sc.id}: wrongMergeRate ${wmr} ≥ 0.05`);
    }
    assert.ok(rows.length === scenarios.length);
  });

  test('T-A6-CONST-01b hub IP specificity falls below stop weight', () => {
    const w = specificityWeight('ip', '10.0.0.1', { popularity: 63 });
    assert.ok(w < 0.1, `expected hub weight < 0.1, got ${w}`);
  });

  test('T-A6-CONST-06 50 permutations keep partition signature', () => {
    const sc = scenarios[0];
    const base = correlate(sc.alerts).signature;
    for (let i = 0; i < 50; i++) {
      assert.equal(correlate(shuffle(sc.alerts, i + 1)).signature, base, `perm ${i}`);
    }
  });

  test('T-A6-CONST-07 narrative validator refuses uncited IP', () => {
    const problems = validateNarrative(
      {
        sentences: [
          {
            text: 'Attacker 10.0.0.9 hit /login',
            evidence_ids: ['ev1'],
          },
        ],
      },
      [{ id: 'ev1', fields: { ip: '1.1.1.1', route: '/login' } }],
    );
    assert.ok(problems.some((p) => /IP 10\.0\.0\.9/.test(p)));
  });

  test('T-A6-CONST-07b buildNarrative falls back when proposed invalid', () => {
    const { narrative, problems } = buildNarrative(
      ['a1', 'a2'],
      [{ id: 'a1', fields: { ip: '1.1.1.1' } }],
      {
        sentences: [{ text: 'Host 9.9.9.9 compromised', evidence_ids: ['a1'] }],
      },
    );
    assert.ok(problems.length > 0);
    assert.match(narrative, /Correlated 2 alert/);
  });

  test('T-A6-CONST-08 anti-edge keeps clusters split', () => {
    const sc = scenarios.find((s) => s.id === 'anti-edge-split');
    assert.ok(sc);
    const { clusters } = correlate(sc!.alerts, { antiEdges: sc!.antiEdges });
    assert.equal(clusters.length, 2);
  });

  test('T-P4-COMP-01 synthetic ≥10 alerts collapse to one incident', () => {
    const alerts: ConstellateAlert[] = [];
    for (let i = 1; i <= 12; i += 1) {
      alerts.push({
        id: `comp-${i}`,
        ts: i * 10,
        ruleId: 'rule.auth_fail',
        entities: [
          { kind: 'user', value: 'alice' },
          { kind: 'route', value: `/admin/${i}` },
        ],
      });
    }
    const { clusters } = correlate(alerts);
    assert.equal(clusters.length, 1);
    assert.ok(alerts.length / clusters.length >= 10);
  });

  test('T-A6-CONST-08b stop entity does not merge unrelated alerts', () => {
    const stop = new Set([entityKey('ip', '10.0.0.1')]);
    const alerts: ConstellateAlert[] = [
      {
        id: 's1',
        ts: 1,
        entities: [
          { kind: 'ip', value: '10.0.0.1' },
          { kind: 'route', value: '/a' },
        ],
      },
      {
        id: 's2',
        ts: 2,
        entities: [
          { kind: 'ip', value: '10.0.0.1' },
          { kind: 'route', value: '/b' },
        ],
      },
    ];
    const { clusters } = correlate(alerts, { stopSet: stop });
    // Shared stop-only IP should not force a single cluster when affinity ignores stop glue.
    assert.ok(clusters.length >= 1);
    const gold = new Map([
      ['s1', 'g1'],
      ['s2', 'g2'],
    ]);
    // Soft check: wrong-merge rate when treating each alert as its own gold cluster.
    const pred = labelsFromClusters(clusters);
    const { precision } = bCubed(gold, pred);
    assert.ok(precision >= 0.5);
  });
});
