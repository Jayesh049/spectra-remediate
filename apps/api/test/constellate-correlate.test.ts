import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { correlate, type ConstellateAlert } from '../src/services/constellate/correlate';
import { affinityBetween, DEFAULT_AFFINITY } from '../src/services/constellate/affinity';
import { entityKey } from '../src/services/constellate/specificity';
import { entitiesFromAlertDetail } from '../src/services/constellate/entitiesFromDetail';
import { walkNeighborhood } from '../src/services/constellate/walk';
import { progressionScore } from '../src/services/constellate/progression';

function shuffle<T>(arr: T[]): T[] {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}

describe('CONSTELLATE correlate', () => {
  const shared: ConstellateAlert[] = [
    {
      id: 'a1',
      ts: 1_000,
      ruleId: 'rule.scanner_ua',
      entities: [
        { kind: 'session', value: 's1' },
        { kind: 'ip', value: '1.1.1.1' },
      ],
    },
    {
      id: 'a2',
      ts: 2_000,
      ruleId: 'rule.auth_fail',
      entities: [
        { kind: 'session', value: 's1' },
        { kind: 'route', value: '/login' },
      ],
    },
    {
      id: 'a3',
      ts: 3_000,
      ruleId: 'rule.xss_probe',
      entities: [
        { kind: 'ip', value: '9.9.9.9' },
        { kind: 'route', value: '/other' },
      ],
    },
  ];

  test('T-A6-CONST-01 order independence: same partition signature under shuffle', () => {
    const base = correlate(shared).signature;
    for (let i = 0; i < 20; i++) {
      assert.equal(correlate(shuffle(shared)).signature, base);
    }
  });

  test('T-A6-CONST-02 stop entity alone does not glue', () => {
    const stop = new Set([entityKey('ip', '10.0.0.1')]);
    const a = [{ kind: 'ip' as const, value: '10.0.0.1' }];
    const aff = affinityBetween(a, a, 1, 2, { stopSet: stop, settings: DEFAULT_AFFINITY });
    assert.ok(aff.score < DEFAULT_AFFINITY.linkThreshold || aff.glueOnlyStop);
  });

  test('T-A6-CONST-03 shared session merges', () => {
    const { clusters } = correlate(shared.slice(0, 2));
    assert.equal(clusters.length, 1);
    assert.deepEqual(clusters[0].alertIds.slice().sort(), ['a1', 'a2']);
  });

  test('T-A6-CONST-entitiesFromDetail maps detector detail', () => {
    const ents = entitiesFromAlertDetail({
      ip: '203.0.113.9',
      path: '/login',
      entities: [{ kind: 'session', value: 's9' }],
    });
    assert.ok(ents.some((e) => e.kind === 'ip' && e.value === '203.0.113.9'));
    assert.ok(ents.some((e) => e.kind === 'route' && e.value === '/login'));
    assert.ok(ents.some((e) => e.kind === 'session' && e.value === 's9'));
  });

  test('T-A6-CONST-walk depth/cycle/stop/fanout (WP-4.2 L1)', () => {
    const edges = [
      { src: 'a', dst: 'b', weight: 1, ts: 1 },
      { src: 'b', dst: 'a', weight: 1, ts: 1 },
      { src: 'b', dst: 'c', weight: 1, ts: 1 },
      { src: 'c', dst: 'b', weight: 1, ts: 1 },
      { src: 'c', dst: 'a', weight: 1, ts: 1 },
      { src: 'a', dst: 'c', weight: 1, ts: 1 },
      { src: 'c', dst: 'd', weight: 1, ts: 1 },
      { src: 'd', dst: 'c', weight: 1, ts: 1 },
      { src: 'd', dst: 'e', weight: 1, ts: 1 },
      { src: 'e', dst: 'd', weight: 1, ts: 1 },
      { src: 'a', dst: 'nat', weight: 1, ts: 1 },
      { src: 'nat', dst: 'a', weight: 1, ts: 1 },
      { src: 'nat', dst: 'z', weight: 1, ts: 1 },
      { src: 'z', dst: 'nat', weight: 1, ts: 1 },
    ];
    const depth2 = walkNeighborhood(edges, { start: 'a', maxDepth: 2, fanout: 50 });
    const asMap = Object.fromEntries(depth2.map((h) => [h.entityId, h.depth]));
    assert.equal(asMap.a, 0);
    assert.equal(asMap.b, 1);
    assert.equal(asMap.c, 1);
    assert.equal(asMap.d, 2);
    assert.equal(asMap.e, undefined);

    const stopped = walkNeighborhood(edges, {
      start: 'a',
      maxDepth: 3,
      fanout: 50,
      stopIds: new Set(['nat']),
    });
    assert.ok(!stopped.some((h) => h.entityId === 'z'));
  });

  test('T-A6-CONST-progression monotone stages increase score', () => {
    const recon = progressionScore({ ruleIds: ['rule.scanner_ua'], proximity: 'act' });
    const exploit = progressionScore({
      ruleIds: ['rule.scanner_ua', 'rule.auth_fail', 'rule.sqli_probe'],
      proximity: 'act',
    });
    assert.ok(exploit.score >= recon.score);
    assert.ok(exploit.stages.includes('exploit'));
  });
});
