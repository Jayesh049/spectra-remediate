/**
 * CONSTELLATE correlator: order-independent clustering via affinity + union-find.
 */
import { affinityBetween, shouldLink, type AffinityEntity, type AffinitySettings, type AntiEdge, DEFAULT_AFFINITY } from './affinity';
import { partitionSignature, UnionFind } from './unionFind';
import { progressionScore, type ProximityBucket, type ProgressionResult } from './progression';
import { buildNarrative, type NarrativeEvidence } from './narrative';
import { entityKey, specificityWeight } from './specificity';

export interface ConstellateAlert {
  id: string;
  entities: AffinityEntity[];
  ts: number;
  ruleId?: string;
}

export interface CorrelateOptions {
  stopSet?: ReadonlySet<string>;
  /** Alias for stopSet (test / starter-kit naming). */
  stopEntities?: ReadonlySet<string>;
  antiEdges?: readonly AntiEdge[];
  settings?: AffinitySettings;
  popularity?: ReadonlyMap<string, number>;
  proximity?: ProximityBucket;
}

export interface CorrelateCluster {
  alertIds: string[];
  rootId: string;
  sharedEntityKeys: string[];
  progression: ProgressionResult;
  narrative: string;
}

export interface CorrelateResult {
  clusters: CorrelateCluster[];
  /** Canonical partition signature (order-independent). */
  signature: string;
}

function withPopularity(
  entities: readonly AffinityEntity[],
  popularity?: ReadonlyMap<string, number>,
): AffinityEntity[] {
  if (!popularity) return [...entities];
  return entities.map((e) => ({
    ...e,
    popularity: e.popularity ?? popularity.get(entityKey(e.kind, e.value)) ?? popularity.get(e.value),
  }));
}

/**
 * Batch correlate. Sorts by (ts, id) then unions all pairs above threshold.
 * Final partition is independent of input order (union-find + canonical roots).
 */
/** Pairwise affinity score (convenience for tests). */
export function affinity(
  a: ConstellateAlert,
  b: ConstellateAlert,
  opts: CorrelateOptions = {},
): number {
  const stopSet = opts.stopSet ?? opts.stopEntities;
  return affinityBetween(a.entities, b.entities, a.ts, b.ts, {
    stopSet,
    antiEdges: opts.antiEdges,
    settings: opts.settings,
  }).score;
}

export function correlate(
  alerts: readonly ConstellateAlert[],
  opts: CorrelateOptions = {},
): CorrelateResult {
  const settings = opts.settings ?? DEFAULT_AFFINITY;
  const stopSet = opts.stopSet ?? opts.stopEntities;
  const uf = new UnionFind();
  const byId = new Map<string, ConstellateAlert>();
  const sorted = [...alerts].sort((a, b) => (a.ts - b.ts) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));

  for (const a of sorted) {
    uf.ensure(a.id);
    byId.set(a.id, {
      ...a,
      entities: withPopularity(a.entities, opts.popularity),
    });
  }

  // Entity index → candidate alerts (never all-pairs on unrelated sets).
  const index = new Map<string, string[]>();
  for (const a of byId.values()) {
    for (const e of a.entities) {
      const key = entityKey(e.kind, e.value);
      const bucket = index.get(key) ?? [];
      bucket.push(a.id);
      index.set(key, bucket);
    }
  }

  const considered = new Set<string>();
  for (const a of byId.values()) {
    const candidates = new Set<string>();
    for (const e of a.entities) {
      const w = specificityWeight(e.kind, e.value, {
        popularity: e.popularity,
        stopSet,
        settings: settings.specificity,
      });
      if (w < settings.specificity.stopWeight) continue;
      for (const otherId of index.get(entityKey(e.kind, e.value)) ?? []) {
        if (otherId !== a.id) candidates.add(otherId);
      }
    }
    for (const otherId of candidates) {
      const pairKey = a.id < otherId ? `${a.id}|${otherId}` : `${otherId}|${a.id}`;
      if (considered.has(pairKey)) continue;
      considered.add(pairKey);
      const other = byId.get(otherId)!;
      const aff = affinityBetween(a.entities, other.entities, a.ts, other.ts, {
        stopSet,
        antiEdges: opts.antiEdges,
        settings,
      });
      if (shouldLink(aff, settings)) uf.union(a.id, otherId);
    }
  }

  const parts = uf.partitions([...byId.keys()]);
  const clusters: CorrelateCluster[] = [];

  for (const [rootId, alertIds] of parts) {
    const members = alertIds.map((id) => byId.get(id)!);
    const entityCounts = new Map<string, number>();
    for (const m of members) {
      for (const e of m.entities) {
        const k = entityKey(e.kind, e.value);
        entityCounts.set(k, (entityCounts.get(k) ?? 0) + 1);
      }
    }
    const sharedEntityKeys = [...entityCounts.entries()]
      .filter(([, n]) => n >= 2)
      .map(([k]) => k)
      .sort();

    const ruleIds = members.map((m) => m.ruleId ?? 'rule.unknown');
    let actorSpecificity = 0.5;
    for (const m of members) {
      for (const e of m.entities) {
        if (e.kind === 'user' || e.kind === 'session' || e.kind === 'key' || e.kind === 'actor') {
          actorSpecificity = Math.max(
            actorSpecificity,
            specificityWeight(e.kind, e.value, {
              popularity: e.popularity,
              stopSet,
              settings: settings.specificity,
            }),
          );
        }
      }
    }

    const progression = progressionScore({
      ruleIds,
      proximity: opts.proximity,
      actorSpecificity,
    });

    const evidence: NarrativeEvidence[] = members.map((m) => ({
      id: m.id,
      fields: Object.fromEntries(m.entities.map((e) => [e.kind, e.value])),
    }));
    const { narrative } = buildNarrative(alertIds, evidence);

    clusters.push({
      alertIds,
      rootId,
      sharedEntityKeys,
      progression,
      narrative,
    });
  }

  clusters.sort((a, b) => (a.rootId < b.rootId ? -1 : 1));
  return { clusters, signature: partitionSignature(parts) };
}

/** Convenience: single best progression score across clusters (max). */
export function correlateChainScore(alerts: readonly ConstellateAlert[], opts?: CorrelateOptions): number {
  if (alerts.length <= 1) {
    if (alerts.length === 1) {
      return progressionScore({
        ruleIds: [alerts[0].ruleId ?? 'rule.unknown'],
        proximity: opts?.proximity,
      }).score;
    }
    return 0;
  }
  const { clusters } = correlate(alerts, opts);
  return Math.max(0, ...clusters.map((c) => c.progression.score));
}
