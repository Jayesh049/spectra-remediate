/**
 * CONSTELLATE affinity: Σ specificity × time decay over shared entities.
 */
import {
  canGlueAlone,
  entityKey,
  specificityWeight,
  type SpecificitySettings,
  DEFAULT_SPECIFICITY,
} from './specificity';

export interface AffinityEntity {
  kind: string;
  value: string;
  popularity?: number;
}

export interface AffinitySettings {
  tauIpS: number;
  tauActorS: number;
  linkThreshold: number;
  specificity: SpecificitySettings;
}

export const DEFAULT_AFFINITY: AffinitySettings = {
  tauIpS: 21_600,
  tauActorS: 86_400,
  linkThreshold: 0.6,
  specificity: DEFAULT_SPECIFICITY,
};

export type AntiEdge = { a: string; b: string };

function tauFor(kind: string, settings: AffinitySettings): number {
  if (kind === 'address' || kind === 'ip') return settings.tauIpS;
  return settings.tauActorS;
}

function normalizeAnti(a: string, b: string): [string, string] {
  return a <= b ? [a, b] : [b, a];
}

export function antiEdgeBlocks(
  left: readonly AffinityEntity[],
  right: readonly AffinityEntity[],
  antiEdges: readonly AntiEdge[],
): boolean {
  if (!antiEdges.length) return false;
  const blocked = new Set(antiEdges.map((e) => normalizeAnti(e.a, e.b).join('|')));
  for (const l of left) {
    const lk = entityKey(l.kind, l.value);
    for (const r of right) {
      const rk = entityKey(r.kind, r.value);
      if (blocked.has(normalizeAnti(lk, rk).join('|')) || blocked.has(normalizeAnti(l.value, r.value).join('|'))) {
        return true;
      }
    }
  }
  return false;
}

export interface AffinityResult {
  score: number;
  shared: AffinityEntity[];
  glueOnlyStop: boolean;
  blockedByAntiEdge: boolean;
}

/** Affinity between two entity sets at two timestamps. */
export function affinityBetween(
  left: readonly AffinityEntity[],
  right: readonly AffinityEntity[],
  leftTs: number,
  rightTs: number,
  opts: {
    stopSet?: ReadonlySet<string>;
    antiEdges?: readonly AntiEdge[];
    settings?: AffinitySettings;
  } = {},
): AffinityResult {
  const settings = opts.settings ?? DEFAULT_AFFINITY;
  if (antiEdgeBlocks(left, right, opts.antiEdges ?? [])) {
    return { score: 0, shared: [], glueOnlyStop: false, blockedByAntiEdge: true };
  }

  const rightIndex = new Map<string, AffinityEntity>();
  for (const e of right) rightIndex.set(entityKey(e.kind, e.value), e);

  const shared: AffinityEntity[] = [];
  let score = 0;
  let glueWeight = 0;
  const dt = Math.abs(leftTs - rightTs);

  for (const e of left) {
    const key = entityKey(e.kind, e.value);
    if (!rightIndex.has(key)) continue;
    shared.push(e);
    const w = specificityWeight(e.kind, e.value, {
      popularity: e.popularity,
      stopSet: opts.stopSet,
      settings: settings.specificity,
    });
    const decay = Math.exp(-dt / tauFor(e.kind, settings));
    score += w * decay;
    if (canGlueAlone(w, settings.specificity)) glueWeight += w;
  }

  const glueOnlyStop = shared.length > 0 && glueWeight <= 0;
  if (glueOnlyStop) score = 0;

  return { score, shared, glueOnlyStop, blockedByAntiEdge: false };
}

export function shouldLink(result: AffinityResult, settings: AffinitySettings = DEFAULT_AFFINITY): boolean {
  return !result.blockedByAntiEdge && !result.glueOnlyStop && result.score >= settings.linkThreshold;
}
