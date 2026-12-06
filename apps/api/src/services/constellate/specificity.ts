/**
 * CONSTELLATE specificity weights (blueprint 08).
 * Stop entities never glue on their own (weight &lt; stop_weight).
 */

export type EntityKind =
  | 'session'
  | 'key'
  | 'user'
  | 'address'
  | 'ip'
  | 'device'
  | 'route'
  | 'service'
  | 'finding'
  | 'actor'
  | string;

export interface SpecificitySettings {
  stopWeight: number;
  baseWeights: Record<string, number>;
}

export const DEFAULT_SPECIFICITY: SpecificitySettings = {
  stopWeight: 0.1,
  baseWeights: {
    session: 1.0,
    key: 1.0,
    user: 0.8,
    address: 0.6,
    ip: 0.6,
    device: 0.5,
    route: 0.4,
    service: 0.4,
    finding: 0.5,
    actor: 0.8,
  },
};

export function entityKey(kind: string, value: string): string {
  return `${kind}:${value}`;
}

/** Specificity for an entity; hub addresses are penalised by log₂(2 + popularity). */
export function specificityWeight(
  kind: string,
  value: string,
  opts: {
    popularity?: number;
    stopSet?: ReadonlySet<string>;
    settings?: SpecificitySettings;
  } = {},
): number {
  const settings = opts.settings ?? DEFAULT_SPECIFICITY;
  const key = entityKey(kind, value);
  if (opts.stopSet?.has(key) || opts.stopSet?.has(value)) return 0;

  const base = settings.baseWeights[kind] ?? 0.3;
  const pop = Math.max(0, opts.popularity ?? 0);
  if (kind === 'address' || kind === 'ip') {
    return base / Math.log2(2 + pop);
  }
  if (pop > 3 && (kind === 'user' || kind === 'device' || kind === 'route')) {
    return base / Math.log2(2 + pop);
  }
  return base;
}

export function canGlueAlone(weight: number, settings: SpecificitySettings = DEFAULT_SPECIFICITY): boolean {
  return weight >= settings.stopWeight;
}
