/**
 * WP-4.2 bounded neighbourhood walk (in-memory mirror of starter WALK CTE).
 * Hard depth, per-node fanout, cycle guard, stop-entity skip, optional time window.
 */

export interface WalkEdge {
  src: string;
  dst: string;
  weight: number;
  /** Epoch ms (or any comparable number). */
  ts: number;
}

export interface WalkOptions {
  start: string;
  maxDepth: number;
  fanout: number;
  /** Skip expanding through these entity ids. */
  stopIds?: ReadonlySet<string>;
  t0?: number;
  t1?: number;
  maxRows?: number;
}

export interface WalkHit {
  entityId: string;
  depth: number;
}

/**
 * Expand neighbourhood from `start`. Returns min depth per reachable entity
 * (including start at depth 0). Never crosses stop entities; never revisits path.
 */
export function walkNeighborhood(edges: readonly WalkEdge[], opts: WalkOptions): WalkHit[] {
  const maxDepth = Math.max(0, opts.maxDepth);
  const fanout = Math.max(1, opts.fanout);
  const stopIds = opts.stopIds ?? new Set<string>();
  const maxRows = opts.maxRows ?? 10_000;

  const bySrc = new Map<string, WalkEdge[]>();
  for (const e of edges) {
    if (opts.t0 != null && e.ts < opts.t0) continue;
    if (opts.t1 != null && e.ts > opts.t1) continue;
    const bucket = bySrc.get(e.src) ?? [];
    bucket.push(e);
    bySrc.set(e.src, bucket);
  }
  for (const bucket of bySrc.values()) {
    bucket.sort((a, b) => b.weight - a.weight || b.ts - a.ts);
  }

  const best = new Map<string, number>();
  best.set(opts.start, 0);

  type Frame = { id: string; depth: number; path: ReadonlySet<string> };
  const queue: Frame[] = [{ id: opts.start, depth: 0, path: new Set([opts.start]) }];

  while (queue.length && best.size < maxRows) {
    const cur = queue.shift()!;
    if (cur.depth >= maxDepth) continue;
    const candidates = bySrc.get(cur.id) ?? [];
    let taken = 0;
    for (const edge of candidates) {
      if (taken >= fanout) break;
      if (stopIds.has(edge.dst)) continue;
      if (cur.path.has(edge.dst)) continue;
      taken += 1;
      const nextDepth = cur.depth + 1;
      const prev = best.get(edge.dst);
      if (prev != null && prev <= nextDepth) continue;
      best.set(edge.dst, nextDepth);
      const nextPath = new Set(cur.path);
      nextPath.add(edge.dst);
      queue.push({ id: edge.dst, depth: nextDepth, path: nextPath });
      if (best.size >= maxRows) break;
    }
  }

  return [...best.entries()]
    .map(([entityId, depth]) => ({ entityId, depth }))
    .sort((a, b) => a.depth - b.depth || (a.entityId < b.entityId ? -1 : 1));
}
