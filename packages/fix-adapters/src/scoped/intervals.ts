import type { Span } from './types';

/**
 * Sorted, merged, inclusive integer ranges with O(log k) membership.
 * Used by the scope guard to ask "is line N inside any flagged scope?"
 * for every changed line without rescanning the scope list.
 */
export class IntervalSet {
  private readonly ranges: Array<[number, number]>;

  constructor(ranges: Iterable<readonly [number, number]>) {
    const sorted = [...ranges]
      .filter(([a, b]) => a <= b)
      .map(([a, b]) => [a, b] as [number, number])
      .sort((x, y) => x[0] - y[0]);
    const merged: Array<[number, number]> = [];
    for (const [a, b] of sorted) {
      const last = merged[merged.length - 1];
      if (last && a <= last[1]) last[1] = Math.max(last[1], b);
      else merged.push([a, b]);
    }
    this.ranges = merged;
  }

  contains(x: number): boolean {
    let lo = 0;
    let hi = this.ranges.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const [a, b] = this.ranges[mid];
      if (x < a) hi = mid - 1;
      else if (x > b) lo = mid + 1;
      else return true;
    }
    return false;
  }
}

/**
 * Sort by start, then fold overlapping spans together: O(k log k).
 * Detection uses it so two rules that hit the same statement become one
 * finding, which is what guarantees fixes never produce overlapping edits.
 */
export function mergeOverlapping<T extends Span>(items: readonly T[], combine: (a: T, b: T) => T): T[] {
  const sorted = [...items].sort((a, b) => a.start - b.start || a.end - b.end);
  const out: T[] = [];
  for (const item of sorted) {
    const last = out[out.length - 1];
    if (last && item.start < last.end) out[out.length - 1] = combine(last, item);
    else out.push(item);
  }
  return out;
}
