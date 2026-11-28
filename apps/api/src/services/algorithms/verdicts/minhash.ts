/**
 * MinHash over a set of strings (04 VERDICT-MEMORY, P2, 22 October 2026).
 *
 * Two signatures estimate the Jaccard similarity of the sets they came from as the share of
 * positions where they agree. Everything is deterministic: the same set gives the same numbers on
 * every machine, so values stored today compare with values computed next year. Each value is a
 * signed 32-bit integer, which is what the `integer[]` column holds.
 */

/** FNV-1a over the UTF-8 bytes of `text`, as an unsigned 32-bit integer. */
function fnv1a(text: string): number {
  let hash = 0x811c9dc5;
  for (const byte of Buffer.from(text, 'utf8')) {
    hash ^= byte;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

/** One more mixing round (the finaliser of MurmurHash3), so each seed gives an independent-looking hash. */
function mix(value: number): number {
  let h = value >>> 0;
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b) >>> 0;
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35) >>> 0;
  h ^= h >>> 16;
  return h >>> 0;
}

const SEEDS: number[] = [];
function seed(i: number): number {
  while (SEEDS.length <= i) SEEDS.push(mix(0x9e3779b9 * (SEEDS.length + 1)));
  return SEEDS[i];
}

/** The MinHash signature of a set, `size` values long. An empty set gives all zeros. */
export function minhash(items: Iterable<string>, size: number): number[] {
  const out = new Array<number>(size).fill(0x7fffffff);
  let any = false;
  for (const item of items) {
    any = true;
    const base = fnv1a(item);
    for (let i = 0; i < size; i += 1) {
      const h = mix(base ^ seed(i)) & 0x7fffffff;
      if (h < out[i]) out[i] = h;
    }
  }
  return any ? out : out.fill(0);
}

/** The estimated Jaccard similarity of the two sets the signatures came from, 0 to 1. */
export function jaccard(a: readonly number[], b: readonly number[]): number {
  const n = Math.min(a.length, b.length);
  if (!n) return 0;
  let same = 0;
  for (let i = 0; i < n; i += 1) if (a[i] === b[i]) same += 1;
  return same / n;
}

/** The exact Jaccard similarity of two sets, for checking the estimate in tests. */
export function exactJaccard(a: Iterable<string>, b: Iterable<string>): number {
  const left = new Set(a);
  const right = new Set(b);
  if (!left.size && !right.size) return 1;
  let both = 0;
  for (const item of left) if (right.has(item)) both += 1;
  return both / (left.size + right.size - both);
}
