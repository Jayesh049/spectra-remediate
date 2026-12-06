/**
 * Union-find with canonical parent = min(alertId) so merges are commutative.
 */

export class UnionFind {
  private readonly parent = new Map<string, string>();

  ensure(id: string): void {
    if (!this.parent.has(id)) this.parent.set(id, id);
  }

  find(id: string): string {
    this.ensure(id);
    let cur = id;
    while (this.parent.get(cur) !== cur) {
      const p = this.parent.get(cur)!;
      const gp = this.parent.get(p)!;
      this.parent.set(cur, gp);
      cur = p;
    }
    return cur;
  }

  /** Union by lexicographically smaller id (canonical). */
  union(a: string, b: string): string {
    const ra = this.find(a);
    const rb = this.find(b);
    if (ra === rb) return ra;
    const root = ra < rb ? ra : rb;
    const other = ra < rb ? rb : ra;
    this.parent.set(other, root);
    return root;
  }

  /** Partition map: root → member ids (sorted). */
  partitions(ids: readonly string[]): Map<string, string[]> {
    const groups = new Map<string, string[]>();
    for (const id of ids) {
      const root = this.find(id);
      const bucket = groups.get(root) ?? [];
      bucket.push(id);
      groups.set(root, bucket);
    }
    for (const bucket of groups.values()) bucket.sort();
    return groups;
  }
}

/** Canonical signature of a partition for order-independence asserts. */
export function partitionSignature(groups: Map<string, string[]>): string {
  const parts = [...groups.values()].map((g) => g.join(',')).sort();
  return parts.join('|');
}
