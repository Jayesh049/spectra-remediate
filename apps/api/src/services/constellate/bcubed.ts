/**
 * B-cubed clustering quality (precision / recall / F1) for CONSTELLATE CI (T-A6-CONST-04).
 * Gold and predicted are maps: alertId → clusterId (any string label).
 */
export function bCubed(
  gold: ReadonlyMap<string, string>,
  predicted: ReadonlyMap<string, string>,
): { precision: number; recall: number; f1: number } {
  const ids = [...gold.keys()].filter((id) => predicted.has(id));
  if (!ids.length) return { precision: 0, recall: 0, f1: 0 };

  let sumP = 0;
  let sumR = 0;
  for (const id of ids) {
    const g = gold.get(id)!;
    const p = predicted.get(id)!;
    const goldPeers = ids.filter((x) => gold.get(x) === g);
    const predPeers = ids.filter((x) => predicted.get(x) === p);
    const intersection = goldPeers.filter((x) => predicted.get(x) === p).length;
    sumP += intersection / predPeers.length;
    sumR += intersection / goldPeers.length;
  }
  const precision = sumP / ids.length;
  const recall = sumR / ids.length;
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  return { precision, recall, f1 };
}

/**
 * Starter-kit wrong_merge_rate: among predicted clusters with size > 1,
 * fraction that contain more than one gold label.
 */
export function wrongMergeRate(
  gold: ReadonlyMap<string, string>,
  predicted: ReadonlyMap<string, string>,
): number {
  const byPred = new Map<string, string[]>();
  for (const [id, label] of predicted) {
    if (!gold.has(id)) continue;
    const bucket = byPred.get(label) ?? [];
    bucket.push(id);
    byPred.set(label, bucket);
  }
  const multi = [...byPred.values()].filter((c) => c.length > 1);
  if (!multi.length) return 0;
  let bad = 0;
  for (const c of multi) {
    const labels = new Set(c.map((id) => gold.get(id)!));
    if (labels.size > 1) bad += 1;
  }
  return bad / multi.length;
}

/** Build predicted labels from correlate clusters. */
export function labelsFromClusters(clusters: Array<{ alertIds: string[]; rootId: string }>): Map<string, string> {
  const m = new Map<string, string>();
  for (const c of clusters) {
    for (const id of c.alertIds) m.set(id, c.rootId);
  }
  return m;
}
