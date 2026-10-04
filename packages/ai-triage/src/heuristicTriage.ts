import type { AiFindingMeta, TriageCandidate } from './types';

/**
 * Deterministic triage — always available (fail-closed path).
 * Returns one meta per candidate **in the same order** as input.
 */
export function heuristicTriage(candidates: TriageCandidate[]): AiFindingMeta[] {
  const severityWeight: Record<string, number> = {
    critical: 0.95,
    high: 0.85,
    medium: 0.7,
    low: 0.55,
  };

  const scored = candidates.map((c) => {
    let confidence = severityWeight[c.severity] ?? 0.6;
    let likelyFalsePositive = false;
    const reasons: string[] = [];

    if (c.source === 'dast') {
      confidence = Math.min(0.98, confidence + 0.08);
      reasons.push('DAST-backed signal increases confidence');
    }
    if (!c.file) {
      confidence -= 0.15;
      likelyFalsePositive = true;
      reasons.push('Missing file localization');
    }
    if (/test|spec|mock|fixture/i.test(c.file || '')) {
      confidence -= 0.2;
      likelyFalsePositive = confidence < 0.55;
      reasons.push('Path looks like test/fixture code');
    }
    if (c.type === 'nosqli' || c.type === 'sqli' || c.type === 'xss') {
      reasons.push(`Known high-value class ${c.type}`);
    }

    confidence = Math.max(0.05, Math.min(0.99, confidence));

    return {
      confidence: Number(confidence.toFixed(2)),
      likelyFalsePositive,
      priorityRank: 0,
      rationale: reasons.join('; ') || 'Heuristic score from severity and path signals',
      provider: 'heuristic' as const,
      triagedAt: new Date().toISOString(),
    };
  });

  const order = scored
    .map((m, i) => ({ i, c: m.confidence }))
    .sort((a, b) => b.c - a.c);
  const rankByIndex = new Map(order.map((o, rank) => [o.i, rank + 1]));

  return scored.map((m, i) => ({
    ...m,
    priorityRank: rankByIndex.get(i) || i + 1,
  }));
}
