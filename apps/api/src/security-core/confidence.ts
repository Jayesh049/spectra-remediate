/**
 * Confidence from evidence (Phase 1).
 *
 * Confidence is not the rule's opinion of itself. It is what the collected evidence adds up to:
 * a taint trace from a request parameter to a query is worth a lot; a safe verification probe that
 * confirms the behaviour is worth more; a probe that fails to confirm takes some away; a secure
 * pattern found on the same statement takes most of it away. Every contribution is kept, so the
 * finding page can show why the number is what it is.
 */
import type { Confidence, Evidence, EvidenceKind } from './models';

/** How much one supporting piece of evidence of each kind is worth on its own. */
export const EVIDENCE_WEIGHT: Record<EvidenceKind, number> = {
  'static-analysis': 0.35,
  'data-flow': 0.25,
  configuration: 0.4,
  dependency: 0.45,
  'runtime-observation': 0.1,
  'traffic-analysis': 0.1,
  'evidence-correlation': 0.15,
  'security-verification': 0.35,
};

/** A rule's own confidence sets the floor before evidence is counted. */
const RULE_BASE: Record<'high' | 'medium' | 'low', number> = { high: 0.45, medium: 0.3, low: 0.15 };

export function bandOf(score: number): Confidence['band'] {
  return score >= 0.75 ? 'high' : score >= 0.45 ? 'medium' : 'low';
}

export function calculateConfidence(input: { ruleConfidence: 'high' | 'medium' | 'low'; evidence: readonly Evidence[] }): Confidence {
  const factors: Confidence['factors'] = [{ label: `rule confidence ${input.ruleConfidence}`, delta: RULE_BASE[input.ruleConfidence] }];
  let score = RULE_BASE[input.ruleConfidence];

  // One contribution per evidence kind and direction: five probes that agree are one fact, not five.
  const seen = new Set<string>();
  for (const e of input.evidence) {
    const key = `${e.kind}:${e.direction}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const weight = Math.min(1, Math.max(0, e.weight)) * EVIDENCE_WEIGHT[e.kind];
    const delta = e.direction === 'supports' ? weight : -weight * 1.5;
    score += delta;
    factors.push({ label: `${e.kind} ${e.direction}: ${e.summary}`, delta: round(delta) });
  }

  const bounded = Math.max(0.02, Math.min(0.99, score));
  return { score: round(bounded), band: bandOf(bounded), factors };
}

function round(n: number): number {
  return Math.round(n * 100) / 100;
}

/** Map the 0-1 score back to the three-band column the store keeps. */
export function toStoredConfidence(confidence: Confidence): 'high' | 'medium' | 'low' {
  return confidence.band;
}
