/**
 * Risk for a security finding (Phase 1).
 *
 * Reuses the Phase 1 scanner's score, which already weighs severity, confidence and the path, and
 * adds the one fact the real-time engine brings: whether the code is behind an endpoint that was
 * actually observed. Exposure inferred from a path stays a guess and is labelled as one.
 */
import { scoreFinding } from '../services/scan/risk';
import type { RiskAssessment, SecurityFinding } from './models';
import type { RequestContext, RiskAssessor } from './pipeline';

export class DefaultRiskAssessor implements RiskAssessor {
  assess(finding: SecurityFinding, context?: RequestContext): RiskAssessment {
    const base = scoreFinding({
      severity: finding.severity,
      confidence: finding.confidence.band,
      kind: finding.origin === 'DEPENDENCY' ? 'dependency' : 'sast',
      path: finding.where.file ?? '',
    });

    // An endpoint only SPECTRA's own test traffic has reached is mapped, not exposed: it needs an outside hit.
    const observed = (context?.endpoint ? context.endpoint.hitCount > 0 : false) || Boolean(finding.where.endpoint);
    const confirmed = finding.verification.some((v) => v.outcome === 'confirmed');
    let score = base.score;
    const reasons = [base.why];
    if (observed) {
      score += 10;
      reasons.push('reachable through an observed endpoint');
    }
    if (confirmed) {
      score += 10;
      reasons.push('behaviour confirmed by a safe probe');
    }
    if (context?.endpoint.authentication === 'anonymous') {
      score += 5;
      reasons.push('the endpoint takes anonymous requests');
    }
    const bounded = Math.max(1, Math.min(100, Math.round(score)));
    return {
      score: bounded,
      band: bounded >= 80 ? 'critical' : bounded >= 60 ? 'high' : bounded >= 35 ? 'medium' : 'low',
      inputs: { ...base.inputs, observedEndpoint: observed, confirmedByProbe: confirmed, anonymousEndpoint: context?.endpoint.authentication === 'anonymous' },
      why: reasons.join('; '),
      exposed: observed ? true : finding.where.file ? (base.inputs.exposedPath as boolean) : 'unknown',
    };
  }
}
