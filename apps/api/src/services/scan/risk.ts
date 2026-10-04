/**
 * A first risk score, so the list has an order (Phase 1, WP-1.9).
 *
 * The score is not a truth claim. It is a way of putting the list in an order a person would agree
 * with: how bad it would be, how sure we are, how exposed the code is, and how easy it is to act on.
 * Every input is recorded with the score, so a number can always be explained, and Phase 2 replaces
 * the guesses about exposure with facts about reachability.
 */
import type { NormalisedFinding } from './store';

export interface RiskInput {
  severity: string;
  confidence: string;
  kind: string;
  path: string;
  extra?: Record<string, unknown>;
}

export interface RiskScore {
  /** 0 to 100. Higher means look at it sooner. */
  score: number;
  band: 'critical' | 'high' | 'medium' | 'low';
  inputs: Record<string, number | string | boolean>;
  /** One sentence a person can read in the list. */
  why: string;
}

const SEVERITY_WEIGHT: Record<string, number> = { critical: 50, high: 38, medium: 22, low: 10, info: 4 };
const CONFIDENCE_WEIGHT: Record<string, number> = { high: 20, medium: 12, low: 5 };

/** Paths that usually sit on the edge of the application, where untrusted input arrives first. */
export const EXPOSED_PATH = /(^|\/)(?:routes?|controllers?|handlers?|api|views?|endpoints?|pages?|app)(\/|\.)|(^|\/)(?:server|index|main|app)\.[jt]sx?$/i;
/** Paths that are not part of what runs in production. */
export const NON_PRODUCTION_PATH = /(^|\/)(?:tests?|__tests__|spec|specs|fixtures?|examples?|docs?|scripts?|benchmarks?|sample|samples)(\/|$)|\.(?:test|spec)\.[jt]sx?$|_test\.py$/i;

export function scoreFinding(input: RiskInput): RiskScore {
  const extra = input.extra ?? {};
  const inputs: Record<string, number | string | boolean> = {
    severity: input.severity,
    confidence: input.confidence,
    kind: input.kind,
  };

  let score = (SEVERITY_WEIGHT[input.severity] ?? 10) + (CONFIDENCE_WEIGHT[input.confidence] ?? 5);
  const reasons: string[] = [`${input.severity} severity`, `${input.confidence} confidence`];

  const exposed = EXPOSED_PATH.test(input.path);
  const nonProduction = NON_PRODUCTION_PATH.test(input.path);
  inputs.exposedPath = exposed;
  inputs.nonProductionPath = nonProduction;

  if (exposed && !nonProduction) {
    score += 12;
    reasons.push('in code that handles requests');
  }
  if (nonProduction) {
    score -= 18;
    reasons.push('in code that does not ship');
  }

  if (input.kind === 'secret') {
    const inHistoryOnly = Boolean(extra.inHistoryOnly);
    inputs.inHistoryOnly = inHistoryOnly;
    if (inHistoryOnly) {
      score -= 8;
      reasons.push('only in the history, so it still needs rotating');
    } else {
      score += 10;
      reasons.push('a live credential in the current files');
    }
  }

  if (input.kind === 'dependency') {
    const malicious = Boolean(extra.malicious);
    const direct = Boolean(extra.direct);
    const fixed = Boolean(extra.fixedVersion);
    inputs.malicious = malicious;
    inputs.directDependency = direct;
    inputs.fixAvailable = fixed;

    if (malicious) {
      score = 100;
      reasons.push('the package itself is malicious');
    } else {
      if (direct) {
        score += 6;
        reasons.push('a package this project asked for');
      }
      if (fixed) {
        score += 6;
        reasons.push('a fixed version is published');
      } else {
        score -= 4;
        reasons.push('no fixed version yet');
      }
    }
  }

  if (input.kind === 'hygiene') {
    score -= 10;
    reasons.push('a hygiene issue rather than a way in');
  }

  const bounded = Math.max(1, Math.min(100, Math.round(score)));
  inputs.score = bounded;

  return {
    score: bounded,
    band: bounded >= 80 ? 'critical' : bounded >= 60 ? 'high' : bounded >= 35 ? 'medium' : 'low',
    inputs,
    why: reasons.join('; '),
  };
}

export function scoreNormalised(finding: NormalisedFinding): RiskScore {
  return scoreFinding({
    severity: finding.severity,
    confidence: finding.confidence,
    kind: finding.kind,
    path: finding.occurrence.path,
    extra: { ...(finding.extra ?? {}), inHistoryOnly: finding.secret?.inHistoryOnly },
  });
}
