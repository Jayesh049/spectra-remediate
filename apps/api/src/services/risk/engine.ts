/**
 * Risk engine v2 (Phase 2, WP-2.3): a decision bucket, a score to order within it, and the reasons.
 *
 * The bucket is the answer a person acts on (Act, Attend, Track*, Track, after CISA's SSVC idea); the
 * score only orders findings inside a bucket. Both come from the same inputs, every input is kept
 * with the result, and the reasons say in plain words why a finding landed where it did.
 *
 * This file is a line-for-line port of the tested starter-kit engine (risk.py), so the worked examples
 * in the Phase 2 document come out the same: same factor tables, same branch order, same arithmetic
 * order, same reason wording. Anything SPECTRA adds on top (the malicious-package override, wording
 * for where an input came from) lives in inputs.ts, so this file can be checked against the original.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'high' | 'medium' | 'low';
export type Reach = 'reachable' | 'unknown' | 'not_reachable' | 'n/a';
export type Exposure = 'internet' | 'internal' | 'not_deployed' | 'unknown';
export type Criticality = 1 | 2 | 3;

/** Higher is more urgent. The numbers are what the sort key compares. */
export enum Bucket {
  TRACK = 0,
  TRACK_STAR = 1,
  ATTEND = 2,
  ACT = 3,
}

/** How a bucket is written in the database, the API and the console. */
export type BucketName = 'act' | 'attend' | 'track_star' | 'track';

export const BUCKET_NAMES: readonly BucketName[] = ['act', 'attend', 'track_star', 'track'];

export function bucketName(bucket: Bucket): BucketName {
  switch (bucket) {
    case Bucket.ACT:
      return 'act';
    case Bucket.ATTEND:
      return 'attend';
    case Bucket.TRACK_STAR:
      return 'track_star';
    default:
      return 'track';
  }
}

export function bucketOf(name: BucketName): Bucket {
  switch (name) {
    case 'act':
      return Bucket.ACT;
    case 'attend':
      return Bucket.ATTEND;
    case 'track_star':
      return Bucket.TRACK_STAR;
    default:
      return Bucket.TRACK;
  }
}

export interface RiskInputs {
  severity: Severity;
  /** CVSS base score 0 to 10 when known; it wins over severity for impact. */
  cvss: number | null;
  /** Rule confidence for first-party findings; high for known-vulnerable packages. */
  confidence: Confidence;
  /** n/a for first-party findings, where the finding is the code itself. */
  reach: Reach;
  epssPercentile: number | null;
  kev: boolean;
  /**
   * Production/runtime evidence that someone is exercising it now (Phase 3 ROUTE-PULSE / live traffic).
   * Safe verification probes from Phase 1/2 must NOT set this — use `safeProbed` instead.
   */
  activelyProbed: boolean;
  /** Phase 1/2 SPECTRA safe verification probe (does not lift exploitation to "active"). */
  safeProbed?: boolean;
  /** Explicit Phase 3 runtime probe flag; when set, drives `activelyProbed`. */
  runtimeProbed?: boolean;
  /** First-party code: a high-confidence finding in a weakness class that is easy to exploit. */
  readilyExploitable: boolean;
  exposure: Exposure;
  /** 1 low, 2 normal, 3 crown jewel. */
  criticality: Criticality;
}

export interface Risk {
  bucket: Bucket;
  score: number;
  inputs: RiskInputs;
  reasons: string[];
}

export const SEVERITY_TO_IMPACT: Record<Severity, number> = { critical: 0.95, high: 0.8, medium: 0.55, low: 0.3, info: 0.05 };
export const CONFIDENCE_FACTOR: Record<Confidence, number> = { high: 1.0, medium: 0.8, low: 0.5 };
export const REACH_FACTOR: Record<Reach, number> = { reachable: 1.0, 'n/a': 1.0, unknown: 0.6, not_reachable: 0.1 };
export const EXPOSURE_FACTOR: Record<Exposure, number> = { internet: 1.0, unknown: 0.7, internal: 0.6, not_deployed: 0.2 };
export const CRITICALITY_FACTOR: Record<Criticality, number> = { 1: 0.8, 2: 1.0, 3: 1.25 };

export const ENGINE_VERSION = 'risk-v2.0';

/** The same input checks the original gets for free from its lookups: a bad value is an error, not a guess. */
export function assertInputs(i: RiskInputs): void {
  if (!(i.severity in SEVERITY_TO_IMPACT)) throw new RangeError(`unknown severity ${String(i.severity)}`);
  if (!(i.confidence in CONFIDENCE_FACTOR)) throw new RangeError(`unknown confidence ${String(i.confidence)}`);
  if (!(i.reach in REACH_FACTOR)) throw new RangeError(`unknown reach ${String(i.reach)}`);
  if (!(i.exposure in EXPOSURE_FACTOR)) throw new RangeError(`unknown exposure ${String(i.exposure)}`);
  if (!(i.criticality in CRITICALITY_FACTOR)) throw new RangeError(`criticality must be 1, 2 or 3, not ${String(i.criticality)}`);
  if (i.cvss !== null && !(Number.isFinite(i.cvss) && i.cvss >= 0 && i.cvss <= 10)) {
    throw new RangeError(`cvss must be between 0 and 10, not ${String(i.cvss)}`);
  }
  if (i.epssPercentile !== null && !(Number.isFinite(i.epssPercentile) && i.epssPercentile >= 0 && i.epssPercentile <= 1)) {
    throw new RangeError(`EPSS percentile must be between 0 and 1, not ${String(i.epssPercentile)}`);
  }
}

export function exploitation(i: RiskInputs): 'active' | 'likely' | 'none' {
  if (i.kev || i.activelyProbed) return 'active';
  if (i.epssPercentile !== null && i.epssPercentile >= 0.9) return 'likely';
  if (i.readilyExploitable) return 'likely';
  return 'none';
}

/**
 * Round to one decimal the way Python's round() does: on the exact binary value, ties to even. A
 * score has an exact tie only when it is an odd multiple of 0.25 (x.25 or x.75), which this checks
 * exactly; everything else rounds the exact value, which toFixed does. Math.round(x * 10) / 10 would
 * not: it rounds 12.25 up to 12.3 where Python gives 12.2.
 */
export function round1(x: number): number {
  const quarters = x * 4;
  if (Number.isInteger(quarters) && quarters % 2 !== 0) {
    const tenths = Math.floor(x * 10);
    return (tenths % 2 === 0 ? tenths : tenths + 1) / 10;
  }
  return Number(x.toFixed(1));
}

/**
 * Two decimals as Python's f"{x:.2f}" writes them. toFixed breaks an exact tie upward and Python
 * breaks it to even; the only exact ties at two decimals are odd multiples of 0.005 that a double
 * holds exactly (0.125, 0.375, 0.625, 0.875 and the like), so only those need the even rule.
 */
export function fixed2(x: number): string {
  const hundredths = x * 100;
  if (Number.isInteger(x * 8) && hundredths - Math.floor(hundredths) === 0.5) {
    const down = Math.floor(hundredths);
    return ((down % 2 === 0 ? down : down + 1) / 100).toFixed(2);
  }
  return x.toFixed(2);
}

export function assess(i: RiskInputs): Risk {
  assertInputs(i);
  const reasons: string[] = [];
  const impact = i.cvss !== null ? i.cvss / 10.0 : SEVERITY_TO_IMPACT[i.severity];
  const ex = exploitation(i);

  let threat: number;
  if (ex === 'active') {
    threat = 1.0;
    reasons.push(i.kev ? 'known exploited (KEV)' : 'being probed in production');
  } else if (i.epssPercentile !== null) {
    threat = 0.3 + 0.7 * i.epssPercentile;
    reasons.push(`EPSS percentile ${fixed2(i.epssPercentile)}`);
  } else if (i.readilyExploitable) {
    threat = 0.8;
    reasons.push('easily exploited weakness class, high confidence');
  } else {
    threat = 0.5;
  }

  // Same multiplication order as the original, so the doubles match before rounding.
  let score =
    100.0 *
    impact *
    threat *
    REACH_FACTOR[i.reach] *
    EXPOSURE_FACTOR[i.exposure] *
    CONFIDENCE_FACTOR[i.confidence] *
    CRITICALITY_FACTOR[i.criticality];
  score = round1(Math.min(score, 100.0));

  const reachableOrUnknown = i.reach === 'reachable' || i.reach === 'unknown' || i.reach === 'n/a';
  let bucket: Bucket;
  if (i.reach === 'not_reachable') {
    bucket = Bucket.TRACK;
    reasons.push('vulnerable code is not reachable from any entry point');
  } else if (ex === 'active' && reachableOrUnknown && i.exposure === 'internet') {
    bucket = Bucket.ACT;
  } else if (ex === 'active' || (ex === 'likely' && i.exposure === 'internet')) {
    bucket = Bucket.ATTEND;
  } else if (ex === 'likely' || (impact >= 0.8 && i.exposure === 'internet')) {
    bucket = Bucket.TRACK_STAR;
  } else {
    bucket = Bucket.TRACK;
  }
  if (i.exposure === 'internet') reasons.push('handler is internet-facing');

  return { bucket, score, inputs: { ...i }, reasons };
}

/** The order findings sort in: bucket first, then score. Positive when a is more urgent than b. */
export function compareRisk(a: Pick<Risk, 'bucket' | 'score'>, b: Pick<Risk, 'bucket' | 'score'>): number {
  return a.bucket - b.bucket || a.score - b.score;
}
