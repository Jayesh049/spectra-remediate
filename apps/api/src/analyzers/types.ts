/**
 * The analyzer contract (Phase 9; mandate section 15).
 *
 * Every weakness class is one analyzer with the same seven steps, so a new class is a new file and
 * nothing else: the registry decides which analyzers see a target, the pipeline sequences the
 * steps, the store records the result. Each step has one job:
 *
 *   canAnalyze          is there anything here for me? (language, framework, sink, traffic shape)
 *   analyze             candidates: places that look like the weakness, before any proof
 *   collectEvidence     the facts that support or weaken each candidate
 *   calculateConfidence what the evidence adds up to
 *   confirmSafely       a bounded, non-destructive check against an authorised target only
 *   generateFinding     WHERE / WHY / WHAT CAN HAPPEN / HOW DETECTED, as a Detection
 *   generateRemediation a classified proposal, never an applied change
 */
import type { RawFinding } from '../services/scan/sast';
import type {
  Confidence,
  Detection,
  Evidence,
  Remediation,
  RequestContext,
  SecurityFinding,
  Severity,
  VerificationResult,
  WhereFacts,
} from '../security-core';

/** A raw rule hit together with the identity the scan gave it. */
export type FingerprintedRawFinding = RawFinding & { fingerprint: string };

/** What an analyzer may look at: the code, the rule hits over it, one observed request, or all three. */
export interface AnalysisTarget {
  tenantId: string;
  projectId: string;
  applicationId?: string;
  /** Repository-relative path to content, the same snapshot the scan saw. Absent for traffic-only analysis. */
  files?: Readonly<Record<string, string>>;
  /** What the rule engine already found over `files`, so analyzers reuse the taint engine rather than re-parse. */
  rawFindings?: readonly FingerprintedRawFinding[];
  /** One observed request, when analysis runs on traffic. */
  context?: RequestContext;
  /** Facts other stages worked out: framework, parsed configuration, dependency list. */
  facts?: Record<string, unknown>;
}

/** A place that looks like the weakness, before evidence has been collected. */
export interface Candidate {
  analyzer: string;
  ruleId: string;
  title: string;
  severity: Severity;
  ruleConfidence: 'high' | 'medium' | 'low';
  cwe: number[];
  where: WhereFacts;
  /** Stable identity: the scan's fingerprint when the candidate came from a rule hit. */
  fingerprint: string;
  raw?: FingerprintedRawFinding;
  data?: Record<string, unknown>;
}

/** Where a safe confirmation may run. Nothing outside it is ever contacted. */
export interface VerificationScope {
  /** Base URL of the application under test, e.g. http://localhost:5001. Must be allow-listed. */
  baseUrl: string;
  authorizedBy: 'allowlist' | 'lab' | 'user';
  /** Hard bounds. The analyzer stops when either is reached. */
  maxRequests: number;
  timeoutMs: number;
  /** Headers to send, such as an authorised lab session. Values are never recorded. */
  headers?: Record<string, string>;
}

export interface IWeaknessAnalyzer {
  /** Stable identifier in our vocabulary: `sql-injection`, `xss`, `missing-authorization`. */
  readonly id: string;
  readonly name: string;
  readonly cwe: readonly number[];
  /** Lower runs first. The mandate's order: SQLi 10, XSS 20, authentication 30 ... */
  readonly priority: number;

  canAnalyze(target: AnalysisTarget): boolean;
  analyze(target: AnalysisTarget): Promise<Candidate[]>;
  collectEvidence(candidate: Candidate, target: AnalysisTarget): Promise<Evidence[]>;
  calculateConfidence(candidate: Candidate, evidence: readonly Evidence[]): Confidence;
  confirmSafely(finding: SecurityFinding, scope: VerificationScope, target?: AnalysisTarget): Promise<VerificationResult[]>;
  generateFinding(candidate: Candidate, evidence: Evidence[], confidence: Confidence, target: AnalysisTarget): Detection;
  generateRemediation(finding: SecurityFinding, target: AnalysisTarget): Promise<Remediation | null>;
}

/** One analyzer's failure, kept so the run can report it without losing the others' work. */
export interface AnalyzerError {
  analyzer: string;
  step: 'analyze' | 'collectEvidence' | 'calculateConfidence' | 'generateFinding';
  message: string;
  fingerprint?: string;
}

export interface AnalysisRun {
  detections: Detection[];
  /** Analyzers that looked at the target, in the order they ran. */
  ran: string[];
  /** Analyzers that said `canAnalyze` false. */
  skipped: string[];
  errors: AnalyzerError[];
  durationMs: number;
}
