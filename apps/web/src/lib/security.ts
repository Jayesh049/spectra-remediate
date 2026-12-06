/**
 * The shapes the Phase 1 security API returns, and the words the console uses for them.
 * Everything in a finding comes from a customer repository: it is rendered as text, never as markup.
 */

import type { CompatibilityRisk, Confidence, ImpactAssessment, LifecycleState, Origin, Remediation, RemediationClass, RootCause, WhereFacts } from './intelligence';

export type Status =
  | 'open'
  | 'confirmed'
  | 'false_positive'
  | 'accepted_risk'
  | 'fixed'
  | 'fixed_pending_verification';

export interface TraceStep {
  path: string;
  line: number;
  label: string;
}

export interface Finding {
  id: string;
  fingerprint: string;
  kind: string;
  ruleId: string;
  title: string;
  message: string;
  remediation: string;
  cwe: number[];
  owasp: string[];
  severity: string;
  confidence: string;
  status: Status;
  statusReason: string | null;
  acceptedUntil: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
  risk: { score?: number; band?: string; why?: string };
  extra: Record<string, unknown>;
  projectId: string;
  occurrence?: { path: string; startLine: number; endLine: number; snippet: string | null; trace?: unknown };
  // Real-time engine (lib/intelligence.ts): present once the analyzers have run on the finding.
  lifecycleState?: LifecycleState;
  origin?: Origin;
  where?: WhereFacts | Record<string, unknown>;
  rootCause?: Partial<RootCause> | Record<string, unknown>;
  impact?: Partial<ImpactAssessment> | Record<string, unknown>;
  detectionSources?: string[];
  evidence?: unknown[];
  confidenceDetail?: Partial<Confidence> | Record<string, unknown>;
  verification?: unknown[];
  remediationClass?: RemediationClass | string | null;
  compatRisk?: CompatibilityRisk | string | null;
  remediationProposal?: Partial<Remediation> | Record<string, unknown>;
  endpointId?: string | null;
  /** Risk v2 (Phase 2): which bucket to act on and why. Null until the finding has been scored. */
  riskV2?: RiskV2Summary | null;
}

/** Risk v2 buckets, most urgent first (apps/api/src/services/risk/engine.ts). */
export type BucketName = 'act' | 'attend' | 'track_star' | 'track';

export const BUCKETS: readonly BucketName[] = ['act', 'attend', 'track_star', 'track'];

export const BUCKET_LABEL: Record<BucketName, string> = {
  act: 'Act',
  attend: 'Attend',
  track_star: 'Track*',
  track: 'Track',
};

/** What each bucket asks of a team, in the Phase 2 document's words. */
export const BUCKET_MEANING: Record<BucketName, string> = {
  act: 'Fix now',
  attend: 'Fix this sprint',
  track_star: 'Schedule it and watch for change',
  track: 'No action now',
};

export interface RiskV2Summary {
  bucket: BucketName;
  score: number;
  override: 'malicious' | 'hygiene' | null;
  reasons: string[];
  notes: string[];
  previousBucket: BucketName | null;
  bucketSince: string;
  engineVersion: string;
  computedAt: string;
}

/** GET /security/findings/:id/risk: the current priority, every input behind it, and how the bucket moved. */
export interface RiskDetail {
  findingId: string;
  risk:
    | (Omit<RiskV2Summary, 'reasons' | 'notes'> & {
        reasons: string[];
        notes: string[];
        inputs: {
          severity: string;
          cvss: number | null;
          confidence: string;
          reach: string;
          epssPercentile: number | null;
          kev: boolean;
          activelyProbed: boolean;
          readilyExploitable: boolean;
          exposure: string;
          criticality: number;
          sources?: {
            cves: string[];
            epss: { cve: string; epss: number; percentile: number; scoreDate: string; modelVersion: string } | null;
            kev: { cve: string; dateAdded: string; dueDate: string | null; ransomware: boolean } | null;
            cvssFrom: string | null;
            exposureFrom: string;
          };
        };
        feeds: Record<string, { importedAt?: string; [key: string]: unknown }>;
      })
    | null;
  history: Array<{ bucket: BucketName; previousBucket: BucketName | null; score: number; reasons: string[]; trigger: string; scanId: string | null; computedAt: string }>;
  v1: { score?: number; band?: string; why?: string };
}

export function bucketPill(bucket: BucketName): string {
  return `pill pill-bucket pill-bucket-${bucket}`;
}

/** A score to one decimal, as the engine rounds it. */
export function scoreText(score: number): string {
  return score.toFixed(1);
}

/** The reasons a finding sits where it does: risk v2 when it has been scored, the Phase 1 sentence otherwise. */
export function reasonLine(finding: Finding): string {
  if (finding.riskV2?.reasons.length) return finding.riskV2.reasons.join('; ');
  if (finding.riskV2?.notes.length) return finding.riskV2.notes[0];
  return finding.risk?.why ?? '';
}

export type Criticality = 1 | 2 | 3;

export const CRITICALITY_LABEL: Record<Criticality, string> = {
  1: 'Low',
  2: 'Normal',
  3: 'Crown jewel',
};

export type SkipReason = 'vendored' | 'binary' | 'too_large' | 'over_budget' | 'unreadable';

/** What a scan read, analysed and left out (apps/api/src/services/scan/inventory.ts). */
export interface Coverage {
  totalFiles: number;
  readFiles: number;
  analysedCode: Record<string, number>;
  notAnalysedCode: Record<string, number>;
  tooLargeToAnalyse: number;
  secretsSearched: number;
  lockfiles: string[];
  skipped: Record<SkipReason, number>;
  examples: Partial<Record<SkipReason | 'notAnalysed' | 'tooLargeToAnalyse', string[]>>;
  complete: boolean;
}

export interface ScanRecord {
  id: string;
  projectId: string;
  status: string;
  trigger: string;
  stats: { coverage?: Coverage; coverageSummary?: string; [key: string]: unknown };
  createdAt: string;
  finishedAt: string | null;
}

export interface Project {
  id: string;
  name: string;
  /** 1 low, 2 normal, 3 crown jewel (Phase 2). Older APIs leave it out, which means normal. */
  criticality?: Criticality;
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;

export const KINDS = [
  { value: '', label: 'All' },
  { value: 'sast', label: 'Code' },
  { value: 'secret', label: 'Secrets' },
  { value: 'dependency', label: 'Dependencies' },
  { value: 'hygiene', label: 'Hygiene' },
];

export const KIND_LABEL: Record<string, string> = {
  sast: 'Code',
  secret: 'Secret',
  dependency: 'Dependency',
  hygiene: 'Hygiene',
};

export const STATUS_LABEL: Record<Status, string> = {
  open: 'Open',
  confirmed: 'Confirmed',
  false_positive: 'Not a problem',
  accepted_risk: 'Accepted',
  fixed: 'Fixed',
  fixed_pending_verification: 'Fixed — pending verification',
};

export const SKIP_LABEL: Record<SkipReason, string> = {
  vendored: 'Vendored or build output',
  binary: 'Binary',
  too_large: 'Too large to read',
  over_budget: 'Over the read budget',
  unreadable: 'Unreadable',
};

export function when(value: string | null | undefined): string {
  if (!value) return '';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '' : date.toLocaleString();
}

/** A date short enough for a table cell: `28 Sep, 11:38`, with the year only when it is not this one. */
export function shortWhen(value: string | null | undefined): string {
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  const sameYear = date.getFullYear() === new Date().getFullYear();
  return date.toLocaleString(undefined, { day: 'numeric', month: 'short', ...(sameYear ? {} : { year: 'numeric' }), hour: '2-digit', minute: '2-digit' });
}

/** A finding's trace, when the scanner recorded one: source first, sink last. */
export function traceOf(finding: Finding): TraceStep[] {
  const trace = finding.occurrence?.trace;
  if (!Array.isArray(trace)) return [];
  return trace.filter(
    (step): step is TraceStep =>
      Boolean(step) && typeof step === 'object' && typeof (step as TraceStep).path === 'string' && typeof (step as TraceStep).line === 'number'
  );
}

/**
 * What tells one finding from its neighbours in the list. Four advisories against the same library
 * share a title, so a dependency is named by its CVE and the version that fixes it; everything else
 * by the rule that found it.
 */
export function detailOf(finding: Finding): string {
  if (finding.kind === 'dependency') {
    const extra = finding.extra ?? {};
    const aliases = Array.isArray(extra.aliases) ? (extra.aliases as unknown[]).filter((a): a is string => typeof a === 'string') : [];
    const advisory = aliases.find((a) => a.startsWith('CVE-')) ?? (typeof extra.advisoryId === 'string' ? extra.advisoryId : '');
    const fixed = typeof extra.fixedVersion === 'string' ? `fixed in ${extra.fixedVersion}` : 'no fixed version yet';
    return [advisory, fixed].filter(Boolean).join(' · ');
  }
  return finding.ruleId;
}

/** The class a risk bar takes its colour from: the band the API worked out (scan/risk.ts). */
export function riskClass(finding: Finding): string {
  const band = finding.risk?.band;
  return band === 'critical' || band === 'high' || band === 'medium' ? `risk-${band}` : 'risk-low';
}

/** What the scanner checks for (GET /security/rules, apps/api/src/services/scan/catalogue.ts). */
export type TargetState = 'covered' | 'partial' | 'planned' | 'elsewhere' | 'not_applicable';

export interface CatalogueRule {
  id: string;
  title: string;
  kind: 'code' | 'template' | 'sql';
  mode: 'taint' | 'pattern';
  technologies: string[];
  cwe: number[];
  owasp: string[];
  severity: string;
  confidence: string;
}

export interface TargetCoverage {
  list: 'OWASP Top 10:2025' | 'CWE Top 25 (2025)';
  code: string;
  name: string;
  state: TargetState;
  coveredCwes: number[];
  rules: string[];
  scanners: string[];
  technologies: string[];
  planned: Array<{ technology: string; wave: number; cwes: number[] }>;
  elsewhere?: { cwes: number[]; how: string };
  notApplicable?: string;
}

export interface Catalogue {
  currentWave: number;
  totals: {
    codeRules: number;
    weaknessClasses: number;
    secretDetectors: number;
    dependencyFiles: number;
    ecosystems: number;
    remediationFixClasses: number;
  };
  technologies: Array<{ name: string; wave: number; rules: number; weaknessClasses: number }>;
  rules: CatalogueRule[];
  targets: TargetCoverage[];
  secrets: Array<{ id: string; title: string }>;
  dependencies: { files: string[]; ecosystems: string[] };
  remediation: Array<{ id: string; cwe: string; name: string }>;
}

export const TARGET_STATE_LABEL: Record<TargetState, string> = {
  covered: 'Covered',
  partial: 'Partly covered',
  planned: 'Planned',
  elsewhere: 'Not decidable from code',
  not_applicable: 'Does not apply',
};

/** The pill each state wears, reusing the status colours: green done, amber in progress, grey neither. */
export const TARGET_STATE_PILL: Record<TargetState, string> = {
  covered: 'pill pill-fixed',
  partial: 'pill pill-accepted_risk',
  planned: 'pill pill-confirmed',
  elsewhere: 'pill pill-false_positive',
  not_applicable: 'pill pill-false_positive',
};
