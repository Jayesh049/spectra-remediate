/**
 * The real-time engine's vocabulary as the console reads it (apps/api/src/security-core/models.ts),
 * and the words the pages use for it. Everything arrives as JSON attached to a scan finding, so
 * each reader below tolerates a field that is missing: a finding the analyzers have not reached yet
 * simply has no WHY, and the page says so instead of inventing one.
 */

import type { Finding } from './security';

export type LifecycleState =
  | 'observed'
  | 'potential'
  | 'analyzed'
  | 'evidence_collected'
  | 'safely_confirmed'
  | 'verified'
  | 'risk_assessed'
  | 'remediation_generated'
  | 'fixed'
  | 'rechecked'
  | 'resolved'
  | 'false_positive'
  | 'accepted_risk'
  | 'reopened'
  | 'manual_verification_required';

export type Origin = 'CODE' | 'CONFIGURATION' | 'DEPENDENCY' | 'RUNTIME' | 'ARCHITECTURE' | 'BUSINESS_LOGIC';

export interface WhereFacts {
  repository?: string;
  project?: string;
  file?: string;
  className?: string;
  methodName?: string;
  startLine?: number;
  endLine?: number;
  endpoint?: { method: string; routeTemplate: string };
  parameter?: { name: string; location: string };
  configuration?: { file: string; key: string };
  dependency?: { name: string; version: string; ecosystem: string };
}

export type Stage = 'input' | 'missing_control' | 'unsafe_processing' | 'sensitive_sink' | 'weakness' | 'potential_impact';

export interface RootCauseStep {
  stage: Stage;
  text: string;
  location?: { path: string; line?: number };
}

export interface RootCause {
  summary: string;
  chain: RootCauseStep[];
  afterFix?: RootCauseStep[];
}

export interface ImpactStatement {
  text: string;
  certainty: 'confirmed' | 'possible';
}

export type ImpactArea = 'technical' | 'application' | 'data' | 'business';
export const IMPACT_AREAS: ImpactArea[] = ['technical', 'application', 'data', 'business'];
export type ImpactAssessment = Record<ImpactArea, ImpactStatement[]>;

export type EvidenceKind =
  | 'static-analysis'
  | 'data-flow'
  | 'configuration'
  | 'dependency'
  | 'runtime-observation'
  | 'traffic-analysis'
  | 'evidence-correlation'
  | 'security-verification';

export interface Evidence {
  id: string;
  kind: EvidenceKind;
  summary: string;
  detail: Record<string, unknown>;
  location?: { path: string; line?: number; endLine?: number };
  direction: 'supports' | 'weakens';
  weight: number;
  collectedAt: string;
  reproducible: boolean;
}

export interface Confidence {
  score: number;
  band: 'high' | 'medium' | 'low';
  factors: Array<{ label: string; delta: number }>;
}

export type RemediationClass = 'SAFE_TO_AUTOFIX' | 'REVIEW_BEFORE_FIX' | 'MANUAL_REMEDIATION';
export type CompatibilityRisk = 'LOW' | 'MEDIUM' | 'HIGH';

export interface ChangeExplanation {
  before: string;
  after: string;
  securityBehaviour: string;
  functionalBehaviour: string;
  userExperience: string;
  compatibility: Array<{ area: string; effect: string; risk: CompatibilityRisk }>;
}

export interface Remediation {
  id: string;
  findingId: string;
  classification: RemediationClass;
  compatibilityRisk: CompatibilityRisk;
  strategyId: string;
  title: string;
  originalFinding: { ruleId: string; file: string; startLine: number; endLine: number };
  proposedChange: { file: string; before: string; after: string; unifiedDiff: string };
  reason: string;
  securityControlIntroduced: string;
  rollback: { originalSha256: string; reversePatch: string };
  validationProcedure: string[];
  explanation: ChangeExplanation;
  autoApplicable: boolean;
  createdAt: string;
}

export type VerificationKind = 'safe-probe' | 'build' | 'functional-test' | 'security-recheck' | 'regression' | 'compare';
export type VerificationOutcome = 'confirmed' | 'not_confirmed' | 'inconclusive' | 'passed' | 'failed' | 'skipped';

export interface VerificationResult {
  id: string;
  findingId: string;
  kind: VerificationKind;
  outcome: VerificationOutcome;
  summary: string;
  detail: Record<string, unknown>;
  scope: { host?: string; authorizedBy?: string };
  nonDestructive: boolean;
  reproducible: boolean;
  startedAt: string;
  finishedAt: string;
}

export interface EndpointSummary {
  id: string;
  applicationId: string;
  host: string;
  method: string;
  routeTemplate: string;
  discoveredBy: 'runtime' | 'source' | 'both';
  handler?: { file?: string; className?: string; methodName?: string; line?: number; displayName?: string };
  authentication: 'required' | 'anonymous' | 'unknown';
  authorization: { required: boolean | 'unknown'; policies: string[]; roles: string[]; allowAnonymous?: boolean };
  parameters: Array<{ name: string; location: string; valueKind: string; bindingSource?: string; reachesSinks?: string[] }>;
  hitCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
  statusCodes?: Record<string, number>;
}

export interface RequestSummary {
  id: string;
  observedAt: string;
  source: string;
  method: string;
  path: string;
  routeTemplate?: string;
  status: number | null;
  durationMs: number | null;
  contentType: string | null;
  bodyKind: string;
  parameters: Array<{ name: string; location: string; valueKind: string }>;
  authentication: { scheme: string; authenticated: boolean | 'unknown' };
}

/** GET /security/findings/:id */
export interface FindingDetailResponse {
  finding: Finding;
  verifications: VerificationResult[];
  proposals: Remediation[];
  endpoint: EndpointSummary | null;
  requests: RequestSummary[];
}

// ------------------------------------------------------------------ words

export const LIFECYCLE_LABEL: Record<LifecycleState, string> = {
  observed: 'Observed',
  potential: 'Potential',
  analyzed: 'Analyzed',
  evidence_collected: 'Evidence collected',
  safely_confirmed: 'Safely confirmed',
  verified: 'Verified',
  risk_assessed: 'Risk assessed',
  remediation_generated: 'Remediation proposed',
  fixed: 'Fixed, not yet re-checked',
  rechecked: 'Re-checked',
  resolved: 'Resolved',
  false_positive: 'Not a problem',
  accepted_risk: 'Accepted',
  reopened: 'Reopened',
  manual_verification_required: 'Manual verification required',
};

/** The pill each state wears, reusing the decision colours: green proven, amber in progress, red open. */
export function lifecyclePill(state: LifecycleState | undefined): string {
  switch (state) {
    case 'resolved':
    case 'rechecked':
      return 'pill pill-fixed';
    case 'fixed':
    case 'remediation_generated':
    case 'risk_assessed':
    case 'verified':
    case 'safely_confirmed':
      return 'pill pill-confirmed';
    case 'accepted_risk':
    case 'manual_verification_required':
      return 'pill pill-accepted_risk';
    case 'false_positive':
      return 'pill pill-false_positive';
    default:
      return 'pill pill-open';
  }
}

export const ORIGIN_LABEL: Record<Origin, string> = {
  CODE: 'Code',
  CONFIGURATION: 'Configuration',
  DEPENDENCY: 'Dependency',
  RUNTIME: 'Runtime',
  ARCHITECTURE: 'Architecture',
  BUSINESS_LOGIC: 'Business logic',
};

export const STAGE_LABEL: Record<Stage, string> = {
  input: 'Input',
  missing_control: 'Missing control',
  unsafe_processing: 'Unsafe processing',
  sensitive_sink: 'Sensitive sink',
  weakness: 'Weakness',
  potential_impact: 'Potential impact',
};

export const EVIDENCE_LABEL: Record<EvidenceKind, string> = {
  'static-analysis': 'Static analysis',
  'data-flow': 'Data flow',
  configuration: 'Configuration',
  dependency: 'Dependency',
  'runtime-observation': 'Runtime observation',
  'traffic-analysis': 'Traffic analysis',
  'evidence-correlation': 'Source correlation',
  'security-verification': 'Security verification',
};

export const CLASS_LABEL: Record<RemediationClass, string> = {
  SAFE_TO_AUTOFIX: 'Safe to auto-fix',
  REVIEW_BEFORE_FIX: 'Review before fix',
  MANUAL_REMEDIATION: 'Manual remediation',
};

export const RISK_LABEL: Record<CompatibilityRisk, string> = {
  LOW: 'Low compatibility risk',
  MEDIUM: 'Medium compatibility risk',
  HIGH: 'High compatibility risk',
};

export function riskPill(risk: CompatibilityRisk | string | null | undefined): string {
  if (risk === 'LOW') return 'pill pill-fixed';
  if (risk === 'MEDIUM') return 'pill pill-accepted_risk';
  if (risk === 'HIGH') return 'pill pill-open';
  return 'pill';
}

export const IMPACT_LABEL: Record<ImpactArea, string> = {
  technical: 'Technical',
  application: 'Application',
  data: 'Data',
  business: 'Business',
};

export const VERIFICATION_LABEL: Record<VerificationKind, string> = {
  'safe-probe': 'Safe probe',
  build: 'Build',
  'functional-test': 'Functional tests',
  'security-recheck': 'Security re-check',
  regression: 'Regression',
  compare: 'Before / after comparison',
};

export const OUTCOME_LABEL: Record<VerificationOutcome, string> = {
  confirmed: 'Confirmed',
  not_confirmed: 'Not confirmed',
  inconclusive: 'Inconclusive',
  passed: 'Passed',
  failed: 'Failed',
  skipped: 'Skipped',
};

export function outcomePill(outcome: VerificationOutcome): string {
  switch (outcome) {
    case 'passed':
    case 'not_confirmed':
      return 'pill pill-fixed';
    case 'confirmed':
    case 'failed':
      return 'pill pill-open';
    case 'inconclusive':
    case 'skipped':
      return 'pill pill-accepted_risk';
    default:
      return 'pill';
  }
}

// ------------------------------------------------------------------ readers

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

/** Has any analyzer attached anything beyond the rule's own words? */
export function hasIntelligence(finding: Finding): boolean {
  return Boolean(rootCauseOf(finding) || impactOf(finding) || evidenceOf(finding).length || remediationOf(finding) || verificationsOf(finding).length);
}

export function whereOf(finding: Finding): WhereFacts {
  return isRecord(finding.where) ? (finding.where as WhereFacts) : {};
}

export function rootCauseOf(finding: Finding): RootCause | null {
  const value = finding.rootCause;
  if (!isRecord(value) || !Array.isArray(value.chain) || !value.chain.length) return null;
  return value as unknown as RootCause;
}

export function impactOf(finding: Finding): ImpactAssessment | null {
  const value = finding.impact;
  if (!isRecord(value)) return null;
  const areas = IMPACT_AREAS.filter((area) => Array.isArray(value[area]) && (value[area] as unknown[]).length);
  if (!areas.length) return null;
  const out = { technical: [], application: [], data: [], business: [] } as ImpactAssessment;
  for (const area of IMPACT_AREAS) out[area] = Array.isArray(value[area]) ? (value[area] as ImpactStatement[]) : [];
  return out;
}

export function evidenceOf(finding: Finding): Evidence[] {
  return Array.isArray(finding.evidence) ? finding.evidence.filter((e): e is Evidence => isRecord(e) && typeof e.summary === 'string') : [];
}

export function confidenceOf(finding: Finding): Confidence | null {
  const value = finding.confidenceDetail;
  return isRecord(value) && typeof value.score === 'number' ? (value as unknown as Confidence) : null;
}

export function remediationOf(finding: Finding): Remediation | null {
  const value = finding.remediationProposal;
  return isRecord(value) && isRecord(value.proposedChange) ? (value as unknown as Remediation) : null;
}

export function verificationsOf(finding: Finding): VerificationResult[] {
  return Array.isArray(finding.verification) ? finding.verification.filter((v): v is VerificationResult => isRecord(v) && typeof v.kind === 'string') : [];
}

/** "DID THE FIX WORK", answered only from what the verifier recorded. */
export type FixVerdict =
  | { answer: 'yes'; text: string }
  | { answer: 'no'; text: string }
  | { answer: 'manual'; text: string }
  | { answer: 'not_yet'; text: string };

export function fixVerdict(finding: Finding, verifications: VerificationResult[]): FixVerdict {
  const postFix = verifications.filter((v) => v.kind !== 'safe-probe');
  const failed = postFix.find((v) => v.outcome === 'failed');
  const compare = [...postFix].reverse().find((v) => v.kind === 'compare');
  if (compare?.outcome === 'passed' && !failed && finding.lifecycleState === 'resolved') {
    return { answer: 'yes', text: `Yes. ${compare.summary}` };
  }
  if (failed) return { answer: 'no', text: `No. ${VERIFICATION_LABEL[failed.kind]} failed: ${failed.summary}` };
  if (finding.lifecycleState === 'manual_verification_required') {
    const skipped = [...postFix].reverse().find((v) => v.outcome === 'skipped');
    return { answer: 'manual', text: `Manual verification required. ${skipped?.summary ?? 'The automated run could not establish the result.'}` };
  }
  if (compare?.outcome === 'passed') return { answer: 'not_yet', text: `The run passed (${compare.summary}) but the finding has not been moved to resolved.` };
  if (postFix.length) return { answer: 'not_yet', text: 'A post-fix run was started but did not reach the comparison step.' };
  return { answer: 'not_yet', text: 'No fix has been verified yet. Nothing here is marked as working until the build, tests, re-check and regression have run.' };
}

/** A unified diff, line by line, so the page can colour it without trusting its content as markup. */
export type DiffLine = { kind: 'add' | 'del' | 'ctx' | 'meta'; text: string };

export function diffLines(unified: string): DiffLine[] {
  if (!unified) return [];
  return unified.split('\n').map((line) => {
    if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@') || line.startsWith('diff ') || line.startsWith('index ')) return { kind: 'meta', text: line };
    if (line.startsWith('+')) return { kind: 'add', text: line };
    if (line.startsWith('-')) return { kind: 'del', text: line };
    return { kind: 'ctx', text: line };
  });
}

export function shortHost(scope: { host?: string } | undefined): string {
  return scope?.host ? scope.host : '';
}
