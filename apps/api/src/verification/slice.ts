/**
 * The vertical slice on a stored finding (Phases 4, 10, 11, 12 and section 20 joined up).
 *
 *   CONFIRM SAFELY -> RISK -> REMEDIATE -> FIX (temporary copy) -> BUILD -> FUNCTIONAL TEST
 *   -> SECURITY RE-CHECK -> REGRESSION -> COMPARE -> RESOLVED, or MANUAL VERIFICATION REQUIRED
 *
 * Each step is recorded where the page reads it (security_verifications, remediation_proposals, the
 * finding row) and each state change goes through the state machine, so the state the finding shows
 * afterwards is the state it actually reached. Nothing here touches the project's own files: the
 * only write to source happens inside the verifier's temporary copy.
 *
 * Confirmation runs only when the caller names an authorised scope; the analyzer refuses any host
 * outside it. The post-fix run happens only when the proposal is auto-applicable, or a named person
 * approved a REVIEW_BEFORE_FIX proposal; a HIGH-risk or MANUAL proposal is never applied.
 */
import { getDefaultRegistry, type AnalyzerRegistry } from '../analyzers/registry';
import type { AnalysisTarget, IWeaknessAnalyzer, VerificationScope } from '../analyzers/types';
import { DefaultRiskAssessor } from '../security-core/risk';
import { attachIntelligence, getLifecycle, recordRemediationProposal, recordVerification, transitionFinding } from '../security-core/findingState';
import type { Confidence, LifecycleState, Remediation, RiskAssessment, SecurityFinding, VerificationResult } from '../security-core/models';
import { canTransition } from '../security-core/stateMachine';
import { exec } from '../db/client';
import { getFinding, type StoredFinding } from '../services/scan/store';
import { assignFingerprints } from '../services/scan/fingerprint';
import { scanFiles } from '../services/scan/sast';
import { languageOfPath } from '../services/scan/tokenize';
import { verifyDotnetFix, type DotnetVerifyInput, type DotnetVerifyReport } from './dotnetBuildVerify';

export interface SliceInput {
  tenantId: string;
  userId?: string | null;
  findingId: string;
  /** The project's source, repository-relative, as the scan saw it. */
  files: Readonly<Record<string, string>>;
  /** Where a safe confirmation may run. Absent: no probe is sent. */
  probe?: VerificationScope | null;
  /** The .NET post-fix run. Absent: the proposal is recorded and the finding waits for a person. */
  dotnet?: Omit<DotnetVerifyInput, 'finding' | 'remediation' | 'approvedBy'> | null;
  /** Who approved applying a REVIEW_BEFORE_FIX proposal in the temporary copy. */
  approvedBy?: string | null;
  registry?: AnalyzerRegistry;
}

export interface SliceReport {
  findingId: string;
  analyzer: string | null;
  /** State before and after, as the state machine recorded them. */
  from: LifecycleState;
  state: LifecycleState;
  probes: VerificationResult[];
  risk: RiskAssessment | null;
  remediation: Remediation | null;
  verification: DotnetVerifyReport | null;
  /** What happened, one line per step, including the steps that did not run and why. */
  log: string[];
}

export async function runSlice(input: SliceInput): Promise<SliceReport> {
  const stored = await getFinding(input.tenantId, input.findingId);
  if (!stored) throw new Error(`Finding ${input.findingId} not found`);
  const log: string[] = [];
  const report: SliceReport = { findingId: stored.id, analyzer: null, from: stored.lifecycleState, state: stored.lifecycleState, probes: [], risk: null, remediation: null, verification: null, log };

  const target: AnalysisTarget = { tenantId: input.tenantId, projectId: stored.projectId, files: input.files, rawFindings: rawFindingsOf(input.files) };
  const analyzer = await analyzerFor(stored, target, input.registry ?? getDefaultRegistry());
  if (!analyzer) {
    log.push('No registered analyzer produces this finding; nothing beyond the scan can be said about it.');
    return report;
  }
  report.analyzer = analyzer.id;
  const finding = securityFinding(stored, analyzer.id);

  // ---------------------------------------------------------------- confirm safely
  if (input.probe && finding.where.endpoint) {
    const results = await analyzer.confirmSafely(finding, input.probe, target);
    for (const result of results) {
      await recordVerification(input.tenantId, result);
      finding.verification.push(result);
    }
    report.probes = results;
    const confirmed = results.some((r) => r.outcome === 'confirmed');
    log.push(`Safe probe against ${input.probe.baseUrl}: ${results.map((r) => `${r.outcome} (${r.summary})`).join('; ') || 'nothing to probe'}.`);
    if (confirmed) {
      if (report.state === 'analyzed') report.state = await move(input, report.state, 'evidence_collected', 'engine', { analyzer: analyzer.id, by: 'safe-probe' }, log);
      report.state = await move(input, report.state, 'safely_confirmed', 'verifier', { probes: results.length }, log);
    }
  } else if (input.probe) {
    log.push('No probe sent: the finding is not correlated to an endpoint.');
  } else {
    log.push('No probe sent: no authorised scope was given.');
  }

  // ---------------------------------------------------------------- risk
  const risk = new DefaultRiskAssessor().assess(finding);
  report.risk = risk;
  finding.risk = risk;
  await exec(`UPDATE scan_findings SET risk = $1::jsonb WHERE tenant_id = $2 AND id = $3`, [JSON.stringify(risk), input.tenantId, stored.id]);
  log.push(`Risk ${risk.score}/100 (${risk.band}): ${risk.why}.`);
  report.state = await move(input, report.state, 'risk_assessed', 'engine', { score: risk.score, band: risk.band }, log);

  // ---------------------------------------------------------------- remediate
  const remediation = await analyzer.generateRemediation(finding, target);
  if (!remediation) {
    log.push('No remediation proposal: the analyzer has no strategy for this shape.');
    report.state = await move(input, report.state, 'manual_verification_required', 'engine', { reason: 'no proposal' }, log);
    return report;
  }
  await recordRemediationProposal(input.tenantId, remediation);
  report.remediation = remediation;
  finding.remediation = remediation;
  log.push(`Proposal ${remediation.strategyId}: ${remediation.classification}, ${remediation.compatibilityRisk} compatibility risk${remediation.autoApplicable ? ', auto-applicable' : ''}.`);
  report.state = await move(input, report.state, 'remediation_generated', 'engine', { classification: remediation.classification, compatibilityRisk: remediation.compatibilityRisk, strategyId: remediation.strategyId }, log);

  // ---------------------------------------------------------------- fix, build, test, re-check, regression, compare
  if (!input.dotnet) {
    log.push('No post-fix run: no build and test targets were given. The proposal waits for a person.');
    return report;
  }
  if (remediation.classification === 'MANUAL_REMEDIATION') {
    log.push('No post-fix run: the proposal is MANUAL_REMEDIATION and is never applied by the engine.');
    report.state = await move(input, report.state, 'manual_verification_required', 'engine', { reason: 'manual remediation' }, log);
    return report;
  }
  const verification = await verifyDotnetFix({ ...input.dotnet, finding, remediation, approvedBy: input.approvedBy ?? null });
  report.verification = verification;
  for (const step of verification.steps) await recordVerification(input.tenantId, step);
  log.push(`Post-fix run: ${verification.status}. ${verification.summary}`);

  if (verification.status === 'resolved') {
    report.state = await move(input, report.state, 'fixed', 'engine', { appliedTo: verification.appliedTo, where: 'temporary copy' }, log);
    report.state = await move(input, report.state, 'rechecked', 'verifier', { steps: verification.steps.map((s) => `${s.kind}:${s.outcome}`) }, log);
    report.state = await move(input, report.state, 'resolved', 'verifier', { summary: verification.summary }, log);
  } else if (verification.status === 'verification_failed') {
    const failed = verification.steps.find((s) => s.outcome === 'failed');
    log.push(`The finding stays ${report.state}: ${failed ? `${failed.kind} failed` : 'a step failed'}. The proposal must not be applied as it stands.`);
  } else {
    report.state = await move(input, report.state, 'manual_verification_required', 'verifier', { reason: verification.summary }, log);
  }
  return report;
}

/** One transition, or a line in the log saying why it was not made. Never throws for a refused move. */
async function move(input: SliceInput, from: LifecycleState, to: LifecycleState, actor: 'engine' | 'verifier', metadata: Record<string, unknown>, log: string[]): Promise<LifecycleState> {
  const current = (await getLifecycle(input.tenantId, input.findingId))?.state ?? from;
  if (current === to) return current;
  if (!canTransition(current, to, actor)) {
    log.push(`State stays ${current}: ${to} does not follow it for the ${actor}.`);
    return current;
  }
  await transitionFinding({ tenantId: input.tenantId, userId: input.userId ?? null, findingId: input.findingId, to, actor, metadata });
  log.push(`State ${current} -> ${to}.`);
  return to;
}

function rawFindingsOf(files: Readonly<Record<string, string>>) {
  const sast = scanFiles(files as Record<string, string>);
  const fingerprints = assignFingerprints(
    sast.findings.map((f) => ({ ruleId: f.ruleId, language: f.language ?? languageOfPath(f.location.path) ?? 'js', location: { path: f.location.path, startLine: f.location.startLine, startCol: f.location.startCol } })),
    files as Record<string, string>
  );
  return sast.findings.map((f, i) => ({ ...f, fingerprint: fingerprints[i] }));
}

/** The analyzer that produces this very finding: the one whose candidates carry its fingerprint. */
async function analyzerFor(stored: StoredFinding, target: AnalysisTarget, registry: AnalyzerRegistry): Promise<IWeaknessAnalyzer | null> {
  for (const analyzer of registry.list()) {
    if (!analyzer.canAnalyze(target)) continue;
    const candidates = await analyzer.analyze(target);
    if (candidates.some((c) => c.fingerprint === stored.fingerprint)) return analyzer;
  }
  return null;
}

function securityFinding(stored: StoredFinding, weakness: string): SecurityFinding {
  const confidence = (stored.confidenceDetail as Partial<Confidence>) ?? {};
  return {
    id: stored.id,
    tenantId: '',
    projectId: stored.projectId,
    fingerprint: stored.fingerprint,
    weakness,
    ruleId: stored.ruleId,
    title: stored.title,
    cwe: stored.cwe,
    severity: stored.severity as SecurityFinding['severity'],
    confidence: { score: confidence.score ?? 0.5, band: (confidence.band as Confidence['band']) ?? (stored.confidence as Confidence['band']) ?? 'medium', factors: confidence.factors ?? [] },
    state: stored.lifecycleState,
    origin: stored.origin,
    where: stored.where as SecurityFinding['where'],
    rootCause: Object.keys(stored.rootCause).length ? (stored.rootCause as unknown as SecurityFinding['rootCause']) : undefined,
    impact: Object.keys(stored.impact).length ? (stored.impact as unknown as SecurityFinding['impact']) : undefined,
    detectionSources: stored.detectionSources as SecurityFinding['detectionSources'],
    evidence: stored.evidence as SecurityFinding['evidence'],
    verification: stored.verification as VerificationResult[],
    createdAt: stored.firstSeenAt,
    updatedAt: stored.lastSeenAt,
  };
}

/** Keep the attached intelligence in step when a probe added evidence (exported for the route that will call it). */
export async function attachProbeEvidence(tenantId: string, finding: SecurityFinding): Promise<void> {
  await attachIntelligence(tenantId, finding.id, { evidence: finding.evidence, confidence: finding.confidence });
}
