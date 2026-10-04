/**
 * The security pipeline (Phase 1; mandate sections 4, 10 and 26).
 *
 *   REQUEST -> NORMALIZATION -> CONTEXT -> DETECTION -> EVIDENCE -> CONFIDENCE
 *           -> SECURITY VERIFICATION -> RISK -> REMEDIATION -> RE-VALIDATION -> FINDING STATE
 *
 * Each stage is an interface with one job, supplied from outside, so the traffic engine, the
 * analyzer registry, the verifier and the remediation engine are separate modules that this class
 * only sequences. Passive analysis and controlled verification are two entry points, never one:
 * `passive` observes and reasons; `verify` sends benign probes and only inside an authorised scope
 * that the verifier itself enforces.
 *
 * The pipeline also narrates what it does, one event per step, which is what the live dashboard shows.
 */
import { nanoid } from 'nanoid';
import { calculateConfidence } from './confidence';
import type {
  AuthenticationContext,
  Endpoint,
  Evidence,
  EvidenceKind,
  HttpSecurityRequest,
  HttpSecurityResponse,
  ImpactAssessment,
  LifecycleState,
  Parameter,
  Remediation,
  RiskAssessment,
  RootCause,
  SecurityFinding,
  SecurityTestResult,
  SessionContext,
  Severity,
  VerificationResult,
  WhereFacts,
  HandlerLocation,
} from './models';
import { classifyOrigin } from './origin';
import { assertTransition, type Actor } from './stateMachine';

// ------------------------------------------------------------------ stage contracts

export interface Observation {
  tenantId: string;
  projectId: string;
  applicationId: string;
  source: HttpSecurityRequest['source'];
  /** Whatever the observer captured; the normaliser knows its shape. */
  raw: unknown;
}

export interface Normalizer {
  normalize(observation: Observation): Promise<{ request: HttpSecurityRequest; response?: HttpSecurityResponse }>;
}

export interface RequestContext {
  tenantId: string;
  projectId: string;
  request: HttpSecurityRequest;
  response?: HttpSecurityResponse;
  endpoint: Endpoint;
  parameters: Parameter[];
  authentication: AuthenticationContext;
  session: SessionContext;
  handler?: HandlerLocation;
}

export interface ContextBuilder {
  build(observation: Observation, request: HttpSecurityRequest, response?: HttpSecurityResponse): Promise<RequestContext>;
}

/** What an analyzer says it found, before the pipeline turns it into a finding. */
export interface Detection {
  analyzer: string;
  weakness: string;
  ruleId: string;
  title: string;
  cwe: number[];
  severity: Severity;
  ruleConfidence: 'high' | 'medium' | 'low';
  where: WhereFacts;
  evidence: Evidence[];
  rootCause?: RootCause;
  impact?: ImpactAssessment;
  /** A stable identity, so the same weakness seen twice is one finding. */
  fingerprint: string;
}

export interface Detector {
  detect(context: RequestContext): Promise<Detection[]>;
}

export interface Verifier {
  verify(finding: SecurityFinding, context?: RequestContext): Promise<VerificationResult[]>;
}

export interface RiskAssessor {
  assess(finding: SecurityFinding, context?: RequestContext): RiskAssessment;
}

export interface Remediator {
  propose(finding: SecurityFinding): Promise<Remediation | null>;
}

export interface Revalidator {
  revalidate(finding: SecurityFinding, remediation: Remediation): Promise<SecurityTestResult>;
}

/** Where findings live. The pipeline never touches storage directly. */
export interface FindingSink {
  /** Return the stored finding with the same fingerprint, if any. */
  find(tenantId: string, projectId: string, fingerprint: string): Promise<SecurityFinding | null>;
  save(finding: SecurityFinding): Promise<SecurityFinding>;
}

// ------------------------------------------------------------------ events

export type PipelineEventType =
  | 'request_observed'
  | 'endpoint_identified'
  | 'analyzer_selected'
  | 'evidence_collected'
  | 'finding_generated'
  | 'verification_started'
  | 'verification_finished'
  | 'risk_assessed'
  | 'remediation_generated'
  | 'revalidation_finished'
  | 'finding_state_changed';

export interface PipelineEvent {
  id: string;
  type: PipelineEventType;
  at: string;
  tenantId: string;
  projectId: string;
  summary: string;
  requestId?: string;
  endpointId?: string;
  findingId?: string;
  analyzer?: string;
  data?: Record<string, unknown>;
}

export type PipelineListener = (event: PipelineEvent) => void;

// ------------------------------------------------------------------ the pipeline

export interface PipelineStages {
  normalizer: Normalizer;
  context: ContextBuilder;
  detector: Detector;
  sink: FindingSink;
  verifier?: Verifier;
  risk?: RiskAssessor;
  remediator?: Remediator;
  revalidator?: Revalidator;
}

export class SecurityPipeline {
  private readonly listeners = new Set<PipelineListener>();

  constructor(private readonly stages: PipelineStages) {}

  onEvent(listener: PipelineListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /** Passive analysis: observe, normalise, understand, detect, collect evidence, score. No probes. */
  async passive(observation: Observation): Promise<{ context: RequestContext; findings: SecurityFinding[] }> {
    const { request, response } = await this.stages.normalizer.normalize(observation);
    this.emit(observation, 'request_observed', `${request.method} ${request.path} observed`, { requestId: request.id });

    const context = await this.stages.context.build(observation, request, response);
    this.emit(observation, 'endpoint_identified', `${context.endpoint.method} ${context.endpoint.routeTemplate}`, {
      requestId: request.id,
      endpointId: context.endpoint.id,
      data: { parameters: context.parameters.length, discoveredBy: context.endpoint.discoveredBy },
    });

    const detections = await this.stages.detector.detect(context);
    const findings: SecurityFinding[] = [];
    for (const detection of detections) {
      this.emit(observation, 'analyzer_selected', `${detection.analyzer} analysing ${context.endpoint.routeTemplate}`, {
        requestId: request.id,
        endpointId: context.endpoint.id,
        analyzer: detection.analyzer,
      });
      const finding = await this.toFinding(observation, detection, context);
      findings.push(finding);
    }
    return { context, findings };
  }

  /**
   * Controlled verification of one finding. The verifier decides whether the scope is authorised
   * and refuses otherwise; this method only records what came back and moves the state honestly.
   */
  async verify(finding: SecurityFinding, context?: RequestContext): Promise<SecurityFinding> {
    if (!this.stages.verifier) return finding;
    const scope = { tenantId: finding.tenantId, projectId: finding.projectId } as Observation;
    this.emit(scope, 'verification_started', `Safe verification of ${finding.title}`, { findingId: finding.id });

    const results = await this.stages.verifier.verify(finding, context);
    const current: SecurityFinding = { ...finding, verification: [...finding.verification, ...results] };

    const confirmed = results.some((r) => r.outcome === 'confirmed');
    const refuted = results.length > 0 && results.every((r) => r.outcome === 'not_confirmed');
    const inconclusive = !confirmed && !refuted;

    current.confidence = calculateConfidence({ ruleConfidence: this.ruleConfidenceOf(current), evidence: current.evidence });

    if (confirmed) {
      this.move(current, 'safely_confirmed', 'verifier');
      this.move(current, 'verified', 'verifier');
    } else if (inconclusive && current.state === 'evidence_collected') {
      this.move(current, 'manual_verification_required', 'verifier');
    }
    // A refuted probe leaves the state where it was: the evidence now argues both ways, and the
    // lowered confidence says so. It is not a false positive until a person says it is.

    this.emit(scope, 'verification_finished', confirmed ? 'Behaviour confirmed by a benign probe' : refuted ? 'Probes did not confirm the behaviour' : 'Verification was inconclusive', {
      findingId: finding.id,
      data: { outcomes: results.map((r) => r.outcome) },
    });

    const assessed = this.assessRisk(current, context);
    return this.stages.sink.save(assessed);
  }

  /** Ask the remediation engine for a proposal. Nothing is applied here. */
  async remediate(finding: SecurityFinding): Promise<SecurityFinding> {
    if (!this.stages.remediator) return finding;
    const remediation = await this.stages.remediator.propose(finding);
    if (!remediation) return finding;
    const current: SecurityFinding = { ...finding, remediation };
    if (current.state === 'risk_assessed' || current.state === 'manual_verification_required' || current.state === 'reopened') {
      if (current.state === 'reopened') this.move(current, 'risk_assessed', 'engine');
      this.move(current, 'remediation_generated', 'engine');
    }
    this.emit({ tenantId: finding.tenantId, projectId: finding.projectId } as Observation, 'remediation_generated', `${remediation.classification}, ${remediation.compatibilityRisk} compatibility risk: ${remediation.title}`, {
      findingId: finding.id,
    });
    return this.stages.sink.save(current);
  }

  /** Fix -> build -> functional test -> security re-check -> regression -> compare -> state. */
  async revalidate(finding: SecurityFinding): Promise<{ finding: SecurityFinding; result: SecurityTestResult }> {
    if (!this.stages.revalidator) throw new Error('no revalidator configured');
    if (!finding.remediation) throw new Error('nothing to revalidate: the finding has no remediation');
    const result = await this.stages.revalidator.revalidate(finding, finding.remediation);
    const current: SecurityFinding = { ...finding, verification: [...finding.verification, ...result.steps] };

    if (current.state === 'remediation_generated') this.move(current, 'fixed', 'engine');
    switch (result.finalState) {
      case 'resolved':
        if (current.state === 'fixed') this.move(current, 'rechecked', 'verifier');
        this.move(current, 'resolved', 'verifier');
        break;
      case 'reopened':
        this.move(current, 'reopened', 'verifier');
        break;
      case 'manual_verification_required':
        this.move(current, 'manual_verification_required', 'verifier');
        break;
      case 'fixed':
        break;
    }
    this.emit({ tenantId: finding.tenantId, projectId: finding.projectId } as Observation, 'revalidation_finished', result.summary, {
      findingId: finding.id,
      data: { finalState: result.finalState, steps: result.steps.map((s) => `${s.kind}:${s.outcome}`) },
    });
    return { finding: await this.stages.sink.save(current), result };
  }

  // ---------------------------------------------------------------- internals

  private async toFinding(observation: Observation, detection: Detection, context: RequestContext): Promise<SecurityFinding> {
    const now = new Date().toISOString();
    const existing = await this.stages.sink.find(observation.tenantId, observation.projectId, detection.fingerprint);

    const evidence = mergeEvidence(existing?.evidence ?? [], detection.evidence);
    const detectionSources = [...new Set<EvidenceKind>(evidence.map((e) => e.kind))];
    if (detection.evidence.length) {
      this.emit(observation, 'evidence_collected', `${detection.evidence.length} piece(s) of evidence for ${detection.title}`, {
        requestId: context.request.id,
        analyzer: detection.analyzer,
        data: { kinds: detection.evidence.map((e) => e.kind) },
      });
    }

    const base: SecurityFinding = existing ?? {
      id: nanoid(),
      tenantId: observation.tenantId,
      projectId: observation.projectId,
      fingerprint: detection.fingerprint,
      weakness: detection.weakness,
      ruleId: detection.ruleId,
      title: detection.title,
      cwe: detection.cwe,
      severity: detection.severity,
      confidence: { score: 0, band: 'low', factors: [] },
      state: 'observed',
      origin: 'CODE',
      where: detection.where,
      detectionSources: [],
      evidence: [],
      verification: [],
      createdAt: now,
      updatedAt: now,
    };

    const finding: SecurityFinding = {
      ...base,
      title: detection.title,
      severity: detection.severity,
      where: { ...base.where, ...detection.where },
      rootCause: detection.rootCause ?? base.rootCause,
      impact: detection.impact ?? base.impact,
      evidence,
      detectionSources,
      confidence: calculateConfidence({ ruleConfidence: detection.ruleConfidence, evidence }),
      origin: classifyOrigin({ kind: 'sast', ruleId: detection.ruleId, path: detection.where.file, evidenceKinds: detectionSources }),
      updatedAt: now,
    };

    // Advance as far as the evidence allows. A reopened or resolved finding seen again keeps its
    // side state: only the re-scan logic in the store may reopen it.
    if (finding.state === 'observed') this.move(finding, 'potential', 'engine');
    if (finding.state === 'potential') this.move(finding, 'analyzed', 'engine');
    if (finding.state === 'analyzed' && evidence.length) this.move(finding, 'evidence_collected', 'engine');

    const assessed = this.assessRisk(finding, context);
    const saved = await this.stages.sink.save(assessed);
    this.emit(observation, 'finding_generated', `${saved.severity} ${saved.title} (${saved.confidence.band} confidence, ${saved.state})`, {
      requestId: context.request.id,
      endpointId: context.endpoint.id,
      findingId: saved.id,
      analyzer: detection.analyzer,
    });
    return saved;
  }

  private assessRisk(finding: SecurityFinding, context?: RequestContext): SecurityFinding {
    if (!this.stages.risk) return finding;
    const risk = this.stages.risk.assess(finding, context);
    const current = { ...finding, risk };
    if (current.state === 'evidence_collected' || current.state === 'verified' || current.state === 'safely_confirmed') {
      this.move(current, 'risk_assessed', 'engine');
      this.emit({ tenantId: finding.tenantId, projectId: finding.projectId } as Observation, 'risk_assessed', `Risk ${risk.band} (${risk.score}): ${risk.why}`, { findingId: finding.id });
    }
    return current;
  }

  private move(finding: SecurityFinding, to: LifecycleState, actor: Actor): void {
    assertTransition(finding.state, to, actor);
    const from = finding.state;
    finding.state = to;
    finding.updatedAt = new Date().toISOString();
    this.emit({ tenantId: finding.tenantId, projectId: finding.projectId } as Observation, 'finding_state_changed', `${from} -> ${to}`, {
      findingId: finding.id,
      data: { from, to, actor },
    });
  }

  private ruleConfidenceOf(finding: SecurityFinding): 'high' | 'medium' | 'low' {
    const factor = finding.confidence.factors.find((f) => f.label.startsWith('rule confidence '));
    const word = factor?.label.replace('rule confidence ', '');
    return word === 'high' || word === 'medium' || word === 'low' ? word : 'medium';
  }

  private emit(
    scope: Pick<Observation, 'tenantId' | 'projectId'>,
    type: PipelineEventType,
    summary: string,
    extra: Partial<Pick<PipelineEvent, 'requestId' | 'endpointId' | 'findingId' | 'analyzer' | 'data'>> = {}
  ): void {
    const event: PipelineEvent = { id: nanoid(), type, at: new Date().toISOString(), tenantId: scope.tenantId, projectId: scope.projectId, summary, ...extra };
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        /* a listener must never break the pipeline */
      }
    }
  }
}

/** Evidence already recorded stays; a new piece with the same kind, summary and location is the same fact. */
export function mergeEvidence(existing: readonly Evidence[], incoming: readonly Evidence[]): Evidence[] {
  const key = (e: Evidence) => `${e.kind}|${e.direction}|${e.summary}|${e.location?.path ?? ''}:${e.location?.line ?? ''}`;
  const seen = new Set(existing.map(key));
  const merged = [...existing];
  for (const e of incoming) {
    const k = key(e);
    if (seen.has(k)) continue;
    seen.add(k);
    merged.push(e);
  }
  return merged;
}
