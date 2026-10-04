/**
 * Storage for the finding lifecycle (Phase 1).
 *
 * The one place `lifecycle_state` changes. Every move goes through the state machine, is written
 * together with the legacy `status` it implies, and lands in the audit chain with who did it and
 * why. The same file records the intelligence the analyzers attach (where, root cause, impact,
 * evidence) and the verifications and proposals the later stages produce.
 */
import { nanoid } from 'nanoid';
import { exec, q, q1 } from '../db/client';
import { writeAudit } from '../services/audit';
import type { FindingStatus } from '../services/scan/store';
import type {
  Confidence,
  Evidence,
  EvidenceKind,
  FindingOrigin,
  ImpactAssessment,
  LifecycleState,
  Remediation,
  RootCause,
  VerificationResult,
  WhereFacts,
} from './models';
import { assertTransition, isLifecycleState, statusFor, type Actor } from './stateMachine';

export class FindingStateError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'FindingStateError';
    this.status = status;
  }
}

export interface LifecycleRow {
  id: string;
  projectId: string;
  state: LifecycleState;
  status: FindingStatus;
}

export async function getLifecycle(tenantId: string, findingId: string): Promise<LifecycleRow | null> {
  const row = await q1<{ id: string; project_id: string; lifecycle_state: string; status: FindingStatus }>(
    `SELECT id, project_id, lifecycle_state, status FROM scan_findings WHERE tenant_id = $1 AND id = $2`,
    [tenantId, findingId]
  );
  if (!row) return null;
  if (!isLifecycleState(row.lifecycle_state)) throw new FindingStateError(500, `Finding ${findingId} has an unknown state ${row.lifecycle_state}`);
  return { id: row.id, projectId: row.project_id, state: row.lifecycle_state, status: row.status };
}

/**
 * Move one finding. Refused unless the state machine allows it for this actor. Decisions that hide
 * a finding (false positive, accepted risk) need a reason, as they do on the older status path.
 */
export async function transitionFinding(input: {
  tenantId: string;
  userId?: string | null;
  findingId: string;
  to: LifecycleState;
  actor: Actor;
  reason?: string | null;
  metadata?: Record<string, unknown>;
}): Promise<LifecycleRow> {
  const current = await getLifecycle(input.tenantId, input.findingId);
  if (!current) throw new FindingStateError(404, 'Finding not found');

  assertTransition(current.state, input.to, input.actor);

  const reason = (input.reason ?? '').trim();
  if ((input.to === 'false_positive' || input.to === 'accepted_risk') && reason.length < 5) {
    throw new FindingStateError(400, `Marking a finding ${input.to.replace('_', ' ')} needs a reason, so the next person knows why.`);
  }

  const status = statusFor(input.to);
  await exec(
    `UPDATE scan_findings
        SET lifecycle_state = $1, status = $2,
            status_reason = COALESCE($3, status_reason),
            status_by = COALESCE($4, status_by)
      WHERE tenant_id = $5 AND id = $6`,
    [input.to, status, reason || null, input.userId ?? null, input.tenantId, input.findingId]
  );

  await writeAudit({
    tenantId: input.tenantId,
    actorUserId: input.userId ?? null,
    actorType: input.actor === 'user' ? 'user' : 'system',
    action: `finding.lifecycle.${input.to}`,
    resourceType: 'finding',
    resourceId: input.findingId,
    metadata: { from: current.state, to: input.to, actor: input.actor, reason: reason || null, ...(input.metadata ?? {}) },
  });

  return { ...current, state: input.to, status };
}

export interface FindingIntelligence {
  where?: WhereFacts;
  rootCause?: RootCause;
  impact?: ImpactAssessment;
  origin?: FindingOrigin;
  detectionSources?: EvidenceKind[];
  evidence?: Evidence[];
  confidence?: Confidence;
  endpointId?: string | null;
}

/** Attach what an analyzer worked out. Evidence is merged, everything else replaces what was there. */
export async function attachIntelligence(tenantId: string, findingId: string, intel: FindingIntelligence): Promise<void> {
  const sets: string[] = [];
  const params: unknown[] = [];
  const add = (fragment: string, value: unknown) => {
    params.push(value);
    sets.push(fragment.replace('$?', `$${params.length}`));
  };

  if (intel.where) add('where_facts = $?::jsonb', JSON.stringify(intel.where));
  if (intel.rootCause) add('root_cause = $?::jsonb', JSON.stringify(intel.rootCause));
  if (intel.impact) add('impact = $?::jsonb', JSON.stringify(intel.impact));
  if (intel.origin) add('origin = $?', intel.origin);
  if (intel.detectionSources) add('detection_sources = $?::text[]', intel.detectionSources);
  if (intel.evidence) add('evidence = $?::jsonb', JSON.stringify(intel.evidence));
  if (intel.confidence) {
    add('confidence_detail = $?::jsonb', JSON.stringify(intel.confidence));
    add('confidence = $?', intel.confidence.band);
  }
  if (intel.endpointId !== undefined) add('endpoint_id = $?', intel.endpointId);
  if (!sets.length) return;

  params.push(tenantId, findingId);
  await exec(`UPDATE scan_findings SET ${sets.join(', ')} WHERE tenant_id = $${params.length - 1} AND id = $${params.length}`, params);
}

/** Record one verification, in its own table and on the finding, so both the audit and the page see it. */
export async function recordVerification(tenantId: string, result: VerificationResult): Promise<void> {
  const finding = await getLifecycle(tenantId, result.findingId);
  if (!finding) throw new FindingStateError(404, 'Finding not found');

  await exec(
    `INSERT INTO security_verifications (id, tenant_id, project_id, finding_id, kind, outcome, summary, detail, scope, reproducible, started_at, finished_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10,$11,$12)`,
    [
      result.id || nanoid(),
      tenantId,
      finding.projectId,
      result.findingId,
      result.kind,
      result.outcome,
      result.summary,
      JSON.stringify(result.detail ?? {}),
      JSON.stringify(result.scope),
      result.reproducible ? 1 : 0,
      result.startedAt,
      result.finishedAt,
    ]
  );
  await exec(`UPDATE scan_findings SET verification = verification || $1::jsonb WHERE tenant_id = $2 AND id = $3`, [
    JSON.stringify([result]),
    tenantId,
    result.findingId,
  ]);
  await writeAudit({
    tenantId,
    actorType: 'system',
    action: `finding.verification.${result.kind}`,
    resourceType: 'finding',
    resourceId: result.findingId,
    metadata: { outcome: result.outcome, scope: result.scope, summary: result.summary },
  });
}

export async function listVerifications(tenantId: string, findingId: string): Promise<VerificationResult[]> {
  const rows = await q<any>(
    `SELECT * FROM security_verifications WHERE tenant_id = $1 AND finding_id = $2 ORDER BY started_at ASC`,
    [tenantId, findingId]
  );
  return rows.map((r) => ({
    id: r.id,
    findingId: r.finding_id,
    kind: r.kind,
    outcome: r.outcome,
    summary: r.summary,
    detail: r.detail ?? {},
    scope: r.scope ?? {},
    nonDestructive: true,
    reproducible: r.reproducible === 1,
    startedAt: r.started_at,
    finishedAt: r.finished_at,
    evidenceIds: [],
  }));
}

/** Record a proposal. It is never applied here; `applied_at` is set by the delivery step alone. */
export async function recordRemediationProposal(tenantId: string, remediation: Remediation): Promise<void> {
  const finding = await getLifecycle(tenantId, remediation.findingId);
  if (!finding) throw new FindingStateError(404, 'Finding not found');
  if (remediation.compatibilityRisk === 'HIGH' && remediation.autoApplicable) {
    throw new FindingStateError(400, 'A HIGH compatibility-risk change can never be marked auto-applicable.');
  }

  await exec(
    `INSERT INTO remediation_proposals (id, tenant_id, project_id, finding_id, classification, compat_risk, strategy_id, title, proposal, auto_applicable, created_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11)`,
    [
      remediation.id || nanoid(),
      tenantId,
      finding.projectId,
      remediation.findingId,
      remediation.classification,
      remediation.compatibilityRisk,
      remediation.strategyId,
      remediation.title,
      JSON.stringify(remediation),
      remediation.autoApplicable ? 1 : 0,
      remediation.createdAt,
    ]
  );
  await exec(
    `UPDATE scan_findings SET remediation_proposal = $1::jsonb, remediation_class = $2, compat_risk = $3 WHERE tenant_id = $4 AND id = $5`,
    [JSON.stringify(remediation), remediation.classification, remediation.compatibilityRisk, tenantId, remediation.findingId]
  );
  await writeAudit({
    tenantId,
    actorType: 'system',
    action: 'finding.remediation.proposed',
    resourceType: 'finding',
    resourceId: remediation.findingId,
    metadata: { classification: remediation.classification, compatibilityRisk: remediation.compatibilityRisk, strategyId: remediation.strategyId },
  });
}

/** Every proposal made for a finding, newest first. The finding row keeps only the latest. */
export async function listRemediationProposals(tenantId: string, findingId: string): Promise<Remediation[]> {
  const rows = await q<{ proposal: Remediation }>(
    `SELECT proposal FROM remediation_proposals WHERE tenant_id = $1 AND finding_id = $2 ORDER BY created_at DESC`,
    [tenantId, findingId]
  );
  return rows.map((r) => r.proposal);
}

/** Counts for the live dashboard, in one query. */
export async function lifecycleCounts(tenantId: string, projectId?: string): Promise<Record<LifecycleState, number>> {
  const rows = await q<{ lifecycle_state: LifecycleState; n: string }>(
    `SELECT lifecycle_state, count(*)::text AS n FROM scan_findings
      WHERE tenant_id = $1 AND ($2::text IS NULL OR project_id = $2)
      GROUP BY lifecycle_state`,
    [tenantId, projectId ?? null]
  );
  const counts = {} as Record<LifecycleState, number>;
  for (const row of rows) counts[row.lifecycle_state] = Number(row.n);
  return counts;
}
