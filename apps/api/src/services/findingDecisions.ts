/**
 * A person's decision on a finding of the Findings queue: not a problem, or a risk accepted. The reason is
 * required, because it is what makes the decision useful to whoever reads it later, and it goes into the
 * audit chain with the decision. Reopening takes a reason too and puts the finding back where it was.
 */
import { exec, q1 } from '../db/client';
import { writeAudit } from './audit';
import { WorkflowError } from './remediation/errors';

export const DECISIONS = ['not_a_problem', 'accepted_risk'] as const;
export type FindingDecision = (typeof DECISIONS)[number];

export const MIN_REASON = 10;
export const MAX_REASON = 2000;

function checkReason(reason: unknown): string {
  const text = typeof reason === 'string' ? reason.trim() : '';
  if (text.length < MIN_REASON) {
    throw new WorkflowError(400, 'REASON_REQUIRED', `Say why, in at least ${MIN_REASON} characters: what you checked and what you concluded.`);
  }
  if (text.length > MAX_REASON) throw new WorkflowError(400, 'REASON_TOO_LONG', `Keep the reason under ${MAX_REASON} characters.`);
  return text;
}

async function load(tenantId: string, findingId: string): Promise<any> {
  const row = await q1<any>('SELECT * FROM findings WHERE id = $1 AND tenant_id = $2', [findingId, tenantId]);
  if (!row) throw new WorkflowError(404, 'FINDING_NOT_FOUND', 'Finding not found');
  return row;
}

export async function decideFinding(tenantId: string, userId: string, findingId: string, input: { decision?: unknown; reason?: unknown }): Promise<any> {
  if (!DECISIONS.includes(input.decision as FindingDecision)) {
    throw new WorkflowError(400, 'BAD_DECISION', `decision must be ${DECISIONS.join(' or ')}`);
  }
  const decision = input.decision as FindingDecision;
  const reason = checkReason(input.reason);
  const row = await load(tenantId, findingId);
  if (row.status === 'dismissed') throw new WorkflowError(409, 'ALREADY_DECIDED', 'This finding already has a decision. Reopen it first to change it.');
  const now = new Date().toISOString();
  await exec(
    `UPDATE findings
        SET status = 'dismissed', status_before_decision = status, decision = $1, decision_reason = $2, decided_by = $3, decided_at = $4, updated_at = $4
      WHERE id = $5 AND tenant_id = $6`,
    [decision, reason, userId, now, findingId, tenantId]
  );
  await writeAudit({
    tenantId,
    actorUserId: userId,
    action: 'finding.dismissed',
    resourceType: 'finding',
    resourceId: findingId,
    metadata: { reason, decision, previousStatus: row.status, projectId: row.project_id, type: row.type, file: row.file },
  });
  return load(tenantId, findingId);
}

export async function reopenFinding(tenantId: string, userId: string, findingId: string, input: { reason?: unknown }): Promise<any> {
  const reason = checkReason(input.reason);
  const row = await load(tenantId, findingId);
  if (row.status !== 'dismissed') throw new WorkflowError(409, 'NOT_DECIDED', 'Only a finding marked not a problem or accepted can be reopened.');
  const back = row.status_before_decision && row.status_before_decision !== 'dismissed' ? row.status_before_decision : 'open';
  const now = new Date().toISOString();
  await exec(
    `UPDATE findings
        SET status = $1, status_before_decision = NULL, decision = NULL, decision_reason = NULL, decided_by = NULL, decided_at = NULL, updated_at = $2
      WHERE id = $3 AND tenant_id = $4`,
    [back, now, findingId, tenantId]
  );
  await writeAudit({
    tenantId,
    actorUserId: userId,
    action: 'finding.reopened',
    resourceType: 'finding',
    resourceId: findingId,
    metadata: { reason, previousDecision: row.decision, previousReason: row.decision_reason, status: back },
  });
  return load(tenantId, findingId);
}
