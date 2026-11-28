/**
 * Capturing a decision on a signature, and what becomes of a suggestion (04 VERDICT-MEMORY, P2).
 *
 * Called from the PATCH status route, inside its transaction. A decision on a finding that has a
 * signature becomes a verdict on that signature within the project: the first time a row, every
 * later time one more on its count. Applying a suggestion is not a decision of its own: the
 * suggestion is marked applied and the count stays. A decision that goes against the suggestion the
 * finding carries, or the Disagree button, writes a counter-signature, which stops the signature
 * from being suggested again in the project. Every one of these is in the audit chain, and each
 * becomes a label for the tenant's model.
 */
import { nanoid } from 'nanoid';
import { exec, q } from '../../../db/pg';
import { writeAudit } from '../../audit';
import { loadVerdictMemorySettings } from '../settings';
import { recordLabel, type LabelFeatures } from './labels';
import type { SignatureParts } from './signature';

export type VerdictStatus = 'confirmed' | 'false_positive' | 'accepted_risk';
export const REASON_CLASSES = ['false_positive', 'mitigated_elsewhere', 'test_code', 'accepted_risk'] as const;
export type ReasonClass = (typeof REASON_CLASSES)[number];

export interface CaptureInput {
  tenantId: string;
  projectId: string;
  findingId: string;
  status: string;
  reasonClass?: string | null;
  reason?: string | null;
  acceptedUntil?: string | null;
  userId: string;
  role?: string | null;
  /** The suggestion the person applied, when the decision came from one. */
  suggestionId?: string | null;
}

export interface CaptureResult {
  captured: boolean;
  verdictId?: string;
  count?: number;
  applied?: boolean;
  disagreed?: boolean;
  label?: { id: string; sent: boolean };
}

export interface SuggestionView {
  id: string;
  kind: 'exact' | 'near';
  weight: number;
  adjusts: boolean;
  status: VerdictStatus;
  reasonClass: string | null;
  reason: string | null;
  acceptedUntil: string | null;
  decidedAt: string;
  count: number;
  createdAt: string;
  appliedAt: string | null;
  disagreedAt: string | null;
}

type SignatureRow = { sig_hash: string; minhash: number[]; parts: SignatureParts };
type SuggestionRow = { verdict_id: string; kind: 'exact' | 'near'; weight: number; adjusts: boolean; applied_at: string | null; disagreed_at: string | null; created_at: string; status: VerdictStatus; reason_class: string | null; reason: string | null; accepted_until: string | null; decided_at: string; count: number; sig_hash: string };

const isVerdict = (status: string): status is VerdictStatus => status === 'confirmed' || status === 'false_positive' || status === 'accepted_risk';

async function signatureOfFinding(tenantId: string, findingId: string): Promise<SignatureRow | null> {
  const rows = await q<SignatureRow>(`SELECT sig_hash, minhash, parts FROM finding_signatures WHERE tenant_id = $1 AND finding_id = $2`, [tenantId, findingId]);
  return rows[0] ?? null;
}

async function suggestionOfFinding(tenantId: string, findingId: string): Promise<SuggestionRow | null> {
  const rows = await q<SuggestionRow>(
    `SELECT s.verdict_id, s.kind, s.weight, s.adjusts, s.applied_at, s.disagreed_at, s.created_at,
            v.status, v.reason_class, v.reason, v.accepted_until, v.decided_at, v.count, v.sig_hash
       FROM verdict_suggestions s JOIN verdict_signatures v ON v.id = s.verdict_id AND v.tenant_id = s.tenant_id
      WHERE s.tenant_id = $1 AND s.finding_id = $2`,
    [tenantId, findingId]
  );
  return rows[0] ?? null;
}

/** The one suggestion a finding carries, as the drawer shows it. Null when it carries none. */
export async function currentSuggestion(tenantId: string, findingId: string): Promise<SuggestionView | null> {
  const row = await suggestionOfFinding(tenantId, findingId);
  if (!row) return null;
  return {
    id: row.verdict_id,
    kind: row.kind,
    weight: Number(row.weight),
    adjusts: row.adjusts,
    status: row.status,
    reasonClass: row.reason_class,
    reason: row.reason,
    acceptedUntil: row.accepted_until,
    decidedAt: row.decided_at,
    count: Number(row.count),
    createdAt: row.created_at,
    appliedAt: row.applied_at,
    disagreedAt: row.disagreed_at,
  };
}

/** The structural features a label carries: the rule, the severity, the path and the folded lines. */
async function featuresOf(tenantId: string, findingId: string, parts: SignatureParts): Promise<LabelFeatures> {
  const rows = await q<{ rule_id: string; severity: string; title: string; path: string | null; start_line: number | null }>(
    `SELECT f.rule_id, f.severity, f.title, o.path, o.start_line FROM scan_findings f
       LEFT JOIN scan_finding_occurrences o ON o.tenant_id = f.tenant_id AND o.finding_id = f.id AND o.scan_id = f.last_seen_scan
      WHERE f.tenant_id = $1 AND f.id = $2`,
    [tenantId, findingId]
  );
  const row = rows[0];
  return {
    id: findingId,
    type: row?.rule_id ?? parts.ruleId,
    severity: row?.severity ?? 'medium',
    title: row?.title ?? parts.ruleId,
    description: '',
    file: row?.path ?? null,
    line: row?.start_line === null || row?.start_line === undefined ? null : Number(row.start_line),
    source: 'sast',
    snippet: parts.lines.join('\n'),
  };
}

/**
 * A counter-signature on this finding's own signature: no verdict on that shape is suggested in the
 * project again. For an exact suggestion that is the verdict's signature; for a near one it is the
 * near shape, so the verdict keeps serving its exact twins.
 */
async function counterSign(input: { tenantId: string; projectId: string; findingId: string; signature: SignatureRow; against: SuggestionRow; userId: string; role?: string | null }): Promise<void> {
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO verdict_signatures (id, tenant_id, project_id, sig_hash, minhash, parts, status, reason_class, reason, accepted_until,
                                     decided_by, decided_role, decided_at, count, counter, source_finding_id)
     VALUES ($1, $2, $3, $4, $5::integer[], $6::jsonb, $7, NULL, NULL, NULL, $8, $9, $10, 1, true, $11)
     ON CONFLICT (tenant_id, project_id, sig_hash, status, counter) DO UPDATE SET count = verdict_signatures.count + 1, decided_at = excluded.decided_at, decided_by = excluded.decided_by`,
    [nanoid(), input.tenantId, input.projectId, input.signature.sig_hash, input.signature.minhash, JSON.stringify(input.signature.parts), input.against.status, input.userId, input.role ?? null, now, input.findingId]
  );
  await exec(`UPDATE verdict_suggestions SET disagreed_at = $3 WHERE tenant_id = $1 AND finding_id = $2`, [input.tenantId, input.findingId, now]);
}

/** The Disagree button: the suggestion is wrong for this shape, in this project. */
export async function disagreeWithSuggestion(input: { tenantId: string; projectId: string; findingId: string; userId: string; role?: string | null }): Promise<{ ok: boolean; verdictId?: string; label?: { id: string; sent: boolean } }> {
  const suggestion = await suggestionOfFinding(input.tenantId, input.findingId);
  const signature = await signatureOfFinding(input.tenantId, input.findingId);
  if (!suggestion || !signature) return { ok: false };
  if (suggestion.disagreed_at) return { ok: true, verdictId: suggestion.verdict_id };
  await counterSign({ ...input, signature, against: suggestion });
  const label = await recordLabel({
    tenantId: input.tenantId,
    projectId: input.projectId,
    findingId: input.findingId,
    label: suggestion.status === 'confirmed' ? 0 : 1,
    source: 'disagreed',
    features: await featuresOf(input.tenantId, input.findingId, signature.parts),
  });
  await writeAudit({
    tenantId: input.tenantId,
    actorUserId: input.userId,
    action: 'verdict.disagreed',
    resourceType: 'finding',
    resourceId: input.findingId,
    metadata: { projectId: input.projectId, verdictId: suggestion.verdict_id, suggested: suggestion.status, kind: suggestion.kind, weight: Number(suggestion.weight), sigHash: signature.sig_hash, label: label.id },
  });
  return { ok: true, verdictId: suggestion.verdict_id, label: { id: label.id, sent: label.sent } };
}

export async function captureVerdict(input: CaptureInput): Promise<CaptureResult> {
  if (!isVerdict(input.status)) return { captured: false };
  const signature = await signatureOfFinding(input.tenantId, input.findingId);
  if (!signature) return { captured: false };
  const suggestion = await suggestionOfFinding(input.tenantId, input.findingId);
  const now = new Date().toISOString();
  const features = await featuresOf(input.tenantId, input.findingId, signature.parts);
  const labelValue = input.status === 'confirmed' ? 1 : 0;

  // Applying the suggestion the finding carries: the decision was already made once, on another finding.
  if (input.suggestionId && suggestion && suggestion.verdict_id === input.suggestionId && suggestion.status === input.status) {
    await exec(`UPDATE verdict_suggestions SET applied_at = $3 WHERE tenant_id = $1 AND finding_id = $2`, [input.tenantId, input.findingId, now]);
    const label = await recordLabel({ tenantId: input.tenantId, projectId: input.projectId, findingId: input.findingId, label: labelValue, source: 'applied', features });
    await writeAudit({
      tenantId: input.tenantId,
      actorUserId: input.userId,
      action: 'verdict.applied',
      resourceType: 'finding',
      resourceId: input.findingId,
      metadata: { projectId: input.projectId, verdictId: suggestion.verdict_id, status: input.status, kind: suggestion.kind, weight: Number(suggestion.weight), sigHash: signature.sig_hash, label: label.id },
    });
    return { captured: true, verdictId: suggestion.verdict_id, count: Number(suggestion.count), applied: true, label: { id: label.id, sent: label.sent } };
  }

  // A decision against the suggestion is a disagreement with it, and a verdict of its own.
  let disagreed = false;
  if (suggestion && !suggestion.applied_at && !suggestion.disagreed_at && suggestion.status !== input.status) {
    await counterSign({ tenantId: input.tenantId, projectId: input.projectId, findingId: input.findingId, signature, against: suggestion, userId: input.userId, role: input.role });
    disagreed = true;
  }

  const settings = loadVerdictMemorySettings();
  const reasonClass = input.status === 'accepted_risk' ? 'accepted_risk' : input.status === 'confirmed' ? null : input.reasonClass && (REASON_CLASSES as readonly string[]).includes(input.reasonClass) && input.reasonClass !== 'accepted_risk' ? input.reasonClass : null;
  const rows = await q<{ id: string; count: number }>(
    `INSERT INTO verdict_signatures (id, tenant_id, project_id, sig_hash, minhash, parts, status, reason_class, reason, accepted_until,
                                     decided_by, decided_role, decided_at, count, counter, source_finding_id)
     VALUES ($1, $2, $3, $4, $5::integer[], $6::jsonb, $7, $8, $9, $10, $11, $12, $13, 1, false, $14)
     ON CONFLICT (tenant_id, project_id, sig_hash, status, counter) DO UPDATE SET
       count = verdict_signatures.count + 1, minhash = excluded.minhash, parts = excluded.parts, reason_class = excluded.reason_class,
       reason = excluded.reason, accepted_until = excluded.accepted_until, decided_by = excluded.decided_by, decided_role = excluded.decided_role,
       decided_at = excluded.decided_at, source_finding_id = excluded.source_finding_id
     RETURNING id, count`,
    [nanoid(), input.tenantId, input.projectId, signature.sig_hash, signature.minhash, JSON.stringify(signature.parts), input.status, reasonClass, input.reason ?? null, input.acceptedUntil ?? null, input.userId, input.role ?? null, now, input.findingId]
  );
  const verdict = rows[0];
  const label = await recordLabel({ tenantId: input.tenantId, projectId: input.projectId, findingId: input.findingId, label: labelValue, source: 'decision', features });
  await writeAudit({
    tenantId: input.tenantId,
    actorUserId: input.userId,
    action: 'verdict.captured',
    resourceType: 'finding',
    resourceId: input.findingId,
    metadata: { projectId: input.projectId, verdictId: verdict.id, status: input.status, reasonClass, count: Number(verdict.count), sigHash: signature.sig_hash, disagreed, settings: settings.version, label: label.id },
  });
  return { captured: true, verdictId: verdict.id, count: Number(verdict.count), disagreed, label: { id: label.id, sent: label.sent } };
}
