/**
 * SEAL approval tokens (Phases 5–6).
 * Args are hashed via RFC 8785-style canonical JSON; HMAC tokens are single-use;
 * requester ≠ approver; expiresAt is bound into the token and stored in provenance
 * `expires_at` column (0041) mirrors provenance.expiresAt.
 */
import { createHmac, randomBytes, createHash } from 'node:crypto';
import { randomUUID } from 'node:crypto';
import { exec, q, q1 } from '../../db/client';
import { canonicalStringify } from './canonical';

export type ApprovalSource = 'agent' | 'playbook' | 'shield';
export type ActionTier = 'contain' | 'block';
export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'consumed' | 'expired';

/** Default approval TTL when callers omit expiresAt (15 minutes). */
export const SEAL_DEFAULT_TTL_MS = 15 * 60 * 1000;

function sealSecret(): string {
  const s = process.env.SEAL_HMAC_SECRET || process.env.JWT_SECRET;
  if (!s) throw new Error('SEAL_HMAC_SECRET (or JWT_SECRET) is required for approvals');
  return s;
}

export function hashArgs(args: unknown): string {
  return createHash('sha256').update(canonicalStringify(args ?? {})).digest('hex');
}

export function mintTokenHmac(parts: {
  tenantId: string;
  sourceType: ApprovalSource;
  sourceId: string;
  argsHash: string;
  nonce: string;
  expiresAt: string;
}): string {
  const payload = `${parts.tenantId}|${parts.sourceType}|${parts.sourceId}|${parts.argsHash}|${parts.nonce}|${parts.expiresAt}`;
  return createHmac('sha256', sealSecret()).update(payload).digest('hex');
}

export interface ApprovalRequest {
  id: string;
  tenantId: string;
  sourceType: ApprovalSource;
  sourceId: string;
  argsHash: string;
  tokenHmac: string;
  nonce: string;
  provenance: Record<string, unknown>;
  actionTier: ActionTier;
  reauthRequired: boolean;
  requestedBy: string;
  approvedBy: string | null;
  secondApprovedBy: string | null;
  secondDecidedAt: string | null;
  status: ApprovalStatus;
  createdAt: string;
  decidedAt: string | null;
  expiresAt: string | null;
}

export function twoPersonRequired(actionTier: ActionTier): boolean {
  const raw = process.env.SEAL_TWO_PERSON_TIERS ?? 'block';
  return raw
    .split(',')
    .map((s) => s.trim())
    .includes(actionTier);
}

export function isApprovalAuthorizedForExecution(approval: ApprovalRequest): boolean {
  if (approval.status !== 'approved') return false;
  if (!twoPersonRequired(approval.actionTier)) return true;
  return Boolean(approval.secondApprovedBy);
}

function expiresFromProvenance(p: Record<string, unknown>): string | null {
  const v = p.expiresAt ?? p.expires_at;
  return typeof v === 'string' && v ? v : null;
}

function rowOf(r: Record<string, unknown>): ApprovalRequest {
  const provenance = (r.provenance as Record<string, unknown>) ?? {};
  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    sourceType: r.source_type as ApprovalSource,
    sourceId: String(r.source_id),
    argsHash: String(r.args_hash),
    tokenHmac: String(r.token_hmac),
    nonce: String(r.nonce),
    provenance,
    actionTier: r.action_tier as ActionTier,
    reauthRequired: Boolean(r.reauth_required),
    requestedBy: String(r.requested_by),
    approvedBy: r.approved_by == null ? null : String(r.approved_by),
    secondApprovedBy: r.second_approved_by == null ? null : String(r.second_approved_by),
    secondDecidedAt: r.second_decided_at == null ? null : String(r.second_decided_at),
    status: r.status as ApprovalStatus,
    createdAt: String(r.created_at),
    decidedAt: r.decided_at == null ? null : String(r.decided_at),
    expiresAt:
      (typeof r.expires_at === 'string' && r.expires_at) || expiresFromProvenance(provenance),
  };
}

export async function createApproval(input: {
  tenantId: string;
  sourceType: ApprovalSource;
  sourceId: string;
  args: unknown;
  actionTier: ActionTier;
  requestedBy: string;
  provenance?: Record<string, unknown>;
  reauthRequired?: boolean;
  /** ISO expiry; defaults to now + SEAL_DEFAULT_TTL_MS. */
  expiresAt?: string;
}): Promise<ApprovalRequest> {
  const id = randomUUID();
  const now = new Date();
  const nowIso = now.toISOString();
  const expiresAt = input.expiresAt ?? new Date(now.getTime() + SEAL_DEFAULT_TTL_MS).toISOString();
  const nonce = randomBytes(16).toString('hex');
  const argsHash = hashArgs(input.args);
  const tokenHmac = mintTokenHmac({
    tenantId: input.tenantId,
    sourceType: input.sourceType,
    sourceId: input.sourceId,
    argsHash,
    nonce,
    expiresAt,
  });
  const provenance = {
    ...(input.provenance ?? {}),
    expiresAt,
    args: input.args ?? {},
  };
  await exec(
    `INSERT INTO approval_requests
       (id, tenant_id, source_type, source_id, args_hash, token_hmac, nonce, provenance,
        action_tier, reauth_required, requested_by, approved_by, status, created_at, decided_at, expires_at)
     VALUES
       ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,NULL,'pending',$12,NULL,$13)`,
    [
      id,
      input.tenantId,
      input.sourceType,
      input.sourceId,
      argsHash,
      tokenHmac,
      nonce,
      JSON.stringify(provenance),
      input.actionTier,
      input.reauthRequired ?? false,
      input.requestedBy,
      nowIso,
      expiresAt,
    ],
  );
  const saved = await getApproval(input.tenantId, id);
  if (!saved) throw new Error('approval_requests insert did not round-trip');
  return saved;
}

export async function getApproval(tenantId: string, id: string): Promise<ApprovalRequest | null> {
  const row = await q1<Record<string, unknown>>(
    `SELECT * FROM approval_requests WHERE tenant_id = $1 AND id = $2`,
    [tenantId, id],
  );
  return row ? rowOf(row) : null;
}

export async function listApprovals(tenantId: string, status?: ApprovalStatus): Promise<ApprovalRequest[]> {
  const rows = status
    ? await q<Record<string, unknown>>(
        `SELECT * FROM approval_requests WHERE tenant_id = $1 AND status = $2 ORDER BY created_at DESC LIMIT 100`,
        [tenantId, status],
      )
    : await q<Record<string, unknown>>(
        `SELECT * FROM approval_requests WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 100`,
        [tenantId],
      );
  return rows.map(rowOf);
}

export async function decideApproval(input: {
  tenantId: string;
  id: string;
  decidedBy: string;
  decision: 'approved' | 'rejected';
  /** Flat users.role for scoped RBAC fallback. */
  deciderRole?: string;
}): Promise<ApprovalRequest> {
  const current = await getApproval(input.tenantId, input.id);
  if (!current) throw Object.assign(new Error('Approval not found'), { status: 404, code: 'not_found' });
  if (current.status !== 'pending') {
    throw Object.assign(new Error(`Approval is ${current.status}`), { status: 409, code: 'not_pending' });
  }
  if (input.decidedBy === current.requestedBy) {
    throw Object.assign(new Error('Requester cannot approve their own request'), {
      status: 403,
      code: 'self_approval',
    });
  }
  if (input.decision === 'approved' && input.deciderRole) {
    const { canApproveSealTier } = await import('../enterprise/scopedRbac');
    const allowed = await canApproveSealTier({
      tenantId: input.tenantId,
      userId: input.decidedBy,
      flatRole: input.deciderRole,
      actionTier: current.actionTier,
    });
    if (!allowed) {
      throw Object.assign(new Error('Missing scoped permission for this approval tier'), {
        status: 403,
        code: 'rbac_scope',
      });
    }
  }
  if (current.expiresAt && Date.parse(current.expiresAt) <= Date.now()) {
    await exec(
      `UPDATE approval_requests SET status = 'expired', decided_at = $3
        WHERE tenant_id = $1 AND id = $2 AND status = 'pending'`,
      [input.tenantId, input.id, new Date().toISOString()],
    );
    throw Object.assign(new Error('Approval has expired'), { status: 410, code: 'expired' });
  }
  const now = new Date().toISOString();
  const updated = await exec(
    `UPDATE approval_requests
        SET status = $3, approved_by = $4, decided_at = $5
      WHERE tenant_id = $1 AND id = $2 AND status = 'pending'`,
    [input.tenantId, input.id, input.decision, input.decidedBy, now],
  );
  // Phase 5 edge: two approvers same moment — loser must see a conflict, not a silent drop.
  if (updated === 0) {
    throw Object.assign(new Error('Approval already decided'), {
      status: 409,
      code: 'concurrent_decide',
    });
  }
  const saved = await getApproval(input.tenantId, input.id);
  if (!saved) throw new Error('approval decide did not round-trip');
  return saved;
}

/** Second approver for block / irreversible tiers (two-person rule). */
export async function decideSecondApproval(input: {
  tenantId: string;
  id: string;
  decidedBy: string;
}): Promise<ApprovalRequest> {
  const current = await getApproval(input.tenantId, input.id);
  if (!current) throw Object.assign(new Error('Approval not found'), { status: 404, code: 'not_found' });
  if (current.status !== 'approved') {
    throw Object.assign(new Error(`Approval is ${current.status}`), { status: 409, code: 'not_approved' });
  }
  if (!twoPersonRequired(current.actionTier)) {
    throw Object.assign(new Error('Two-person approval not required for this tier'), {
      status: 400,
      code: 'two_person_not_required',
    });
  }
  if (input.decidedBy === current.requestedBy || input.decidedBy === current.approvedBy) {
    throw Object.assign(new Error('Second approver must be distinct from requester and first approver'), {
      status: 403,
      code: 'two_person',
    });
  }
  if (current.secondApprovedBy) {
    throw Object.assign(new Error('Second approval already recorded'), { status: 409, code: 'already_second' });
  }
  const now = new Date().toISOString();
  const updated = await exec(
    `UPDATE approval_requests SET second_approved_by = $3, second_decided_at = $4
      WHERE tenant_id = $1 AND id = $2 AND status = 'approved' AND second_approved_by IS NULL`,
    [input.tenantId, input.id, input.decidedBy, now],
  );
  // Phase 5 edge: two second-approvers same moment — loser must see conflict, not silent overwrite.
  if (updated === 0) {
    throw Object.assign(new Error('Second approval already recorded'), {
      status: 409,
      code: 'concurrent_second',
    });
  }
  const saved = await getApproval(input.tenantId, input.id);
  if (!saved?.secondApprovedBy) throw new Error('second approval did not round-trip');
  return saved;
}

/**
 * Consume inside the current transaction (gate path). Returns status without throwing on refusal.
 */
async function reauthSatisfied(tenantId: string, sid: string | undefined, reauthRequired: boolean): Promise<boolean> {
  if (!reauthRequired) return true;
  if (!sid) return false;
  const { sessionReauthIsFresh } = await import('../enterprise/sessionPolicy');
  return sessionReauthIsFresh(tenantId, sid);
}

export async function consumeApprovalTransactional(input: {
  tenantId: string;
  id: string;
  tokenHmac: string;
  args: unknown;
  sessionSid?: string;
}): Promise<'consumed' | 'refused'> {
  const current = await getApproval(input.tenantId, input.id);
  if (!current || current.status !== 'approved') return 'refused';
  if (!isApprovalAuthorizedForExecution(current)) return 'refused';
  if (!(await reauthSatisfied(input.tenantId, input.sessionSid, current.reauthRequired))) return 'refused';
  if (current.tokenHmac !== input.tokenHmac) return 'refused';
  if (current.argsHash !== hashArgs(input.args)) return 'refused';
  if (current.expiresAt && Date.parse(current.expiresAt) <= Date.now()) {
    await exec(
      `UPDATE approval_requests SET status = 'expired'
        WHERE tenant_id = $1 AND id = $2 AND status = 'approved'`,
      [input.tenantId, input.id],
    );
    return 'refused';
  }
  const now = new Date().toISOString();
  const updated = await exec(
    `UPDATE approval_requests SET status = 'consumed', decided_at = COALESCE(decided_at, $3)
      WHERE tenant_id = $1 AND id = $2 AND status = 'approved'`,
    [input.tenantId, input.id, now],
  );
  return updated > 0 ? 'consumed' : 'refused';
}

/** Consume an approved token once; returns false when already used, expired, or wrong hash. */
export async function consumeApproval(input: {
  tenantId: string;
  id: string;
  tokenHmac: string;
  args: unknown;
  sessionSid?: string;
}): Promise<boolean> {
  const current = await getApproval(input.tenantId, input.id);
  if (!current || current.status !== 'approved') return false;
  if (!isApprovalAuthorizedForExecution(current)) return false;
  if (!(await reauthSatisfied(input.tenantId, input.sessionSid, current.reauthRequired))) return false;
  if (current.tokenHmac !== input.tokenHmac) return false;
  if (current.argsHash !== hashArgs(input.args)) return false;
  if (current.expiresAt && Date.parse(current.expiresAt) <= Date.now()) {
    await exec(
      `UPDATE approval_requests SET status = 'expired'
        WHERE tenant_id = $1 AND id = $2 AND status = 'approved'`,
      [input.tenantId, input.id],
    );
    return false;
  }
  const now = new Date().toISOString();
  const updated = await exec(
    `UPDATE approval_requests SET status = 'consumed', decided_at = COALESCE(decided_at, $3)
      WHERE tenant_id = $1 AND id = $2 AND status = 'approved'`,
    [input.tenantId, input.id, now],
  );
  return updated > 0;
}
