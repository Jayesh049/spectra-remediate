/**
 * Fix attempt state machine (Phase 2 Slice D, WP-2.6 / WP-2.7).
 *
 * Live 0028 states: queued → preparing → verifying →
 *   {verified | builds_but_unverified | rejected_guards | failed} → applied | abandoned
 * Max 3 attempts per finding; one active (queued|preparing|verifying) at a time.
 * Never opens a PR / sets applied unless state is verified.
 */
import { randomUUID } from 'node:crypto';
import { nanoid } from 'nanoid';
import { exec, q, q1 } from '../../db/client';

export const FIX_ATTEMPT_STATES = [
  'queued',
  'preparing',
  'verifying',
  'verified',
  'builds_but_unverified',
  'rejected_guards',
  'failed',
  'applied',
  'abandoned',
] as const;

export type FixAttemptState = (typeof FIX_ATTEMPT_STATES)[number];

const ACTIVE_STATES: readonly FixAttemptState[] = ['queued', 'preparing', 'verifying'];

/** Legal worker-driven transitions (simplified 0028 machine). */
const TRANSITIONS: Record<FixAttemptState, readonly FixAttemptState[]> = {
  queued: ['preparing', 'abandoned', 'rejected_guards', 'failed'],
  preparing: ['verifying', 'failed', 'rejected_guards', 'abandoned'],
  verifying: ['verified', 'builds_but_unverified', 'failed', 'rejected_guards', 'abandoned'],
  verified: ['applied', 'abandoned'],
  builds_but_unverified: ['abandoned'],
  rejected_guards: ['abandoned'],
  failed: ['abandoned'],
  applied: [],
  abandoned: [],
};

export class FixAttemptError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'FixAttemptError';
    this.status = status;
    this.code = code;
  }
}

export interface FixAttempt {
  id: string;
  tenantId: string;
  projectId: string;
  findingId: string;
  attemptNo: number;
  state: FixAttemptState;
  checks: Record<string, unknown>;
  classification: string | null;
  prUrl: string | null;
  idempotencyKey: string;
  createdAt: string;
  updatedAt: string;
}

function rowOf(r: Record<string, unknown>): FixAttempt {
  const checks = r.checks;
  return {
    id: String(r.id),
    tenantId: String(r.tenant_id),
    projectId: String(r.project_id),
    findingId: String(r.finding_id),
    attemptNo: Number(r.attempt_no),
    state: r.state as FixAttemptState,
    checks:
      checks && typeof checks === 'object' && !Array.isArray(checks)
        ? (checks as Record<string, unknown>)
        : {},
    classification: r.classification == null ? null : String(r.classification),
    prUrl: r.pr_url == null ? null : String(r.pr_url),
    idempotencyKey: String(r.idempotency_key),
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  };
}

export function canTransition(from: FixAttemptState, to: FixAttemptState): boolean {
  return TRANSITIONS[from].includes(to);
}

export function assertTransition(from: FixAttemptState, to: FixAttemptState): void {
  if (from === to) return;
  if (!canTransition(from, to)) {
    throw new FixAttemptError(409, 'illegal_transition', `Cannot move fix_attempt from ${from} to ${to}`);
  }
}

/** applied / pr_url are only legal from verified. */
export function assertCanApply(state: FixAttemptState): void {
  if (state !== 'verified') {
    throw new FixAttemptError(
      409,
      'not_verified',
      `Cannot set applied/PR from state ${state}; only verified fixes may be applied`,
    );
  }
}

export async function getFixAttempt(tenantId: string, id: string): Promise<FixAttempt | null> {
  const row = await q1<Record<string, unknown>>(
    `SELECT * FROM fix_attempt WHERE tenant_id = $1 AND id = $2`,
    [tenantId, id],
  );
  return row ? rowOf(row) : null;
}

export async function listFixAttempts(tenantId: string, findingId: string): Promise<FixAttempt[]> {
  const rows = await q<Record<string, unknown>>(
    `SELECT * FROM fix_attempt
      WHERE tenant_id = $1 AND finding_id = $2
      ORDER BY attempt_no ASC`,
    [tenantId, findingId],
  );
  return rows.map(rowOf);
}

export async function transitionFixAttempt(input: {
  tenantId: string;
  id: string;
  to: FixAttemptState;
  checks?: Record<string, unknown>;
  classification?: string | null;
  prUrl?: string | null;
}): Promise<FixAttempt> {
  const current = await getFixAttempt(input.tenantId, input.id);
  if (!current) throw new FixAttemptError(404, 'not_found', 'fix_attempt not found');

  assertTransition(current.state, input.to);

  if (input.to === 'applied') assertCanApply(current.state);
  if (input.prUrl) {
    // PR attachment only from verified → applied (or already verified).
    if (current.state !== 'verified' && input.to !== 'applied') {
      throw new FixAttemptError(409, 'not_verified', 'pr_url may only be set on verified → applied');
    }
  }

  const now = new Date().toISOString();
  const checks = input.checks ? { ...current.checks, ...input.checks } : current.checks;
  const classification =
    input.classification !== undefined ? input.classification : current.classification;
  const prUrl = input.prUrl !== undefined ? input.prUrl : current.prUrl;

  await exec(
    `UPDATE fix_attempt
        SET state = $1,
            checks = $2::jsonb,
            classification = $3,
            pr_url = $4,
            updated_at = $5
      WHERE tenant_id = $6 AND id = $7`,
    [input.to, JSON.stringify(checks), classification, prUrl, now, input.tenantId, input.id],
  );

  const updated = await getFixAttempt(input.tenantId, input.id);
  if (!updated) throw new FixAttemptError(500, 'update_lost', 'fix_attempt disappeared after update');
  return updated;
}

/**
 * Mark applied only when currently verified. Refuses broken / unverified attempts.
 */
export async function markApplied(input: {
  tenantId: string;
  id: string;
  prUrl: string;
}): Promise<FixAttempt> {
  const current = await getFixAttempt(input.tenantId, input.id);
  if (!current) throw new FixAttemptError(404, 'not_found', 'fix_attempt not found');
  assertCanApply(current.state);
  return transitionFixAttempt({
    tenantId: input.tenantId,
    id: input.id,
    to: 'applied',
    prUrl: input.prUrl,
    classification: current.classification ?? 'verified',
  });
}

export async function enqueueFixAttempt(input: {
  tenantId: string;
  projectId: string;
  findingId: string;
  idempotencyKey?: string;
}): Promise<{ attempt: FixAttempt; jobId: string; replayed: boolean }> {
  const idempotencyKey = input.idempotencyKey?.trim() || `fix:${input.findingId}:${randomUUID()}`;

  const existingByKey = await q1<Record<string, unknown>>(
    `SELECT * FROM fix_attempt WHERE tenant_id = $1 AND idempotency_key = $2`,
    [input.tenantId, idempotencyKey],
  );
  if (existingByKey) {
    return { attempt: rowOf(existingByKey), jobId: '', replayed: true };
  }

  const active = await q1<{ id: string }>(
    `SELECT id FROM fix_attempt
      WHERE tenant_id = $1 AND finding_id = $2
        AND state = ANY($3::text[])
      LIMIT 1`,
    [input.tenantId, input.findingId, [...ACTIVE_STATES]],
  );
  if (active) {
    throw new FixAttemptError(
      409,
      'active_attempt',
      'An active fix attempt already exists for this finding',
    );
  }

  const maxRow = await q1<{ max: number | null }>(
    `SELECT MAX(attempt_no)::int AS max FROM fix_attempt
      WHERE tenant_id = $1 AND finding_id = $2`,
    [input.tenantId, input.findingId],
  );
  const nextNo = (maxRow?.max ?? 0) + 1;
  if (nextNo > 3) {
    throw new FixAttemptError(409, 'max_attempts', 'Maximum of 3 fix attempts per finding');
  }

  const now = new Date().toISOString();
  const id = randomUUID();
  await exec(
    `INSERT INTO fix_attempt
       (id, tenant_id, project_id, finding_id, attempt_no, state, checks, classification, pr_url, idempotency_key, created_at, updated_at)
     VALUES
       ($1, $2, $3, $4, $5, 'queued', '{}'::jsonb, NULL, NULL, $6, $7, $7)`,
    [id, input.tenantId, input.projectId, input.findingId, nextNo, idempotencyKey, now],
  );

  const jobId = nanoid();
  const payload = JSON.stringify({
    fixAttemptId: id,
    projectId: input.projectId,
    findingId: input.findingId,
  });
  await exec(
    `INSERT INTO jobs (id, tenant_id, type, payload_json, status, created_at, updated_at)
     VALUES ($1, $2, 'fix_attempt', $3, 'queued', $4, $4)`,
    [jobId, input.tenantId, payload, now],
  );

  const attempt = await getFixAttempt(input.tenantId, id);
  if (!attempt) throw new FixAttemptError(500, 'insert_lost', 'fix_attempt insert did not round-trip');
  return { attempt, jobId, replayed: false };
}
