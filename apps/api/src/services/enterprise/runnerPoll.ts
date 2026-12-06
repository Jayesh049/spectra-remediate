/**
 * Hybrid runner poll contract stub (Phase 7 WP-7.7). Real Ed25519 job JWT + cosign lands outside Bar B.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { exec, q1, withoutTenant } from '../../db/client';

export const HYBRID_RUNNER_CONTRACT = 'spectra-hybrid-v1' as const;

export type RunnerPollEnvelope = {
  contractVersion: typeof HYBRID_RUNNER_CONTRACT;
  /** Eng stub queue — always empty until real Ed25519 job JWT lands (out of Bar B). */
  queueStatus: 'stub_empty';
  jobs: Array<{
    id: string;
    kind: 'scan.upload';
    findingsOnly: true;
    expiresAt: string;
  }>;
  upload: {
    kind: 'findings-only';
    method: 'POST';
    path: '/runners/v1/findings';
    note: string;
  };
  honesty: {
    findingsOnly: true;
    executionRefused: true;
    note: string;
  };
};

export async function touchRunnerLastSeen(tenantId: string, runnerId: string): Promise<void> {
  const now = new Date().toISOString();
  await exec(
    `UPDATE runners SET last_seen_at = $3 WHERE tenant_id = $1 AND id = $2`,
    [tenantId, runnerId, now],
  );
}

/** Empty job queue stub — contract shape is stable for runner agents. */
export function buildPollEnvelope(): RunnerPollEnvelope {
  return {
    contractVersion: HYBRID_RUNNER_CONTRACT,
    queueStatus: 'stub_empty',
    jobs: [],
    upload: {
      kind: 'findings-only',
      method: 'POST',
      path: '/runners/v1/findings',
      note: 'Stub: accept normalized findings JSON; execution stays in-tenant via registered public_key.',
    },
    honesty: {
      findingsOnly: true,
      executionRefused: true,
      note: 'Empty queue is intentional eng stub — not a live hybrid dispatch. Phase 7 Built via scorecard; partner soak / Ed25519 job JWT remain follow-up evidence recommended.',
    },
  };
}

export async function mintRunnerPollToken(input: {
  tenantId: string;
  runnerId: string;
  rawToken: string;
  ttlHours?: number;
}): Promise<{ id: string; expiresAt: string }> {
  const id = randomUUID();
  const now = new Date();
  const nowIso = now.toISOString();
  const expiresAt = new Date(now.getTime() + (input.ttlHours ?? 24) * 3_600_000).toISOString();
  const tokenHash = createHash('sha256').update(input.rawToken).digest('hex');
  await exec(
    `INSERT INTO runner_tokens (id, tenant_id, runner_id, token_hash, token_hmac, expires_at, revoked_at, created_at)
     VALUES ($1,$2,$3,$4,$4,$5,NULL,$6)`,
    [id, input.tenantId, input.runnerId, tokenHash, expiresAt, nowIso],
  );
  return { id, expiresAt };
}

export async function resolveRunnerFromBearer(bearer: string): Promise<{
  tenantId: string;
  runnerId: string;
  tokenId: string;
} | null> {
  if (!bearer) return null;
  const tokenHash = createHash('sha256').update(bearer).digest('hex');
  const row = await withoutTenant(null, () =>
    q1<{ id: string; tenant_id: string; runner_id: string }>(
      `SELECT id, tenant_id, runner_id FROM lookup_runner_token($1)`,
      [tokenHash],
    ),
  );
  if (!row) return null;
  return { tenantId: row.tenant_id, runnerId: row.runner_id, tokenId: row.id };
}

export function generateRunnerBearer(): string {
  return `run_${randomBytes(24).toString('hex')}`;
}

/** T-P7-RUN-04 — revoke poll bearer. */
export async function revokeRunnerToken(tenantId: string, tokenId: string): Promise<boolean> {
  const now = new Date().toISOString();
  const changed = await exec(
    `UPDATE runner_tokens SET revoked_at = $3
       WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL`,
    [tenantId, tokenId, now],
  );
  return changed > 0;
}

/**
 * T-P7-RUN-02 — findings-only contract: refuse execution / shell payloads.
 * Runners may upload normalized findings JSON only.
 */
export function assertFindingsOnlyPayload(body: unknown): { ok: true } | { ok: false; code: string } {
  if (body == null || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, code: 'findings_shape' };
  }
  const o = body as Record<string, unknown>;
  const forbidden = ['command', 'shell', 'exec', 'script', 'dockerfile', 'apply', 'act'];
  for (const key of forbidden) {
    if (key in o) return { ok: false, code: 'execution_refused' };
  }
  if (!('findings' in o) && !('imageDigest' in o)) {
    return { ok: false, code: 'findings_required' };
  }
  if ('findings' in o && !Array.isArray(o.findings)) {
    return { ok: false, code: 'findings_shape' };
  }
  return { ok: true };
}