/**
 * Ownership + SLA (Phase 2 Slice D / WP-2.8).
 */
import { randomUUID } from 'node:crypto';
import { exec, q, q1 } from '../../db/client';
import { ownersForPath, parseCodeOwners } from './codeowners';

export async function assignOwnership(input: {
  tenantId: string;
  findingId: string;
  ownerHandle: string;
  source: 'codeowners' | 'committer_fallback' | 'manual';
}) {
  const id = randomUUID();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO finding_ownership (id, tenant_id, finding_id, owner_handle, source, created_at)
     VALUES ($1,$2,$3,$4,$5,$6)
     ON CONFLICT (tenant_id, finding_id) DO UPDATE
       SET owner_handle = EXCLUDED.owner_handle, source = EXCLUDED.source, created_at = EXCLUDED.created_at`,
    [id, input.tenantId, input.findingId, input.ownerHandle, input.source, now],
  );
  return { findingId: input.findingId, ownerHandle: input.ownerHandle, source: input.source };
}

export async function getOwnership(tenantId: string, findingId: string) {
  return q1(
    `SELECT * FROM finding_ownership WHERE tenant_id = $1 AND finding_id = $2`,
    [tenantId, findingId],
  );
}

export async function ownershipFromCodeOwners(input: {
  tenantId: string;
  findingId: string;
  filePath: string;
  codeownersText: string;
}) {
  const rules = parseCodeOwners(input.codeownersText);
  const owners = ownersForPath(rules, input.filePath);
  if (!owners.length) return null;
  return assignOwnership({
    tenantId: input.tenantId,
    findingId: input.findingId,
    ownerHandle: owners[0],
    source: 'codeowners',
  });
}

export async function getSlaPolicy(tenantId: string) {
  return q1(`SELECT * FROM sla_policy WHERE tenant_id = $1`, [tenantId]);
}

export async function upsertSlaPolicy(input: {
  tenantId: string;
  actDays?: number;
  attendDays?: number;
  trackStarDays?: number | null;
  trackDays?: number | null;
}) {
  const existing = await getSlaPolicy(input.tenantId);
  const now = new Date().toISOString();
  if (existing) {
    // Track* / Track accept explicit null (disable bucket). Act/attend keep COALESCE so partial PUTs stay safe.
    await exec(
      `UPDATE sla_policy
          SET act_days = COALESCE($2, act_days),
              attend_days = COALESCE($3, attend_days),
              track_star_days = $4,
              track_days = $5,
              updated_at = $6
        WHERE tenant_id = $1`,
      [
        input.tenantId,
        input.actDays ?? null,
        input.attendDays ?? null,
        input.trackStarDays === undefined ? (existing as { track_star_days?: number | null }).track_star_days ?? null : input.trackStarDays,
        input.trackDays === undefined ? (existing as { track_days?: number | null }).track_days ?? null : input.trackDays,
        now,
      ],
    );
  } else {
    await exec(
      `INSERT INTO sla_policy (id, tenant_id, act_days, attend_days, track_star_days, track_days, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [
        randomUUID(),
        input.tenantId,
        input.actDays ?? 7,
        input.attendDays ?? 30,
        input.trackStarDays ?? null,
        input.trackDays ?? null,
        now,
      ],
    );
  }
  return getSlaPolicy(input.tenantId);
}

export async function listOwnership(tenantId: string) {
  return q(
    `SELECT * FROM finding_ownership WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 200`,
    [tenantId],
  );
}
