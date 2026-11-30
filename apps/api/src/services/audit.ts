/**
 * The audit trail (Phase 0, WP-0.7).
 *
 * Entries are append-only and chained: each one carries the hash of the entry before it, computed by
 * the database on insert. Changing or deleting an entry breaks the chain, and `verifyAudit` says
 * which entry broke. The application role may read and append, never update or delete.
 */
import { exec, q, currentTenantId } from '../db/pg';

export type AuditActorType = 'user' | 'system' | 'agent' | 'integration';

export interface AuditInput {
  tenantId?: string;
  actorUserId?: string | null;
  actorType?: AuditActorType;
  action: string;
  resourceType?: string | null;
  resourceId?: string | null;
  metadata?: Record<string, unknown>;
}

export interface AuditEntry {
  id: string;
  tenantId: string;
  actorType: AuditActorType;
  actorUserId: string | null;
  action: string;
  resourceType: string | null;
  resourceId: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export async function writeAudit(input: AuditInput): Promise<void> {
  const tenantId = input.tenantId ?? currentTenantId();
  if (!tenantId) throw new Error('writeAudit needs a tenant in scope');
  const actorType: AuditActorType = input.actorType ?? (input.actorUserId ? 'user' : 'system');
  await exec(
    `INSERT INTO audit_log (tenant_id, actor_type, actor_id, action, target_type, target_id, details)
     VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`,
    [
      tenantId,
      actorType,
      input.actorUserId ?? 'system',
      input.action,
      input.resourceType ?? null,
      input.resourceId ?? null,
      JSON.stringify(input.metadata ?? {}),
    ]
  );
}

export async function listAudit(tenantId: string, limit = 100): Promise<AuditEntry[]> {
  const rows = await q<{
    id: string;
    tenant_id: string;
    actor_type: AuditActorType;
    actor_id: string;
    action: string;
    target_type: string | null;
    target_id: string | null;
    details: Record<string, unknown>;
    occurred_at: Date;
  }>(
    `SELECT id, tenant_id, actor_type, actor_id, action, target_type, target_id, details, occurred_at
       FROM audit_log
      WHERE tenant_id = $1
      ORDER BY id DESC
      LIMIT $2`,
    [tenantId, limit]
  );

  return rows.map((row) => ({
    id: String(row.id),
    tenantId: row.tenant_id,
    actorType: row.actor_type,
    actorUserId: row.actor_id === 'system' ? null : row.actor_id,
    action: row.action,
    resourceType: row.target_type,
    resourceId: row.target_id,
    metadata: row.details ?? {},
    createdAt: new Date(row.occurred_at).toISOString(),
  }));
}

export interface AuditExportEntry extends AuditEntry {
  occurredAtUs: string;
  prevHash: string | null;
  rowHash: string;
}

export async function listAuditExport(
  tenantId: string,
  options: { afterId?: string; limit?: number } = {}
): Promise<AuditExportEntry[]> {
  const limit = Math.min(Math.max(1, options.limit ?? 1000), 5000);
  const afterId = options.afterId && /^\d+$/.test(options.afterId) ? options.afterId : null;
  const rows = await q<{
    id: string;
    tenant_id: string;
    actor_type: AuditActorType;
    actor_id: string;
    action: string;
    target_type: string | null;
    target_id: string | null;
    details: Record<string, unknown>;
    occurred_at: Date;
    occurred_at_us: string;
    prev_hash: string | null;
    row_hash: string;
  }>(
    `SELECT id, tenant_id, actor_type, actor_id, action, target_type, target_id, details, occurred_at,
            to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_at_us,
            encode(prev_hash, 'hex') AS prev_hash,
            encode(row_hash, 'hex') AS row_hash
       FROM audit_log
      WHERE tenant_id = $1
        AND ($2::bigint IS NULL OR id > $2::bigint)
      ORDER BY id ASC
      LIMIT $3`,
    [tenantId, afterId, limit]
  );

  return rows.map((row) => ({
    id: String(row.id),
    tenantId: row.tenant_id,
    actorType: row.actor_type,
    actorUserId: row.actor_id === 'system' ? null : row.actor_id,
    action: row.action,
    resourceType: row.target_type,
    resourceId: row.target_id,
    metadata: row.details ?? {},
    createdAt: new Date(row.occurred_at).toISOString(),
    occurredAtUs: row.occurred_at_us,
    prevHash: row.prev_hash ?? null,
    rowHash: row.row_hash,
  }));
}

/** Empty problems means the chain is intact for this tenant. */
export async function verifyAudit(tenantId: string): Promise<{ ok: boolean; problems: Array<{ id: string; reason: string }> }> {
  const rows = await q<{ bad_id: string; reason: string }>('SELECT bad_id, reason FROM audit_verify($1)', [tenantId]);
  return {
    ok: rows.length === 0,
    problems: rows.map((row) => ({ id: String(row.bad_id), reason: row.reason })),
  };
}
