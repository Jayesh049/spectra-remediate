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
  // audit_verify follows the chain in id order, and the insert trigger links each entry to the newest
  // one under the tenant's chain lock. But the id is drawn when the INSERT starts, before the trigger
  // takes that lock, so two writers could draw ids in one order and link in the other, and an intact
  // chain would read as broken. Taking the same lock first means every id is drawn while it is held,
  // so the id order and the link order are one (1 Dec 2026). The trigger takes it again; that is free.
  await exec(`SELECT pg_advisory_xact_lock(hashtextextended('audit:' || $1::text, 0))`, [tenantId]);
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

export interface AuditSearch {
  /** Matched, case-insensitively, against the action, the resource and the details. */
  q?: string;
  action?: string;
  resourceType?: string;
  /** A user id, or 'system' for entries no person made. */
  actor?: string;
  /** ISO dates or timestamps; `to` is inclusive of the whole day when it is a date. */
  from?: string;
  to?: string;
  sort?: 'asc' | 'desc';
  limit?: number;
  offset?: number;
}

export interface AuditPage {
  events: AuditEntry[];
  total: number;
  facets: { actions: string[]; resourceTypes: string[] };
}

const DAY = /^\d{4}-\d{2}-\d{2}$/;

export async function searchAudit(tenantId: string, search: AuditSearch = {}): Promise<AuditPage> {
  const params: unknown[] = [tenantId];
  const where: string[] = ['tenant_id = $1'];
  const add = (fragment: string, value: unknown) => {
    params.push(value);
    where.push(fragment.split('$?').join(`$${params.length}`));
  };
  const text = search.q?.trim();
  if (text) {
    const like = `%${text.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
    add(`(action ILIKE $? OR coalesce(target_type, '') ILIKE $? OR coalesce(target_id, '') ILIKE $? OR details::text ILIKE $?)`, like);
  }
  if (search.action) add('action = $?', search.action);
  if (search.resourceType) add('target_type = $?', search.resourceType);
  if (search.actor) add('actor_id = $?', search.actor);
  if (search.from) add('occurred_at >= $?::timestamptz', search.from);
  if (search.to) {
    if (DAY.test(search.to)) add(`occurred_at < ($?::date + 1)`, search.to);
    else add('occurred_at <= $?::timestamptz', search.to);
  }
  const filter = where.join(' AND ');
  const limit = Math.min(Math.max(1, Math.floor(search.limit ?? 100)), 500);
  const offset = Math.max(0, Math.floor(search.offset ?? 0));
  const order = search.sort === 'asc' ? 'ASC' : 'DESC';

  // One after another: inside a request these share the tenant transaction's single connection.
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
       FROM audit_log WHERE ${filter}
      ORDER BY id ${order}
      LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
    [...params, limit, offset]
  );
  const count = await q<{ n: string }>(`SELECT count(*)::text AS n FROM audit_log WHERE ${filter}`, params);
  const actions = await q<{ action: string }>(`SELECT DISTINCT action FROM audit_log WHERE tenant_id = $1 ORDER BY action`, [tenantId]);
  const types = await q<{ target_type: string }>(
    `SELECT DISTINCT target_type FROM audit_log WHERE tenant_id = $1 AND target_type IS NOT NULL ORDER BY target_type`,
    [tenantId]
  );

  return {
    events: rows.map((row) => ({
      id: String(row.id),
      tenantId: row.tenant_id,
      actorType: row.actor_type,
      actorUserId: row.actor_id === 'system' ? null : row.actor_id,
      action: row.action,
      resourceType: row.target_type,
      resourceId: row.target_id,
      metadata: row.details ?? {},
      createdAt: new Date(row.occurred_at).toISOString(),
    })),
    total: Number(count[0]?.n ?? 0),
    facets: { actions: actions.map((a) => a.action), resourceTypes: types.map((t) => t.target_type) },
  };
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

/** Last `row_hash` in id order — the tip an external anchor should record. */
export async function latestAuditTipHash(tenantId: string): Promise<string | null> {
  const rows = await q<{ row_hash: string }>(
    `SELECT encode(row_hash, 'hex') AS row_hash
       FROM audit_log
      WHERE tenant_id = $1
      ORDER BY id DESC
      LIMIT 1`,
    [tenantId]
  );
  return rows[0]?.row_hash?.toLowerCase() ?? null;
}

/**
 * The hash chain alone cannot spot deletion of the newest entry; compare the live tip to a hash
 * previously written outside application reach (WORM object, ops ledger, etc.).
 */
export function refuseAnchoredTipMismatch(
  anchoredTipHash: string,
  currentTipHash: string | null
): { ok: true } | { ok: false; reason: 'invalid anchor' | 'tail deleted' } {
  const anchor = anchoredTipHash.trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(anchor)) return { ok: false, reason: 'invalid anchor' };
  if (!currentTipHash || currentTipHash.trim().toLowerCase() !== anchor) {
    return { ok: false, reason: 'tail deleted' };
  }
  return { ok: true };
}

/** Chain verify plus optional anchored tip (closes the "newest row deleted" gap). */
export async function verifyAuditWithAnchor(
  tenantId: string,
  anchoredTipHash: string
): Promise<{
  ok: boolean;
  problems: Array<{ id: string; reason: string }>;
  anchorOk: boolean;
  anchorReason?: 'invalid anchor' | 'tail deleted';
}> {
  const chain = await verifyAudit(tenantId);
  const tip = await latestAuditTipHash(tenantId);
  const anchor = refuseAnchoredTipMismatch(anchoredTipHash, tip);
  return {
    ok: chain.ok && anchor.ok,
    problems: chain.problems,
    anchorOk: anchor.ok,
    anchorReason: anchor.ok ? undefined : anchor.reason,
  };
}
