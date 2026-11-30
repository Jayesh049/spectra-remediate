/**
 * Where traffic lands (Phase 2).
 *
 * Two layers with two jobs. A ring buffer in memory holds the last few thousand exchanges per
 * project for the live feed, and costs nothing when the database is slow. PostgreSQL holds the
 * endpoints and their parameters (the exposure map survives a restart) and a bounded window of
 * exchanges for reproduction: `SPECTRA_TRAFFIC_RETENTION` rows per project, the oldest trimmed as
 * new ones arrive. Bodies are never here; the request and response columns hold the summaries.
 */
import { exec, q } from '../db/client';
import type { Endpoint, HttpSecurityRequest, HttpSecurityResponse } from '../security-core/models';

export interface TrafficEvent {
  id: string;
  tenantId: string;
  projectId: string;
  applicationId: string;
  endpointId: string | null;
  request: HttpSecurityRequest;
  response?: HttpSecurityResponse;
}

const RING_SIZE = Number(process.env.SPECTRA_TRAFFIC_RING ?? 2000);
const RETENTION = Number(process.env.SPECTRA_TRAFFIC_RETENTION ?? 20_000);

export class RingBuffer<T> {
  private readonly items: T[] = [];
  constructor(private readonly capacity: number) {}
  push(item: T): void {
    this.items.push(item);
    if (this.items.length > this.capacity) this.items.splice(0, this.items.length - this.capacity);
  }
  recent(limit = 100): T[] {
    return this.items.slice(-limit).reverse();
  }
  get size(): number {
    return this.items.length;
  }
}

const rings = new Map<string, RingBuffer<TrafficEvent>>();

function ringFor(tenantId: string, projectId: string): RingBuffer<TrafficEvent> {
  const key = `${tenantId}|${projectId}`;
  let ring = rings.get(key);
  if (!ring) rings.set(key, (ring = new RingBuffer<TrafficEvent>(RING_SIZE)));
  return ring;
}

export function recentEvents(tenantId: string, projectId: string, limit = 100): TrafficEvent[] {
  return ringFor(tenantId, projectId).recent(limit);
}

export function ringSize(tenantId: string, projectId: string): number {
  return ringFor(tenantId, projectId).size;
}

/** Remember one exchange in memory and in the database. The caller is inside the tenant scope. */
export async function recordExchange(event: TrafficEvent, options: { persist?: boolean } = {}): Promise<void> {
  ringFor(event.tenantId, event.projectId).push(event);
  if (options.persist === false) return;

  const { request, response } = event;
  await exec(
    `INSERT INTO traffic_events (id, tenant_id, project_id, application_id, observed_at, source, method, scheme, host, port, path, route_template, status_code, duration_ms, endpoint_id, request, response, test_traffic)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::jsonb,$17::jsonb,$18)
     ON CONFLICT (id) DO NOTHING`,
    [
      event.id,
      event.tenantId,
      event.projectId,
      event.applicationId,
      request.observedAt,
      request.source,
      request.method,
      request.scheme,
      request.host,
      request.port,
      request.path,
      request.routeTemplate ?? null,
      response?.statusCode ?? null,
      response?.durationMs ?? null,
      event.endpointId,
      JSON.stringify(stripForStorage(request)),
      JSON.stringify(response ?? {}),
      request.testTraffic ? 1 : 0,
    ]
  );
}

/** Nothing in the request is a secret already; this drops the fields that are only needed live. */
function stripForStorage(request: HttpSecurityRequest): Omit<HttpSecurityRequest, 'id'> {
  const { id: _id, ...rest } = request;
  return rest;
}

/** Keep the newest `RETENTION` rows per project. Returns how many were removed. */
export async function trimTraffic(tenantId: string, projectId: string, keep = RETENTION): Promise<number> {
  return exec(
    `DELETE FROM traffic_events
      WHERE tenant_id = $1 AND project_id = $2
        AND id IN (SELECT id FROM traffic_events WHERE tenant_id = $1 AND project_id = $2 ORDER BY observed_at DESC OFFSET $3)`,
    [tenantId, projectId, keep]
  );
}

export async function countTraffic(tenantId: string, projectId?: string): Promise<number> {
  const rows = await q<{ n: string }>(
    `SELECT count(*)::text AS n FROM traffic_events WHERE tenant_id = $1 AND ($2::text IS NULL OR project_id = $2)`,
    [tenantId, projectId ?? null]
  );
  return Number(rows[0]?.n ?? 0);
}

export async function listTraffic(tenantId: string, projectId: string, limit = 100, applicationId?: string): Promise<TrafficEvent[]> {
  const rows = await q<any>(
    `SELECT * FROM traffic_events
      WHERE tenant_id = $1 AND project_id = $2 AND ($3::text IS NULL OR application_id = $3)
      ORDER BY observed_at DESC LIMIT $4`,
    [tenantId, projectId, applicationId ?? null, Math.min(limit, 1000)]
  );
  return rows.map((r) => ({
    id: r.id,
    tenantId: r.tenant_id,
    projectId: r.project_id,
    applicationId: r.application_id,
    endpointId: r.endpoint_id,
    request: { id: r.id, ...(r.request ?? {}) } as HttpSecurityRequest,
    response: r.response && Object.keys(r.response).length ? (r.response as HttpSecurityResponse) : undefined,
  }));
}

/** Upsert endpoints and their parameters. */
export async function saveEndpoints(tenantId: string, projectId: string, endpoints: readonly Endpoint[]): Promise<void> {
  for (const e of endpoints) {
    await exec(
      `INSERT INTO endpoints (id, tenant_id, project_id, application_id, host, method, route_template, discovered_by, handler, authentication, authz, hit_count, status_codes, first_seen_at, last_seen_at, test_hit_count)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11::jsonb,$12,$13::jsonb,$14,$15,$16)
       ON CONFLICT (tenant_id, project_id, application_id, host, method, route_template) DO UPDATE
         SET discovered_by = excluded.discovered_by, handler = excluded.handler, authentication = excluded.authentication,
             authz = excluded.authz, hit_count = excluded.hit_count, status_codes = excluded.status_codes, last_seen_at = excluded.last_seen_at,
             test_hit_count = excluded.test_hit_count`,
      [
        e.id,
        tenantId,
        projectId,
        e.applicationId,
        e.host,
        e.method,
        e.routeTemplate,
        e.discoveredBy,
        JSON.stringify(e.handler ?? {}),
        e.authentication,
        JSON.stringify(e.authorization),
        e.hitCount,
        JSON.stringify(e.statusCodes ?? {}),
        e.firstSeenAt,
        e.lastSeenAt,
        e.testHitCount ?? 0,
      ]
    );
    // The row that won the conflict may carry an older id; parameters attach to whichever id is stored.
    const stored = await q<{ id: string }>(
      `SELECT id FROM endpoints
        WHERE tenant_id = $1 AND project_id = $2 AND application_id = $3 AND host = $4 AND method = $5 AND route_template = $6`,
      [tenantId, projectId, e.applicationId, e.host, e.method, e.routeTemplate]
    );
    const endpointId = stored[0]?.id ?? e.id;
    for (const p of e.parameters) {
      await exec(
        `INSERT INTO endpoint_parameters (tenant_id, endpoint_id, name, location, value_kind, binding_source, shape, reaches_sinks, first_seen_at, last_seen_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::text[],$9,$10)
         ON CONFLICT (tenant_id, endpoint_id, name, location) DO UPDATE
           SET value_kind = excluded.value_kind, binding_source = COALESCE(excluded.binding_source, endpoint_parameters.binding_source),
               shape = excluded.shape, reaches_sinks = excluded.reaches_sinks, last_seen_at = excluded.last_seen_at`,
        [
          tenantId,
          endpointId,
          p.name,
          p.location,
          p.valueKind,
          p.bindingSource ?? null,
          JSON.stringify(p.shape ?? {}),
          p.reachesSinks ?? [],
          p.firstSeenAt ?? e.firstSeenAt,
          p.lastSeenAt ?? e.lastSeenAt,
        ]
      );
    }
  }
}

export async function loadEndpoints(tenantId: string, projectId: string): Promise<Endpoint[]> {
  const rows = await q<any>(`SELECT * FROM endpoints WHERE tenant_id = $1 AND project_id = $2 ORDER BY last_seen_at DESC`, [tenantId, projectId]);
  if (!rows.length) return [];
  const params = await q<any>(
    `SELECT * FROM endpoint_parameters WHERE tenant_id = $1 AND endpoint_id = ANY($2::text[])`,
    [tenantId, rows.map((r) => r.id)]
  );
  return rows.map((r) => ({
    id: r.id,
    applicationId: r.application_id,
    host: r.host,
    method: r.method,
    routeTemplate: r.route_template,
    discoveredBy: r.discovered_by,
    handler: r.handler && Object.keys(r.handler).length ? r.handler : undefined,
    authentication: r.authentication,
    authorization: r.authz ?? { required: 'unknown', policies: [], roles: [] },
    parameters: params
      .filter((p) => p.endpoint_id === r.id)
      .map((p) => ({
        name: p.name,
        location: p.location,
        valueKind: p.value_kind,
        bindingSource: p.binding_source ?? undefined,
        shape: p.shape && Object.keys(p.shape).length ? p.shape : undefined,
        reachesSinks: p.reaches_sinks?.length ? p.reaches_sinks : undefined,
        firstSeenAt: p.first_seen_at,
        lastSeenAt: p.last_seen_at,
      })),
    hitCount: r.hit_count,
    ...(Number(r.test_hit_count) > 0 ? { testHitCount: Number(r.test_hit_count) } : {}),
    firstSeenAt: r.first_seen_at,
    lastSeenAt: r.last_seen_at,
    statusCodes: r.status_codes ?? {},
  }));
}

export async function endpointCounts(tenantId: string, projectId?: string): Promise<{ endpoints: number; parameters: number; anonymous: number }> {
  const rows = await q<{ endpoints: string; parameters: string; anonymous: string }>(
    `SELECT (SELECT count(*) FROM endpoints e WHERE e.tenant_id = $1 AND ($2::text IS NULL OR e.project_id = $2))::text AS endpoints,
            (SELECT count(*) FROM endpoint_parameters p JOIN endpoints e ON e.id = p.endpoint_id AND e.tenant_id = p.tenant_id
              WHERE p.tenant_id = $1 AND ($2::text IS NULL OR e.project_id = $2))::text AS parameters,
            (SELECT count(*) FROM endpoints e WHERE e.tenant_id = $1 AND ($2::text IS NULL OR e.project_id = $2) AND e.authentication = 'anonymous')::text AS anonymous`,
    [tenantId, projectId ?? null]
  );
  return { endpoints: Number(rows[0]?.endpoints ?? 0), parameters: Number(rows[0]?.parameters ?? 0), anonymous: Number(rows[0]?.anonymous ?? 0) };
}
