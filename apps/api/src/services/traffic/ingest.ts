/**
 * Phase 3 HTTP telemetry ingest (Bar B).
 *
 * Authenticate by ingest-key HMAC → strip credentials/bodies → normalize path templates →
 * write stripped events to TelemetryStore (never Postgres) → run privacy-safe detectors →
 * optionally raise runtime_alerts. Raw request bodies are dropped before any storage.
 */
import { createHash } from 'node:crypto';
import { withoutTenant, withTenant } from '../../db/client';
import { detectEvents, type RuntimeEvent } from '../edgemap/detectors';
import { createRuntimeAlert, lookupIngestKeyByHash } from '../edgemap/store';
import {
  getTelemetryStore,
  type StrippedTelemetryEvent,
  type TelemetryStore,
  type TelemetrySummary,
} from './telemetryStore';
import { assertIngestEpsOk } from './ingestEps';

const SECRET_QUERY_KEY =
  /^(?:pass(?:word)?|passwd|pwd|secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|apikey|auth|authorization|session|cookie|credential|private[_-]?key|client[_-]?secret)$/i;
const SECRET_QUERY_VALUE =
  /^(?:Bearer\s+\S+|eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+|[0-9a-f]{32,}|sk_[A-Za-z0-9_]{16,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})$/i;

export interface RawIngestEvent {
  method?: unknown;
  path?: unknown;
  url?: unknown;
  status?: unknown;
  statusCode?: unknown;
  ua?: unknown;
  userAgent?: unknown;
  ip?: unknown;
  clientIp?: unknown;
  ts?: unknown;
  timestamp?: unknown;
  observedAt?: unknown;
  headers?: unknown;
  body?: unknown;
  query?: unknown;
  projectId?: unknown;
}

export interface IngestBatchInput {
  rawKey: string;
  events: RawIngestEvent[];
  projectId?: string | null;
  raiseAlerts?: boolean;
  store?: TelemetryStore;
}

export interface IngestBatchResult {
  accepted: number;
  stripped: StrippedTelemetryEvent[];
  alertsRaised: number;
  tenantId: string;
  keyId: string;
}

export class IngestAuthError extends Error {
  readonly status = 401;
  constructor(message = 'Invalid or missing ingest key') {
    super(message);
    this.name = 'IngestAuthError';
  }
}

/** Hash a raw ingest key the same way mintIngestKey stores token_hmac. */
export function hashIngestKey(rawKey: string): string {
  return createHash('sha256').update(rawKey).digest('hex');
}

/** Pull sk_ingest_... from Authorization Bearer or X-Ingest-Key. */
export function extractIngestKey(headers: Record<string, unknown>): string | null {
  const xKey = headerValue(headers, 'x-ingest-key');
  if (xKey?.startsWith('sk_ingest_')) return xKey.trim();
  const auth = headerValue(headers, 'authorization');
  if (!auth) return null;
  const m = /^Bearer\s+(\S+)/i.exec(auth.trim());
  if (m?.[1]?.startsWith('sk_ingest_')) return m[1].trim();
  return null;
}

function headerValue(headers: Record<string, unknown>, name: string): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== lower || v === undefined || v === null) continue;
    return Array.isArray(v) ? String(v[0]) : String(v);
  }
  return undefined;
}

/**
 * Normalize path templates lightly: numeric segments → :id, UUIDs → :uuid, long hex → :hash.
 * Query string is stripped entirely from the stored path (values may be secrets).
 */
export function normalizePathTemplate(rawPath: string): string {
  let pathOnly = rawPath || '/';
  try {
    if (/^https?:\/\//i.test(pathOnly)) pathOnly = new URL(pathOnly).pathname;
  } catch {
    /* keep as-is */
  }
  const q = pathOnly.indexOf('?');
  if (q !== -1) pathOnly = pathOnly.slice(0, q);
  if (!pathOnly.startsWith('/')) pathOnly = `/${pathOnly}`;
  return pathOnly
    .split('/')
    .map((segment) => {
      if (!segment) return segment;
      if (/^\d+$/.test(segment)) return ':id';
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segment)) return ':uuid';
      if (/^[0-9a-f]{24,}$/i.test(segment)) return ':hash';
      return segment;
    })
    .join('/');
}

/** True when a query key/value looks like a secret and must be dropped (not stored). */
export function isSecretQueryParam(name: string, value: string): boolean {
  if (SECRET_QUERY_KEY.test(name)) return true;
  if (SECRET_QUERY_VALUE.test(value.trim())) return true;
  return false;
}

/**
 * Strip an inbound event to method/path/status/ua/ip/timestamp only.
 * Drops Authorization, Cookie, bodies, and secret-looking query values. Never retains raw bodies.
 */
export function stripEvent(raw: RawIngestEvent, projectId?: string | null): StrippedTelemetryEvent | null {
  const method = String(raw.method ?? 'GET').toUpperCase().slice(0, 16) || 'GET';
  const pathSource =
    typeof raw.path === 'string'
      ? raw.path
      : typeof raw.url === 'string'
        ? raw.url
        : null;
  if (!pathSource) return null;

  // Explicitly refuse to read body / credential headers into the stripped shape.
  void raw.body;
  void raw.headers;
  void raw.query;

  const statusRaw = raw.status ?? raw.statusCode ?? 0;
  const status = typeof statusRaw === 'number' ? statusRaw : Number(statusRaw);
  if (!Number.isFinite(status)) return null;

  const uaRaw = raw.ua ?? raw.userAgent;
  const ua = typeof uaRaw === 'string' ? uaRaw.slice(0, 256) : undefined;
  const ipRaw = raw.ip ?? raw.clientIp;
  const ip = typeof ipRaw === 'string' ? ipRaw.slice(0, 64) : undefined;

  const tsRaw = raw.ts ?? raw.timestamp ?? raw.observedAt;
  let ts: number;
  if (typeof tsRaw === 'number' && Number.isFinite(tsRaw)) {
    ts = tsRaw < 1e12 ? tsRaw * 1000 : tsRaw;
  } else if (typeof tsRaw === 'string' && tsRaw) {
    const parsed = Date.parse(tsRaw);
    ts = Number.isFinite(parsed) ? parsed : Date.now();
  } else {
    ts = Date.now();
  }

  const eventProject =
    typeof raw.projectId === 'string' && raw.projectId
      ? raw.projectId
      : projectId ?? null;

  return {
    method,
    path: normalizePathTemplate(pathSource),
    status: Math.trunc(status),
    ...(ua ? { ua } : {}),
    ...(ip ? { ip } : {}),
    ts,
    ...(eventProject ? { projectId: eventProject } : {}),
  };
}

/** Authenticate via ingest_keys.token_hmac (pre-tenant SECURITY DEFINER lookup). */
export async function authenticateIngestKey(rawKey: string): Promise<{ id: string; tenantId: string; name: string }> {
  if (!rawKey || !rawKey.startsWith('sk_ingest_')) throw new IngestAuthError();
  const keyHash = hashIngestKey(rawKey);
  const row = await withoutTenant(null, async () => lookupIngestKeyByHash(keyHash));
  if (!row) throw new IngestAuthError();
  return { id: row.id, tenantId: row.tenant_id, name: row.name };
}

/**
 * Mark paths as runtime-probed so risk inputs can set runtimeProbed=true for matching endpoints.
 * Cheap: updates the TelemetryStore probed set only (no Postgres high-volume write).
 */
export function markRuntimeProbed(
  tenantId: string,
  projectId: string | null | undefined,
  paths: readonly string[],
  store: TelemetryStore = getTelemetryStore(),
): void {
  const normalized = paths.map((p) => normalizePathTemplate(p)).filter(Boolean);
  store.markProbed(tenantId, projectId, normalized);
}

/** Cheap sync lookup: has live traffic touched this path template for the tenant/project? */
export function isRuntimeProbedPath(
  tenantId: string,
  projectId: string | null | undefined,
  pathOrTemplate: string | null | undefined,
  store: TelemetryStore = getTelemetryStore(),
): boolean {
  if (!pathOrTemplate) return false;
  const normalized = normalizePathTemplate(pathOrTemplate);
  if (store.isProbed(tenantId, projectId, normalized)) return true;
  // Also accept exact match when caller already normalized.
  return store.isProbed(tenantId, projectId, pathOrTemplate);
}

/**
 * Project-scoped cheap lookup for risk scoring (no tenant id on FindingFacts).
 * Prefer precomputing `FindingFacts.runtimeProbed` in the risk service when tenant is known.
 */
export function isRuntimeProbedForProject(
  projectId: string | null | undefined,
  pathOrTemplate: string | null | undefined,
  store: TelemetryStore = getTelemetryStore(),
): boolean {
  if (!projectId || !pathOrTemplate) return false;
  const normalized = normalizePathTemplate(pathOrTemplate);
  return store.isProbedByProject(projectId, normalized) || store.isProbedByProject(projectId, pathOrTemplate);
}

export function trafficSummary(
  tenantId: string,
  projectId?: string | null,
  limit?: number,
  store: TelemetryStore = getTelemetryStore(),
): TelemetrySummary {
  return store.summary(tenantId, projectId, limit);
}

/** Full ingest path: auth → EPS → strip → store → detectors → optional runtime_alerts. */
export async function ingestEvents(input: IngestBatchInput): Promise<IngestBatchResult> {
  const auth = await authenticateIngestKey(input.rawKey);
  assertIngestEpsOk({ tenantId: auth.tenantId, eventCount: input.events.length });
  const store = input.store ?? getTelemetryStore();
  const stripped: StrippedTelemetryEvent[] = [];
  for (const raw of input.events) {
    const event = stripEvent(raw, input.projectId);
    if (event) stripped.push(event);
  }

  if (stripped.length) {
    store.insert(auth.tenantId, stripped);
    markRuntimeProbed(
      auth.tenantId,
      input.projectId,
      stripped.map((e) => e.path),
      store,
    );
  }

  let alertsRaised = 0;
  const raiseAlerts = input.raiseAlerts !== false;
  if (raiseAlerts && stripped.length) {
    const runtimeEvents: RuntimeEvent[] = stripped.map((e) => ({
      method: e.method,
      path: e.path,
      status: e.status,
      ip: e.ip,
      ua: e.ua,
      ts: e.ts,
    }));
    const hits = detectEvents(runtimeEvents);
    if (hits.length) {
      await withTenant(auth.tenantId, null, async () => {
        for (const hit of hits) {
          await createRuntimeAlert({
            tenantId: auth.tenantId,
            projectId: input.projectId,
            ruleId: hit.ruleId,
            severity: hit.severity,
            title: hit.title,
            detail: hit.detail,
          });
          alertsRaised += 1;
        }
      });
    }
  }

  return {
    accepted: stripped.length,
    stripped,
    alertsRaised,
    tenantId: auth.tenantId,
    keyId: auth.id,
  };
}
