/**
 * ROUTE-PULSE baselines (Phase 3 WP-3.7) — statistical floor from stripped telemetry.
 * Never reads bodies; path/method/status counts only.
 */
import { randomUUID } from 'node:crypto';
import { exec, q, q1 } from '../../db/client';
import type { StrippedTelemetryEvent, TelemetryStore } from '../traffic/telemetryStore';

export interface RoutePulseBaseline {
  routeKey: string;
  requests: number;
  errors4xx: number;
  errors5xx: number;
  methods: string[];
  updatedAt: string;
}

function routeKey(method: string, path: string): string {
  return `${method.toUpperCase()} ${path}`;
}

/** Build per-route aggregates from stripped events (in-memory pass). */
export function buildPulseBaselines(
  events: readonly StrippedTelemetryEvent[],
): Map<string, { requests: number; errors4xx: number; errors5xx: number; methods: Set<string> }> {
  const map = new Map<string, { requests: number; errors4xx: number; errors5xx: number; methods: Set<string> }>();
  for (const e of events) {
    const key = routeKey(e.method, e.path);
    let row = map.get(key);
    if (!row) {
      row = { requests: 0, errors4xx: 0, errors5xx: 0, methods: new Set() };
      map.set(key, row);
    }
    row.requests += 1;
    row.methods.add(e.method.toUpperCase());
    if (e.status >= 400 && e.status < 500) row.errors4xx += 1;
    if (e.status >= 500) row.errors5xx += 1;
  }
  return map;
}

/**
 * Persist baselines for a project from a TelemetryStore summary/recent window.
 * Gated by ALG_ROUTE_PULSE_ENABLED=1 for production claims; always callable in tests.
 */
export async function upsertPulseBaselines(input: {
  tenantId: string;
  projectId: string;
  store: TelemetryStore;
  limit?: number;
}): Promise<{ written: number; baselines: RoutePulseBaseline[] }> {
  const summary = input.store.summary(input.tenantId, input.projectId, input.limit ?? 5000);
  const agg = buildPulseBaselines(summary.recent);
  const now = new Date().toISOString();
  const baselines: RoutePulseBaseline[] = [];

  for (const [key, row] of agg) {
    const baseline = {
      requests: row.requests,
      errors4xx: row.errors4xx,
      errors5xx: row.errors5xx,
      methods: [...row.methods],
    };
    await exec(
      `INSERT INTO route_pulse_baselines (id, tenant_id, project_id, route_key, baseline, updated_at)
       VALUES ($1,$2,$3,$4,$5::jsonb,$6)
       ON CONFLICT (tenant_id, project_id, route_key) DO UPDATE
         SET baseline = EXCLUDED.baseline, updated_at = EXCLUDED.updated_at`,
      [randomUUID(), input.tenantId, input.projectId, key, JSON.stringify(baseline), now],
    );
    baselines.push({ routeKey: key, ...baseline, updatedAt: now });
  }
  return { written: baselines.length, baselines };
}

export async function listPulseBaselines(tenantId: string, projectId: string) {
  return q(
    `SELECT route_key, baseline, updated_at FROM route_pulse_baselines
      WHERE tenant_id = $1 AND project_id = $2
      ORDER BY updated_at DESC LIMIT 200`,
    [tenantId, projectId],
  );
}

export async function getPulseBaseline(tenantId: string, projectId: string, routeKeyStr: string) {
  return q1(
    `SELECT route_key, baseline, updated_at FROM route_pulse_baselines
      WHERE tenant_id = $1 AND project_id = $2 AND route_key = $3`,
    [tenantId, projectId, routeKeyStr],
  );
}

/** Simple spike: current count >> baseline requests * factor (default 5×) with floor. */
export function pulseSpike(
  baseline: { requests: number },
  currentRequests: number,
  opts?: { factor?: number; floor?: number },
): boolean {
  const factor = opts?.factor ?? 5;
  const floor = opts?.floor ?? 20;
  if (currentRequests < floor) return false;
  const expected = Math.max(baseline.requests, 1);
  return currentRequests >= expected * factor;
}
