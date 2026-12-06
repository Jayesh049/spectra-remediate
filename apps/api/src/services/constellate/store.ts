/**
 * CONSTELLATE store (Phase 4): entities, edges, incidents.
 */
import { randomUUID } from 'node:crypto';
import { exec, q, q1 } from '../../db/client';
import {
  affinityBetween,
  shouldLink,
  type AffinityEntity,
  type AntiEdge,
  DEFAULT_AFFINITY,
} from './affinity';
import { loadConstellateConfig, shouldReopenClosedIncident } from './config';
import { entitiesFromAlertDetail } from './entitiesFromDetail';
import { buildNarrative, type NarrativeEvidence } from './narrative';
import { chainScore, correlate, narrativeFor, type ConstellateAlert } from './service';
import { entityKey, specificityWeight } from './specificity';
import { walkNeighborhood, type WalkEdge, type WalkHit } from './walk';
import { ENTITY_GRAPH_WALK_SQL } from './walkSql';

function linkedByPayload(sharedEntityKeys: readonly string[]): string {
  const rows = sharedEntityKeys.map((key) => {
    const colon = key.indexOf(':');
    const kind = colon >= 0 ? key.slice(0, colon) : 'entity';
    const display = colon >= 0 ? key.slice(colon + 1) : key;
    return {
      entity_type: kind,
      display,
      key,
      weight: specificityWeight(kind, display),
    };
  });
  return JSON.stringify(rows);
}

export async function upsertEntity(input: {
  tenantId: string;
  kind: string;
  key: string;
  label?: string;
  meta?: unknown;
  stop?: boolean;
}) {
  const now = new Date().toISOString();
  const stop =
    input.stop ??
    Boolean(input.meta && typeof input.meta === 'object' && (input.meta as { stop?: boolean }).stop);
  // Live schema may use `value` (NOT NULL) alongside additive `key` from 0032/0040 aligns.
  const existing = await q1<{ id: string }>(
    `SELECT id FROM entities
      WHERE tenant_id = $1 AND kind = $2 AND (key = $3 OR value = $3)
      LIMIT 1`,
    [input.tenantId, input.kind, input.key],
  );
  if (existing) {
    await exec(
      `UPDATE entities
          SET last_ts = $2,
              label = COALESCE($3, label),
              meta = COALESCE($4::jsonb, meta),
              is_stop = CASE WHEN $5 THEN true ELSE is_stop END,
              key = COALESCE(key, $6),
              value = COALESCE(NULLIF(value, ''), $6)
        WHERE id = $1`,
      [
        existing.id,
        now,
        input.label ?? null,
        input.meta == null ? null : JSON.stringify(input.meta),
        stop,
        input.key,
      ],
    );
    return existing.id;
  }
  const id = randomUUID();
  await exec(
    `INSERT INTO entities (id, tenant_id, kind, key, value, label, meta, first_ts, last_ts, created_at, is_stop, popularity)
     VALUES ($1,$2,$3,$4,$4,$5,$6::jsonb,$7,$7,$7,$8,0)`,
    [
      id,
      input.tenantId,
      input.kind,
      input.key,
      input.label ?? null,
      JSON.stringify(input.meta ?? {}),
      now,
      stop,
    ],
  );
  return id;
}

export async function addEdge(input: {
  tenantId: string;
  src: string;
  dst: string;
  weight?: number;
  reason?: string;
}) {
  const id = randomUUID();
  // Live schema: (id, tenant_id, src, dst, weight, ts) — no reason column.
  await exec(
    `INSERT INTO entity_edges (id, tenant_id, src, dst, weight, ts)
     VALUES ($1,$2,$3,$4,$5,now())`,
    [id, input.tenantId, input.src, input.dst, input.weight ?? 1],
  );
  return id;
}

export async function listEntities(tenantId: string, limit = 100) {
  return q(
    `SELECT * FROM entities WHERE tenant_id = $1 ORDER BY last_ts DESC LIMIT $2`,
    [tenantId, limit],
  );
}

export async function listIncidents(tenantId: string) {
  return q(
    `SELECT * FROM incidents
      WHERE tenant_id = $1
      ORDER BY COALESCE(chain_score, 0) DESC, updated_at DESC
      LIMIT 100`,
    [tenantId],
  );
}

export async function getIncident(tenantId: string, id: string) {
  return q1(`SELECT * FROM incidents WHERE tenant_id = $1 AND id = $2`, [tenantId, id]);
}

/** Load runtime alerts as ConstellateAlert[] with entities from alert_entities or detail. */
export async function loadConstellateAlerts(
  tenantId: string,
  alertIds: readonly string[],
): Promise<ConstellateAlert[]> {
  if (!alertIds.length) return [];
  const rows = await q<{
    id: string;
    rule_id: string | null;
    created_at: string;
    detail: unknown;
  }>(
    `SELECT id, rule_id, created_at, detail
       FROM runtime_alerts
      WHERE tenant_id = $1 AND id = ANY($2::text[])`,
    [tenantId, [...alertIds]],
  );
  const entityRows = await q<{ alert_id: string; kind: string; value: string }>(
    `SELECT alert_id, kind, value
       FROM alert_entities
      WHERE tenant_id = $1 AND alert_id = ANY($2::text[])`,
    [tenantId, [...alertIds]],
  );
  const byAlert = new Map<string, AffinityEntity[]>();
  for (const e of entityRows) {
    const bucket = byAlert.get(e.alert_id) ?? [];
    bucket.push({ kind: e.kind, value: e.value });
    byAlert.set(e.alert_id, bucket);
  }

  const order = new Map(alertIds.map((id, i) => [id, i]));
  const out: ConstellateAlert[] = rows.map((r) => {
    let entities = byAlert.get(r.id) ?? [];
    if (!entities.length) {
      entities = entitiesFromAlertDetail(r.detail);
    }
    const ts = Date.parse(r.created_at);
    return {
      id: r.id,
      entities,
      ts: Number.isFinite(ts) ? ts : Date.now(),
      ruleId: r.rule_id ?? undefined,
    };
  });
  out.sort((a, b) => (order.get(a.id) ?? 0) - (order.get(b.id) ?? 0));
  return out;
}

export async function listAntiEdges(tenantId: string): Promise<AntiEdge[]> {
  // Live schema uses a/b (0032); some forks briefly had src/dst — prefer a/b.
  const rows = await q<{ a: string; b: string }>(
    `SELECT a, b FROM entity_anti_edges WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 5000`,
    [tenantId],
  );
  return rows.map((r) => ({ a: r.a, b: r.b }));
}

export async function listStopEntityKeys(tenantId: string): Promise<string[]> {
  const rows = await q<{ kind: string; key: string | null; value: string | null }>(
    `SELECT kind, key, value FROM entities WHERE tenant_id = $1 AND COALESCE(is_stop, false) = true LIMIT 5000`,
    [tenantId],
  );
  return rows.map((r) => entityKey(r.kind, r.key || r.value || ''));
}

/** Bounded neighbourhood walk (WP-4.2). Prefer SQL CTE when SPECTRA_GRAPH_WALK_SQL=1. */
export async function walkEntityNeighborhood(input: {
  tenantId: string;
  startEntityId: string;
  maxDepth?: number;
  fanout?: number;
  maxRows?: number;
  t0?: string;
  t1?: string;
  preferSql?: boolean;
}): Promise<WalkHit[]> {
  const maxDepth = input.maxDepth ?? 2;
  const fanout = input.fanout ?? 10;
  const maxRows = input.maxRows ?? 500;
  const preferSql =
    input.preferSql ??
    /^(1|true|yes)$/i.test(String(process.env.SPECTRA_GRAPH_WALK_SQL ?? ''));

  if (preferSql) {
    const rows = await q<{ entity_id: string; depth: number }>(ENTITY_GRAPH_WALK_SQL, [
      input.tenantId,
      input.startEntityId,
      maxDepth,
      fanout,
      input.t0 ?? null,
      input.t1 ?? null,
    ]);
    return rows.slice(0, maxRows).map((r) => ({ entityId: r.entity_id, depth: Number(r.depth) }));
  }

  const edges = await q<{
    src: string;
    dst: string;
    weight: number;
    ts: string;
    dst_stop: boolean | null;
  }>(
    `SELECT e.src, e.dst, e.weight, e.ts::text AS ts, x.is_stop AS dst_stop
       FROM entity_edges e
       LEFT JOIN entities x ON x.tenant_id = e.tenant_id AND x.id = e.dst
      WHERE e.tenant_id = $1
        AND ($2::timestamptz IS NULL OR e.ts >= $2::timestamptz)
        AND ($3::timestamptz IS NULL OR e.ts <= $3::timestamptz)
      LIMIT 50000`,
    [input.tenantId, input.t0 ?? null, input.t1 ?? null],
  );
  const stopIds = new Set(edges.filter((e) => e.dst_stop).map((e) => e.dst));
  const walkEdges: WalkEdge[] = edges.map((e) => ({
    src: e.src,
    dst: e.dst,
    weight: Number(e.weight) || 0,
    ts: Date.parse(e.ts) || 0,
  }));
  return walkNeighborhood(walkEdges, {
    start: input.startEntityId,
    maxDepth,
    fanout,
    stopIds,
    maxRows,
  });
}

/** Alerts linked via incident_alerts (joined to runtime_alerts when present). */
export async function listIncidentAlerts(tenantId: string, incidentId: string) {
  return q(
    `SELECT a.id, a.rule_id, a.severity, a.title, a.suppressed, a.created_at, a.project_id,
            ia.linked_by
       FROM incident_alerts ia
       JOIN runtime_alerts a ON a.tenant_id = ia.tenant_id AND a.id = ia.alert_id
      WHERE ia.tenant_id = $1 AND ia.incident_id = $2
      ORDER BY a.created_at DESC`,
    [tenantId, incidentId],
  );
}

export async function listIncidentFeedback(tenantId: string, incidentId: string) {
  // Live column is `payload` (0032); some forks used `detail`.
  return q(
    `SELECT id, kind, payload, created_by, created_at
       FROM incident_feedback
      WHERE tenant_id = $1 AND incident_id = $2
      ORDER BY created_at DESC
      LIMIT 50`,
    [tenantId, incidentId],
  );
}

export async function createIncidentFromAlerts(input: {
  tenantId: string;
  title: string;
  alerts: ConstellateAlert[];
  narrative?: string;
  stopEntities?: string[];
  antiEdges?: Array<{ a: string; b: string }>;
}) {
  const id = randomUUID();
  const now = new Date().toISOString();
  const [dbStops, dbAnti] = await Promise.all([
    listStopEntityKeys(input.tenantId),
    listAntiEdges(input.tenantId),
  ]);
  const stopSet = new Set([...(input.stopEntities ?? []), ...dbStops]);
  const antiEdges = [...(input.antiEdges ?? []), ...dbAnti];
  const correlated =
    input.alerts.length > 0
      ? correlate(input.alerts, { stopSet, antiEdges })
      : null;
  const primary = correlated?.clusters[0];
  const score = primary?.progression.score ?? chainScore(input.alerts);
  const alertIds = input.alerts.map((a) => a.id);
  const evidence: NarrativeEvidence[] = input.alerts.map((a) => ({
    id: a.id,
    fields: Object.fromEntries(a.entities.map((e) => [e.kind, e.value])),
  }));
  let narrative: string;
  if (input.narrative?.trim()) {
    const proposed = {
      sentences: [{ text: input.narrative.trim(), evidence_ids: alertIds.length ? alertIds : ['_'] }],
    };
    const built = buildNarrative(alertIds, evidence, proposed);
    narrative = built.narrative;
  } else {
    narrative = primary?.narrative ?? narrativeFor(input.alerts, score);
  }
  await exec(
    `INSERT INTO incidents (id, tenant_id, title, chain_score, status, narrative, summary, created_at, updated_at)
     VALUES ($1,$2,$3,$4,'open',$5,$5,$6,$6)`,
    [id, input.tenantId, input.title, score, narrative, now],
  );
  const sharedKeys = primary?.sharedEntityKeys ?? [];
  const linkedBy = linkedByPayload(sharedKeys);
  // Upsert graph entities so /entities + neighborhood have seeds.
  const entityIds: string[] = [];
  for (const alert of input.alerts) {
    for (const e of alert.entities) {
      const eid = await upsertEntity({
        tenantId: input.tenantId,
        kind: e.kind,
        key: e.value,
        stop: stopSet.has(entityKey(e.kind, e.value)),
      });
      entityIds.push(eid);
    }
  }
  for (let i = 0; i + 1 < entityIds.length; i += 1) {
    await addEdge({
      tenantId: input.tenantId,
      src: entityIds[i],
      dst: entityIds[i + 1],
      weight: 1,
      reason: 'incident_create',
    });
  }
  // Manual create links every provided alert; correlate drives score/narrative/signature.
  for (const alertId of alertIds) {
    await exec(
      `INSERT INTO incident_alerts (tenant_id, incident_id, alert_id, linked_by)
       VALUES ($1,$2,$3,$4)
       ON CONFLICT DO NOTHING`,
      [input.tenantId, id, alertId, linkedBy],
    );
  }
  await persistAlertEntityGraph(input.tenantId, input.alerts);
  return {
    id,
    chainScore: score,
    createdAt: now,
    clusters: correlated?.clusters.length ?? 0,
    signature: correlated?.signature ?? '',
    linkedBy: sharedKeys,
  };
}

/** Upsert alert entities and write co-occurrence edges so neighborhood walks are non-empty. */
export async function persistAlertEntityGraph(
  tenantId: string,
  alerts: readonly ConstellateAlert[],
): Promise<number> {
  let edges = 0;
  for (const alert of alerts) {
    const ids: string[] = [];
    for (const e of alert.entities) {
      const entityId = await upsertEntity({
        tenantId,
        kind: e.kind,
        key: e.value,
        label: e.value,
        meta: { entityKey: entityKey(e.kind, e.value) },
      });
      ids.push(entityId);
    }
    for (let i = 0; i < ids.length; i += 1) {
      for (let j = i + 1; j < ids.length; j += 1) {
        await addEdge({
          tenantId,
          src: ids[i],
          dst: ids[j],
          weight: 1,
          reason: `alert:${alert.id}`,
        });
        await addEdge({
          tenantId,
          src: ids[j],
          dst: ids[i],
          weight: 1,
          reason: `alert:${alert.id}`,
        });
        edges += 2;
      }
    }
  }
  return edges;
}

/**
 * Attach one alert to the best matching incident (affinity + reopen horizon).
 * T-A6-CONST-04b/c/d semantics.
 */
export async function attachAlertToBestIncident(input: {
  tenantId: string;
  alert: ConstellateAlert;
  titleIfNew?: string;
}): Promise<{
  incidentId: string;
  attached: boolean;
  reopened: boolean;
  created: boolean;
  affinity: number;
}> {
  const cfg = loadConstellateConfig();
  const settings = {
    ...DEFAULT_AFFINITY,
    linkThreshold: cfg.linkThreshold,
    tauIpS: cfg.tauIpS,
    tauActorS: cfg.tauActorS,
  };
  const [antiEdges, stopKeys] = await Promise.all([
    listAntiEdges(input.tenantId),
    listStopEntityKeys(input.tenantId),
  ]);
  const stopSet = new Set(stopKeys);

  const candidates = await q<{
    id: string;
    status: string;
    closed_at: string | null;
    updated_at: string;
    last_alert_ts: string | null;
    entity_blob: unknown;
  }>(
    `SELECT i.id, i.status, i.closed_at, i.updated_at,
            (SELECT MAX(a.created_at) FROM incident_alerts ia
               JOIN runtime_alerts a ON a.id = ia.alert_id AND a.tenant_id = ia.tenant_id
              WHERE ia.incident_id = i.id AND ia.tenant_id = i.tenant_id) AS last_alert_ts,
            (SELECT COALESCE(json_agg(json_build_object('kind', ae.kind, 'value', ae.value)), '[]'::json)
               FROM incident_alerts ia2
               JOIN alert_entities ae ON ae.alert_id = ia2.alert_id AND ae.tenant_id = ia2.tenant_id
              WHERE ia2.incident_id = i.id AND ia2.tenant_id = i.tenant_id) AS entity_blob
       FROM incidents i
      WHERE i.tenant_id = $1
      ORDER BY i.updated_at DESC
      LIMIT 200`,
    [input.tenantId],
  );

  let best: { id: string; score: number; status: string; closedAt: number | null; shared: AffinityEntity[] } | null =
    null;
  const nowMs = Date.now();

  for (const c of candidates) {
    const closedAtMs = c.closed_at ? Date.parse(c.closed_at) : null;
    if (c.status === 'closed') {
      const closedRef = Number.isFinite(closedAtMs as number)
        ? (closedAtMs as number)
        : Date.parse(c.updated_at);
      if (!shouldReopenClosedIncident(closedRef, nowMs, cfg.reopenHorizonS)) continue;
    }
    const ents = Array.isArray(c.entity_blob)
      ? (c.entity_blob as AffinityEntity[])
      : typeof c.entity_blob === 'string'
        ? (JSON.parse(c.entity_blob) as AffinityEntity[])
        : [];
    const lastTs = c.last_alert_ts ? Date.parse(c.last_alert_ts) : Date.parse(c.updated_at);
    const aff = affinityBetween(input.alert.entities, ents, input.alert.ts, lastTs || nowMs, {
      stopSet,
      antiEdges,
      settings,
    });
    if (!shouldLink(aff, settings)) continue;
    if (!best || aff.score > best.score) {
      best = {
        id: c.id,
        score: aff.score,
        status: c.status,
        closedAt: closedAtMs,
        shared: aff.shared,
      };
    }
  }

  if (!best) {
    const created = await createIncidentFromAlerts({
      tenantId: input.tenantId,
      title: input.titleIfNew ?? `Incident for ${input.alert.id}`,
      alerts: [input.alert],
    });
    return {
      incidentId: created.id,
      attached: true,
      reopened: false,
      created: true,
      affinity: 0,
    };
  }

  let reopened = false;
  if (best.status === 'closed') {
    await exec(
      `UPDATE incidents SET status = 'open', closed_at = NULL, updated_at = $3
        WHERE tenant_id = $1 AND id = $2`,
      [input.tenantId, best.id, new Date().toISOString()],
    );
    reopened = true;
  }

  const linkedBy = linkedByPayload(best.shared.map((e) => entityKey(e.kind, e.value)));
  await exec(
    `INSERT INTO incident_alerts (tenant_id, incident_id, alert_id, linked_by)
     VALUES ($1,$2,$3,$4)
     ON CONFLICT DO NOTHING`,
    [input.tenantId, best.id, input.alert.id, linkedBy],
  );
  await exec(`UPDATE incidents SET updated_at = $3 WHERE tenant_id = $1 AND id = $2`, [
    input.tenantId,
    best.id,
    new Date().toISOString(),
  ]);

  return {
    incidentId: best.id,
    attached: true,
    reopened,
    created: false,
    affinity: best.score,
  };
}

export async function updateIncidentStatus(input: {
  tenantId: string;
  id: string;
  status: 'open' | 'investigating' | 'contained' | 'closed';
}) {
  const now = new Date().toISOString();
  if (input.status === 'closed') {
    await exec(
      `UPDATE incidents SET status = $3, closed_at = $4, updated_at = $4 WHERE tenant_id = $1 AND id = $2`,
      [input.tenantId, input.id, input.status, now],
    );
  } else {
    await exec(
      `UPDATE incidents SET status = $3, updated_at = $4 WHERE tenant_id = $1 AND id = $2`,
      [input.tenantId, input.id, input.status, now],
    );
  }
  return getIncident(input.tenantId, input.id);
}

export async function recordIncidentFeedback(input: {
  tenantId: string;
  incidentId: string;
  kind: 'merge' | 'split' | 'benign' | 'confirmed' | 'stop_entity';
  payload?: unknown;
  createdBy: string;
}) {
  const id = randomUUID();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO incident_feedback (id, tenant_id, incident_id, kind, payload, created_by, created_at)
     VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7)`,
    [id, input.tenantId, input.incidentId, input.kind, JSON.stringify(input.payload ?? {}), input.createdBy, now],
  );

  if (input.kind === 'split') {
    const payload = (input.payload ?? {}) as { a?: string; b?: string; left?: string; right?: string };
    const a = payload.a ?? payload.left;
    const b = payload.b ?? payload.right;
    if (a && b) {
      await exec(
        `INSERT INTO entity_anti_edges (id, tenant_id, a, b, reason, created_at)
         VALUES ($1,$2,$3,$4,$5,$6)`,
        [randomUUID(), input.tenantId, a, b, `split:${input.incidentId}`, now],
      );
    }
  }

  if (input.kind === 'stop_entity') {
    const payload = (input.payload ?? {}) as { kind?: string; key?: string; value?: string };
    const kind = payload.kind ?? 'address';
    const key = payload.key ?? payload.value;
    if (key) {
      await upsertEntity({
        tenantId: input.tenantId,
        kind,
        key,
        meta: { stop: true, entityKey: entityKey(kind, key) },
      });
    }
  }

  return { id, createdAt: now };
}
