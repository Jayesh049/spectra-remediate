/**
 * EDGEMAP control-plane store (Phase 3). HTTP event volume stays in ClickHouse/chdb.
 */
import { randomUUID } from 'node:crypto';
import { createHash } from 'node:crypto';
import { exec, q, q1 } from '../../db/client';
import { entitiesFromAlertDetail } from '../constellate/entitiesFromDetail';
import { discoverRoutes, edgemapFromFiles, openApiDrift } from './service';

export async function upsertOpenApiSpec(input: {
  tenantId: string;
  projectId: string;
  source: string;
  version?: string | null;
  document: unknown;
}): Promise<{ id: string; contentSha: string }> {
  const contentSha = createHash('sha256').update(JSON.stringify(input.document ?? {})).digest('hex');
  const id = randomUUID();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO openapi_specs (id, tenant_id, project_id, source, version, document, content_sha, created_at)
     VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8)`,
    [
      id,
      input.tenantId,
      input.projectId,
      input.source,
      input.version ?? null,
      JSON.stringify(input.document ?? {}),
      contentSha,
      now,
    ],
  );
  return { id, contentSha };
}

export async function listOpenApiSpecs(tenantId: string, projectId: string) {
  return q(
    `SELECT id, source, version, content_sha, created_at
       FROM openapi_specs WHERE tenant_id = $1 AND project_id = $2
       ORDER BY created_at DESC LIMIT 50`,
    [tenantId, projectId],
  );
}

export async function persistDriftEvents(input: {
  tenantId: string;
  projectId: string;
  drift: Array<{ kind: string; method: string; path: string; detail: string }>;
}): Promise<number> {
  const now = new Date().toISOString();
  let n = 0;
  for (const d of input.drift) {
    await exec(
      `INSERT INTO edgemap_drift_events (id, tenant_id, project_id, kind, detail, created_at)
       VALUES ($1,$2,$3,$4,$5::jsonb,$6)`,
      [
        randomUUID(),
        input.tenantId,
        input.projectId,
        d.kind,
        JSON.stringify({ method: d.method, path: d.path, detail: d.detail }),
        now,
      ],
    );
    n += 1;
  }
  return n;
}

export async function listDriftEvents(tenantId: string, projectId?: string) {
  if (projectId) {
    return q(
      `SELECT * FROM edgemap_drift_events WHERE tenant_id = $1 AND project_id = $2 ORDER BY created_at DESC LIMIT 200`,
      [tenantId, projectId],
    );
  }
  return q(
    `SELECT * FROM edgemap_drift_events WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 200`,
    [tenantId],
  );
}

export async function computeEdgemap(input: {
  tenantId: string;
  projectId: string;
  files: Record<string, string>;
  openapi?: { paths?: Record<string, Record<string, unknown>> } | null;
}) {
  const verdict = edgemapFromFiles(input.files);
  const routes = discoverRoutes(input.files);
  const drift = input.openapi ? openApiDrift(routes, input.openapi) : [];
  const id = randomUUID();
  const now = new Date().toISOString();
  const confidence = verdict.confidence ?? (verdict.kind === 'unknown' ? 0.2 : 0.8);
  await exec(
    `INSERT INTO edgemap_verdicts
       (id, tenant_id, project_id, endpoint_id, exposure_kind, confidence, evidence, computed_at, verdict)
     VALUES ($1,$2,$3,NULL,$4,$5,$6::jsonb,$7,$4)`,
    [
      id,
      input.tenantId,
      input.projectId,
      verdict.kind,
      confidence,
      JSON.stringify({ evidence: verdict.evidence, routeCount: routes.length, driftCount: drift.length }),
      now,
    ],
  );
  const driftPersisted = drift.length
    ? await persistDriftEvents({ tenantId: input.tenantId, projectId: input.projectId, drift })
    : 0;
  return { id, ...verdict, confidence, routes, drift, driftPersisted, computedAt: now };
}

export async function listEdgemapVerdicts(tenantId: string, projectId?: string) {
  if (projectId) {
    return q(
      `SELECT * FROM edgemap_verdicts WHERE tenant_id = $1 AND project_id = $2 ORDER BY computed_at DESC LIMIT 100`,
      [tenantId, projectId],
    );
  }
  return q(
    `SELECT * FROM edgemap_verdicts WHERE tenant_id = $1 ORDER BY computed_at DESC LIMIT 100`,
    [tenantId],
  );
}

export async function listRuntimeAlerts(tenantId: string, opts?: { suppressed?: boolean }) {
  if (opts?.suppressed === false) {
    return q(
      `SELECT * FROM runtime_alerts WHERE tenant_id = $1 AND suppressed = false ORDER BY created_at DESC LIMIT 100`,
      [tenantId],
    );
  }
  return q(
    `SELECT * FROM runtime_alerts WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 100`,
    [tenantId],
  );
}

export async function createRuntimeAlert(input: {
  tenantId: string;
  projectId?: string | null;
  endpointId?: string | null;
  ruleId: string;
  severity: string;
  title: string;
  detail?: unknown;
}) {
  const id = randomUUID();
  const now = new Date().toISOString();
  const detail = input.detail ?? {};
  await exec(
    `INSERT INTO runtime_alerts
       (id, tenant_id, project_id, endpoint_id, rule_id, severity, title, detail, suppressed, created_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,false,$9)`,
    [
      id,
      input.tenantId,
      input.projectId ?? null,
      input.endpointId ?? null,
      input.ruleId,
      input.severity,
      input.title,
      JSON.stringify(detail),
      now,
    ],
  );
  const entities = entitiesFromAlertDetail(detail);
  for (const e of entities) {
    await exec(
      `INSERT INTO alert_entities (id, tenant_id, alert_id, kind, value)
       VALUES ($1,$2,$3,$4,$5)`,
      [randomUUID(), input.tenantId, id, e.kind, e.value],
    );
  }
  return { id, createdAt: now };
}

export async function setRuntimeAlertSuppressed(input: {
  tenantId: string;
  alertId: string;
  suppressed: boolean;
}) {
  const changed = await exec(
    `UPDATE runtime_alerts SET suppressed = $3
      WHERE tenant_id = $1 AND id = $2`,
    [input.tenantId, input.alertId, input.suppressed],
  );
  return changed > 0;
}

export async function mintIngestKey(input: {
  tenantId: string;
  environment?: string;
  label?: string;
  rawKey: string;
}) {
  const id = randomUUID();
  const now = new Date().toISOString();
  const tokenHmac = createHash('sha256').update(input.rawKey).digest('hex');
  const name = input.label || input.environment || 'ingest';
  await exec(
    `INSERT INTO ingest_keys (id, tenant_id, name, token_hmac, revoked_at, created_at)
     VALUES ($1,$2,$3,$4,NULL,$5)`,
    [id, input.tenantId, name, tokenHmac, now],
  );
  return { id, keyHash: tokenHmac, createdAt: now };
}

export async function listIngestKeys(tenantId: string) {
  return q(
    `SELECT id, name AS label, revoked_at, created_at FROM ingest_keys WHERE tenant_id = $1 ORDER BY created_at DESC`,
    [tenantId],
  );
}

/**
 * Pre-tenant lookup via SECURITY DEFINER function (ingest has no session yet).
 * Prefer wrapping in withoutTenant when the caller is outside a tenant scope.
 */
export async function lookupIngestKeyByHash(keyHash: string) {
  return q1<{ id: string; tenant_id: string; name: string }>(
    `SELECT id, tenant_id, name FROM lookup_ingest_key($1::text)`,
    [keyHash],
  );
}
