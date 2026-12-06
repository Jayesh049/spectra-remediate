/**
 * Phase 2 Slice D closeout + Phases 3–8 console/API surface.
 * Every authenticated route runs inside the per-request tenant transaction.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { exec, q, q1 } from '../db/client';
import { getBillingAccount, ensureBillingAccount } from '../services/billing/accounts';
import { EntitlementError, requireEntitlement } from '../services/billing/entitlements';
import {
  assignOwnership,
  getOwnership,
  getSlaPolicy,
  listOwnership,
  upsertSlaPolicy,
  ownershipFromCodeOwners,
} from '../services/ownership/store';
import { runSlaSweep } from '../services/ownership/slaSweep';
import {
  computeEdgemap,
  listDriftEvents,
  createRuntimeAlert,
  listEdgemapVerdicts,
  listIngestKeys,
  listOpenApiSpecs,
  listRuntimeAlerts,
  mintIngestKey,
  setRuntimeAlertSuppressed,
  upsertOpenApiSpec,
} from '../services/edgemap/store';
import { detectEvents, type RuntimeEvent } from '../services/edgemap/detectors';
import { trafficSummary } from '../services/traffic/ingest';
import { getTelemetryStore } from '../services/traffic/telemetryStore';
import { listPulseBaselines, upsertPulseBaselines } from '../services/edgemap/pulse';
import {
  attachAlertToBestIncident,
  createIncidentFromAlerts,
  getIncident,
  listEntities,
  listIncidentAlerts,
  listIncidentFeedback,
  listIncidents,
  loadConstellateAlerts,
  recordIncidentFeedback,
  updateIncidentStatus,
  upsertEntity,
  walkEntityNeighborhood,
} from '../services/constellate/store';
import {
  completeAgentRun,
  getAgentRun,
  listAgentRuns,
  listToolCalls,
  listTools,
  recordToolCall,
  resumeAfterApproval,
  resumePausedRun,
  runPlannedInvestigate,
  runScriptedInvestigate,
  startAgentRun,
} from '../services/agent/store';
import {
  createApproval,
  decideApproval,
  decideSecondApproval,
  getApproval,
  listApprovals,
} from '../services/seal/approvals';
import {
  addProtectedTarget,
  applyExecution,
  getResponseSettings,
  listChangeRecords,
  listExecutions,
  listPlaybooks,
  listProtectedTargets,
  planExecution,
  savePlaybook,
  setKillSwitch,
} from '../services/response/store';
import {
  addVerifiedDomain,
  createCustomRole,
  createSession,
  createTeam,
  getTenantEnterprise,
  listAuditAnchors,
  listCustomRoles,
  listRunners,
  listScimTokens,
  listSessions,
  listTeams,
  listVerifiedDomains,
  mintScimToken,
  recordAuditAnchor,
  registerRunner,
  revokeScimToken,
  revokeSession,
  setDomainEnforceSso,
  updateTenantEnterprise,
} from '../services/enterprise/store';
import { domainTxtInstruction, verifyTenantDomainDns } from '../services/enterprise/domainDns';
import { bindRole, listRoleBindings } from '../services/enterprise/scopedRbac';
import {
  buildPollEnvelope,
  generateRunnerBearer,
  mintRunnerPollToken,
  revokeRunnerToken,
} from '../services/enterprise/runnerPoll';
import {
  assertCorporateIsolation,
  assertFinanceRoleAccess,
  diligenceScriptHooks,
  grantCatalogue,
  hydrateChecklist,
} from '../services/exit/metricsGate';
import { getTenantAiPolicy, upsertTenantAiPolicy } from '../services/ai/gateway';

function errStatus(e: unknown): number {
  if (e && typeof e === 'object' && 'status' in e && typeof (e as { status: unknown }).status === 'number') {
    return (e as { status: number }).status;
  }
  return 400;
}

export async function registerPlatformRoutes(app: FastifyInstance) {
  const auth = { preHandler: [app.authenticate] };

  // ── Slice D: ownership / SLA / billing ─────────────────────────────────
  app.get('/platform/ownership', auth, async (req) => ({
    ownership: await listOwnership(req.user.tenantId),
  }));

  app.get('/platform/ownership/:findingId', auth, async (req) => {
    const { findingId } = req.params as { findingId: string };
    return { ownership: await getOwnership(req.user.tenantId, findingId) };
  });

  app.put('/platform/ownership/:findingId', auth, async (req) => {
    const { findingId } = req.params as { findingId: string };
    const body = (req.body ?? {}) as { ownerHandle?: string; source?: 'manual' | 'codeowners' | 'committer_fallback' };
    if (!body.ownerHandle) return { error: 'ownerHandle required' };
    return assignOwnership({
      tenantId: req.user.tenantId,
      findingId,
      ownerHandle: body.ownerHandle,
      source: body.source ?? 'manual',
    });
  });

  app.post('/platform/ownership/:findingId/from-codeowners', auth, async (req, reply) => {
    const { findingId } = req.params as { findingId: string };
    const body = (req.body ?? {}) as { filePath?: string; codeownersText?: string };
    if (!body.filePath || !body.codeownersText) {
      return reply.code(400).send({ error: 'filePath and codeownersText required' });
    }
    const result = await ownershipFromCodeOwners({
      tenantId: req.user.tenantId,
      findingId,
      filePath: body.filePath,
      codeownersText: body.codeownersText,
    });
    if (!result) return reply.code(404).send({ error: 'No CODEOWNERS match' });
    return result;
  });

  app.get('/platform/sla', auth, async (req) => ({
    policy: (await getSlaPolicy(req.user.tenantId)) ?? { act_days: 7, attend_days: 30 },
  }));

  app.put('/platform/sla', auth, async (req) => {
    const body = (req.body ?? {}) as {
      actDays?: number;
      attendDays?: number;
      trackStarDays?: number | null;
      trackDays?: number | null;
    };
    return {
      policy: await upsertSlaPolicy({
        tenantId: req.user.tenantId,
        ...body,
      }),
    };
  });

  app.post('/platform/sla/sweep', auth, async (req) => ({
    sweep: await runSlaSweep(req.user.tenantId),
  }));

  app.get('/platform/integrations', auth, async (req) => ({
    integrations: await q(
      `SELECT id, provider, created_at FROM tenant_integrations WHERE tenant_id = $1 ORDER BY created_at DESC`,
      [req.user.tenantId],
    ),
  }));

  /** Create/replace a Jira or Slack integration (config stored as opaque stub; live HTTP is a Fake double). */
  app.post('/platform/integrations', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { provider?: string; config?: unknown };
    if (body.provider !== 'jira' && body.provider !== 'slack') {
      return reply.code(400).send({ error: 'provider must be jira or slack' });
    }
    try {
      await requireEntitlement(req.user.tenantId, body.provider);
    } catch (e) {
      if (e instanceof EntitlementError) {
        return reply.code(e.status).send({ error: e.message, code: e.code, plan: e.plan, feature: e.feature });
      }
      throw e;
    }
    const now = new Date().toISOString();
    const id = randomUUID();
    const webhookToken = `wh_${randomBytes(24).toString('hex')}`;
    // Honest stub: Fake adapter config — no live Jira/Slack network from this route.
    const configEnc = Buffer.from(JSON.stringify(body.config ?? { fake: true })).toString('base64');
    await exec(
      `INSERT INTO tenant_integrations (id, tenant_id, provider, config_enc, webhook_token, created_at)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (tenant_id, provider) DO UPDATE
         SET config_enc = EXCLUDED.config_enc, webhook_token = EXCLUDED.webhook_token, created_at = EXCLUDED.created_at`,
      [id, req.user.tenantId, body.provider, configEnc, webhookToken, now],
    );
    const row = await q1(
      `SELECT id, provider, created_at FROM tenant_integrations WHERE tenant_id = $1 AND provider = $2`,
      [req.user.tenantId, body.provider],
    );
    return { integration: row, webhookToken };
  });

  app.get('/platform/billing', auth, async (req) => {
    const account = (await getBillingAccount(req.user.tenantId)) ?? (await ensureBillingAccount({ tenantId: req.user.tenantId }));
    return { account };
  });

  app.get('/platform/ai-policy', auth, async (req) => ({
    policy: await getTenantAiPolicy(req.user.tenantId),
  }));

  app.put('/platform/ai-policy', auth, async (req) => {
    const body = (req.body ?? {}) as {
      llmEnabled?: boolean;
      debugRetainPrompts?: boolean;
      preferredModelClass?: 'small' | 'large';
    };
    return {
      policy: await upsertTenantAiPolicy({
        tenantId: req.user.tenantId,
        llmEnabled: body.llmEnabled,
        debugRetainPrompts: body.debugRetainPrompts,
        preferredModelClass: body.preferredModelClass,
      }),
    };
  });

  // ── Phase 3: EDGEMAP / alerts / ingest ─────────────────────────────────
  app.get('/platform/edgemap', auth, async (req) => {
    const query = req.query as { projectId?: string };
    const { phase3PartnerGates } = await import('../services/traffic/partnerGates');
    return {
      verdicts: await listEdgemapVerdicts(req.user.tenantId, query.projectId),
      partnerGates: phase3PartnerGates(),
      phaseStatus: 'built' as const,
      waiverNote:
        'Phase 3 Built via human waiver 2026-12-06 — live CH soak / collector / production FP deferred; eng stubs stay non-claiming.',
    };
  });

  app.get('/platform/edgemap/drift', auth, async (req) => {
    const query = req.query as { projectId?: string };
    return { drift: await listDriftEvents(req.user.tenantId, query.projectId) };
  });

  app.post('/platform/edgemap/compute', auth, async (req) => {
    const body = (req.body ?? {}) as {
      projectId?: string;
      files?: Record<string, string>;
      openapi?: { paths?: Record<string, Record<string, unknown>> };
      openApiDocument?: { paths?: Record<string, Record<string, unknown>> };
    };
    if (!body.projectId) return { error: 'projectId required' };
    const result = await computeEdgemap({
      tenantId: req.user.tenantId,
      projectId: body.projectId,
      files: body.files ?? {},
      openapi: body.openapi ?? body.openApiDocument ?? null,
    });
    // { verdict fields spread, routes, drift? } — keep flat shape for existing clients.
    return {
      id: result.id,
      verdict: { kind: result.kind, confidence: result.confidence, evidence: result.evidence },
      kind: result.kind,
      confidence: result.confidence,
      evidence: result.evidence,
      routes: result.routes,
      ...(result.drift?.length ? { drift: result.drift } : {}),
      driftPersisted: result.driftPersisted ?? 0,
      computedAt: result.computedAt,
    };
  });

  app.get('/platform/openapi', auth, async (req) => {
    const query = req.query as { projectId?: string };
    if (!query.projectId) return { specs: [] };
    return { specs: await listOpenApiSpecs(req.user.tenantId, query.projectId) };
  });

  app.post('/platform/openapi', auth, async (req, reply) => {
    const body = (req.body ?? {}) as {
      projectId?: string;
      source?: string;
      version?: string;
      document?: unknown;
    };
    if (!body.projectId || !body.document) {
      return reply.code(400).send({ error: 'projectId and document required' });
    }
    return upsertOpenApiSpec({
      tenantId: req.user.tenantId,
      projectId: body.projectId,
      source: body.source ?? 'upload',
      version: body.version,
      document: body.document,
    });
  });

  app.get('/platform/pulse', auth, async (req) => {
    const query = req.query as { projectId?: string };
    if (!query.projectId) return { baselines: [] };
    return { baselines: await listPulseBaselines(req.user.tenantId, query.projectId) };
  });

  app.post('/platform/pulse/refresh', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { projectId?: string };
    if (!body.projectId) return reply.code(400).send({ error: 'projectId required' });
    if (process.env.ALG_ROUTE_PULSE_ENABLED !== '1' && process.env.NODE_ENV === 'production') {
      return reply.code(403).send({ error: 'ALG_ROUTE_PULSE_ENABLED is off' });
    }
    return upsertPulseBaselines({
      tenantId: req.user.tenantId,
      projectId: body.projectId,
      store: getTelemetryStore(),
    });
  });

  app.get('/platform/alerts', auth, async (req) => ({
    alerts: await listRuntimeAlerts(req.user.tenantId, { suppressed: false }),
  }));

  app.post('/platform/alerts', auth, async (req, reply) => {
    const body = (req.body ?? {}) as {
      projectId?: string;
      ruleId?: string;
      severity?: string;
      title?: string;
      detail?: unknown;
    };
    if (!body.ruleId || !body.title) return reply.code(400).send({ error: 'ruleId and title required' });
    return createRuntimeAlert({
      tenantId: req.user.tenantId,
      projectId: body.projectId,
      ruleId: body.ruleId,
      severity: body.severity ?? 'medium',
      title: body.title,
      detail: body.detail,
    });
  });

  app.patch('/platform/alerts/:id', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { suppressed?: boolean };
    if (typeof body.suppressed !== 'boolean') {
      return reply.code(400).send({ error: 'suppressed boolean required' });
    }
    const ok = await setRuntimeAlertSuppressed({
      tenantId: req.user.tenantId,
      alertId: id,
      suppressed: body.suppressed,
    });
    if (!ok) return reply.code(404).send({ error: 'Not found' });
    return { id, suppressed: body.suppressed };
  });

  app.post('/platform/alerts/detect', auth, async (req, reply) => {
    const body = (req.body ?? {}) as {
      projectId?: string;
      events?: RuntimeEvent[];
      persist?: boolean;
      windowMs?: number;
      threshold?: number;
    };
    if (!Array.isArray(body.events)) {
      return reply.code(400).send({ error: 'events array required' });
    }
    const hits = detectEvents(body.events, {
      windowMs: body.windowMs,
      threshold: body.threshold,
    });
    const created: Array<{ id: string; ruleId: string }> = [];
    if (body.persist !== false) {
      for (const hit of hits) {
        const row = await createRuntimeAlert({
          tenantId: req.user.tenantId,
          projectId: body.projectId,
          ruleId: hit.ruleId,
          severity: hit.severity,
          title: hit.title,
          detail: hit.detail,
        });
        created.push({ id: row.id, ruleId: hit.ruleId });
      }
    }
    return { hits, created };
  });

  app.get('/platform/ingest-keys', auth, async (req) => ({
    keys: await listIngestKeys(req.user.tenantId),
  }));

  app.post('/platform/ingest-keys', auth, async (req) => {
    const body = (req.body ?? {}) as { environment?: string; label?: string };
    const rawKey = `sk_ingest_${randomBytes(24).toString('hex')}`;
    const created = await mintIngestKey({
      tenantId: req.user.tenantId,
      environment: body.environment,
      label: body.label,
      rawKey,
    });
    return { ...created, rawKey };
  });

  /** Stripped traffic rollup for Settings / EDGEMAP UI (never includes bodies or credentials). */
  app.get('/platform/traffic/summary', auth, async (req) => {
    const query = req.query as { projectId?: string; limit?: string };
    const limit = query.limit && /^\d+$/.test(query.limit) ? Math.min(Number(query.limit), 500) : 50;
    return trafficSummary(req.user.tenantId, query.projectId ?? null, limit);
  });

  // ── Phase 4: incidents / entities ──────────────────────────────────────
  app.get('/platform/entities', auth, async (req) => {
    const { phase4PartnerGates } = await import('../services/constellate/partnerGates');
    return {
      entities: await listEntities(req.user.tenantId),
      partnerGates: phase4PartnerGates(),
      phaseStatus: 'built' as const,
      waiverNote:
        'Phase 4 Built via human waiver 2026-12-05 — partner time-saved letter / partner ≥10:1 compression deferred; eng stubs stay non-claiming; T-P4-GR-05 synthetic Met.',
    };
  });

  /** Bounded neighbourhood walk (WP-4.2). Query: maxDepth, fanout, maxRows. */
  app.get('/platform/entities/:id/neighborhood', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const query = req.query as { maxDepth?: string; fanout?: string; maxRows?: string };
    const maxDepth = query.maxDepth && /^\d+$/.test(query.maxDepth) ? Number(query.maxDepth) : 2;
    const fanout = query.fanout && /^\d+$/.test(query.fanout) ? Number(query.fanout) : 10;
    const maxRows = query.maxRows && /^\d+$/.test(query.maxRows) ? Number(query.maxRows) : 500;
    const hits = await walkEntityNeighborhood({
      tenantId: req.user.tenantId,
      startEntityId: id,
      maxDepth: Math.min(maxDepth, 5),
      fanout: Math.min(fanout, 50),
      maxRows: Math.min(maxRows, 2000),
    });
    return reply.send({ start: id, neighborhood: hits });
  });

  /** Mark an entity as stop (never glue alerts on this alone). */
  app.post('/platform/entities/stop', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { kind?: string; key?: string; label?: string };
    if (!body.key?.trim()) return reply.code(400).send({ error: 'key required' });
    const kind = (body.kind ?? 'address').trim() || 'address';
    const key = body.key.trim();
    const id = await upsertEntity({
      tenantId: req.user.tenantId,
      kind,
      key,
      label: body.label,
      stop: true,
      meta: { stop: true, entityKey: `${kind}:${key}` },
    });
    return reply.code(201).send({ id, kind, key, stop: true });
  });

  app.get('/platform/incidents', auth, async (req) => {
    const { phase4PartnerGates } = await import('../services/constellate/partnerGates');
    return {
      incidents: await listIncidents(req.user.tenantId),
      partnerGates: phase4PartnerGates(),
      phaseStatus: 'built' as const,
      waiverNote:
        'Phase 4 Built via human waiver 2026-12-05 — partner time-saved letter / partner ≥10:1 compression deferred; eng stubs stay non-claiming; T-P4-GR-05 synthetic Met.',
    };
  });

  app.get('/platform/incidents/:id', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const incident = await getIncident(req.user.tenantId, id);
    if (!incident) return reply.code(404).send({ error: 'Not found' });
    const { phase4PartnerGates } = await import('../services/constellate/partnerGates');
    const [alerts, feedback] = await Promise.all([
      listIncidentAlerts(req.user.tenantId, id),
      listIncidentFeedback(req.user.tenantId, id),
    ]);
    return {
      incident,
      alerts,
      feedback,
      partnerGates: phase4PartnerGates(),
      phaseStatus: 'built' as const,
      waiverNote:
        'Phase 4 Built via human waiver 2026-12-05 — partner time-saved letter / partner ≥10:1 compression deferred; eng stubs stay non-claiming; T-P4-GR-05 synthetic Met.',
    };
  });

  app.post('/platform/incidents', auth, async (req, reply) => {
    const body = (req.body ?? {}) as {
      title?: string;
      alertIds?: string[];
      narrative?: string;
    };
    if (!body.title) return reply.code(400).send({ error: 'title required' });
    const alertIds = body.alertIds ?? [];
    const alerts = await loadConstellateAlerts(req.user.tenantId, alertIds);
    // Preserve ids even when runtime_alerts rows are missing (manual / test bags).
    const known = new Set(alerts.map((a) => a.id));
    for (const id of alertIds) {
      if (!known.has(id)) alerts.push({ id, entities: [], ts: Date.now() });
    }
    return createIncidentFromAlerts({
      tenantId: req.user.tenantId,
      title: body.title,
      alerts,
      narrative: body.narrative,
    });
  });

  /** Incremental attach (late alert / closed reopen within horizon). */
  app.post('/platform/incidents/attach', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { alertId?: string; titleIfNew?: string };
    if (!body.alertId?.trim()) return reply.code(400).send({ error: 'alertId required' });
    const loaded = await loadConstellateAlerts(req.user.tenantId, [body.alertId.trim()]);
    const alert = loaded[0] ?? { id: body.alertId.trim(), entities: [], ts: Date.now() };
    const result = await attachAlertToBestIncident({
      tenantId: req.user.tenantId,
      alert,
      titleIfNew: body.titleIfNew,
    });
    return reply.code(200).send(result);
  });

  app.patch('/platform/incidents/:id', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { status?: 'open' | 'investigating' | 'contained' | 'closed' };
    if (!body.status) return reply.code(400).send({ error: 'status required' });
    return { incident: await updateIncidentStatus({ tenantId: req.user.tenantId, id, status: body.status }) };
  });

  app.post('/platform/incidents/:id/feedback', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as {
      kind?: 'merge' | 'split' | 'benign' | 'confirmed' | 'stop_entity';
      payload?: unknown;
    };
    if (!body.kind) return reply.code(400).send({ error: 'kind required' });
    if (body.kind === 'split') {
      const payload = (body.payload ?? {}) as { a?: string; b?: string; left?: string; right?: string };
      const a = payload.a ?? payload.left;
      const b = payload.b ?? payload.right;
      if (!a?.trim() || !b?.trim()) {
        return reply.code(400).send({ error: 'split requires payload.a and payload.b entity keys' });
      }
    }
    if (body.kind === 'stop_entity') {
      const payload = (body.payload ?? {}) as { key?: string; value?: string };
      if (!(payload.key ?? payload.value)?.trim()) {
        return reply.code(400).send({ error: 'stop_entity requires payload.key' });
      }
    }
    return recordIncidentFeedback({
      tenantId: req.user.tenantId,
      incidentId: id,
      kind: body.kind,
      payload: body.payload,
      createdBy: req.user.id,
    });
  });

  // ── Phase 5: agent ─────────────────────────────────────────────────────
  app.get('/platform/agent/tools', auth, async () => {
    const { phase5PartnerGates } = await import('../services/agent/partnerGates');
    return {
      tools: listTools(),
      limits: { maxSteps: 12, maxCostUsd: 0.5, maxRepeats: 2 },
      partnerGates: phase5PartnerGates(),
      phaseStatus: 'built' as const,
      waiverNote:
        'Phase 5 Built via human waiver 2026-12-06 — weekly partner use / live MCP adoption deferred; eng stubs stay non-claiming.',
    };
  });

  app.get('/platform/agent/runs', auth, async (req) => ({
    runs: await listAgentRuns(req.user.tenantId),
  }));

  app.post('/platform/agent/runs', auth, async (req) => {
    const body = (req.body ?? {}) as { incidentId?: string };
    return startAgentRun({
      tenantId: req.user.tenantId,
      createdBy: req.user.id,
      incidentId: body.incidentId,
    });
  });

  app.get('/platform/agent/runs/:id', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const run = await getAgentRun(req.user.tenantId, id);
    if (!run) return reply.code(404).send({ error: 'Not found' });
    const tools = await listToolCalls(req.user.tenantId, id);
    return { run, tools, catalog: listTools() };
  });

  app.post('/platform/agent/runs/:id/tools', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as {
      tier?: 'READ' | 'PROPOSE' | 'ACT';
      toolName?: string;
      args?: unknown;
      provenanceText?: string;
    };
    if (!body.toolName) {
      return reply.code(400).send({ error: 'toolName required' });
    }
    try {
      // WP-5.9: costUsd from clients is ignored; store applies server tariffs.
      return await recordToolCall({
        tenantId: req.user.tenantId,
        runId: id,
        createdBy: req.user.id,
        tier: body.tier,
        toolName: body.toolName,
        args: body.args,
        provenanceText: body.provenanceText,
      });
    } catch (e) {
      return reply.code(errStatus(e)).send({
        error: e instanceof Error ? e.message : String(e),
        code: (e as { code?: string }).code,
      });
    }
  });

  app.post('/platform/agent/runs/:id/investigate', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as {
      mode?: 'scripted' | 'heuristic' | 'llm';
      steps?: Array<{ toolName?: string; args?: unknown; provenanceText?: string }>;
    };
    const mode = body.mode ?? (body.steps?.length ? 'scripted' : 'heuristic');
    try {
      if (mode === 'heuristic' || mode === 'llm') {
        return await runPlannedInvestigate({
          tenantId: req.user.tenantId,
          runId: id,
          createdBy: req.user.id,
          mode,
        });
      }
      const steps = (body.steps ?? [])
        .filter((s) => typeof s?.toolName === 'string' && s.toolName)
        .map((s) => ({
          toolName: s.toolName as string,
          args: s.args,
          provenanceText: s.provenanceText,
        }));
      return await runScriptedInvestigate({
        tenantId: req.user.tenantId,
        runId: id,
        createdBy: req.user.id,
        steps,
      });
    } catch (e) {
      return reply.code(errStatus(e)).send({
        error: e instanceof Error ? e.message : String(e),
        code: (e as { code?: string }).code,
      });
    }
  });

  app.post('/platform/agent/runs/:id/resume-budget', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { extendSteps?: number; extendCostUsd?: number };
    try {
      const run = await resumePausedRun({
        tenantId: req.user.tenantId,
        runId: id,
        extendSteps: body.extendSteps,
        extendCostUsd: body.extendCostUsd,
      });
      return { run };
    } catch (e) {
      return reply.code(errStatus(e)).send({
        error: e instanceof Error ? e.message : String(e),
        code: (e as { code?: string }).code,
      });
    }
  });

  app.post('/platform/agent/runs/:id/resume', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { approvalId?: string; tokenHmac?: string };
    if (!body.approvalId || !body.tokenHmac) {
      return reply.code(400).send({ error: 'approvalId and tokenHmac required' });
    }
    try {
      return await resumeAfterApproval({
        tenantId: req.user.tenantId,
        runId: id,
        approvalId: body.approvalId,
        tokenHmac: body.tokenHmac,
        resumedBy: req.user.id,
      });
    } catch (e) {
      return reply.code(errStatus(e)).send({
        error: e instanceof Error ? e.message : String(e),
        code: (e as { code?: string }).code,
      });
    }
  });

  app.post('/platform/agent/runs/:id/complete', auth, async (req) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { state?: 'completed' | 'cancelled' | 'failed' };
    return { run: await completeAgentRun(req.user.tenantId, id, body.state ?? 'completed') };
  });

  // ── Approvals (SEAL) ───────────────────────────────────────────────────
  app.get('/platform/approvals', auth, async (req) => {
    const query = req.query as { status?: string };
    const status = query.status as 'pending' | 'approved' | 'rejected' | 'consumed' | 'expired' | undefined;
    return { approvals: await listApprovals(req.user.tenantId, status) };
  });

  app.get('/platform/approvals/:id', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const approval = await getApproval(req.user.tenantId, id);
    if (!approval) return reply.code(404).send({ error: 'Not found' });
    return { approval };
  });

  app.post('/platform/approvals', auth, async (req, reply) => {
    const body = (req.body ?? {}) as {
      sourceType?: 'agent' | 'playbook' | 'shield';
      sourceId?: string;
      args?: unknown;
      actionTier?: 'contain' | 'block';
    };
    if (!body.sourceType || !body.sourceId) {
      return reply.code(400).send({ error: 'sourceType and sourceId required' });
    }
    const actionTier = body.actionTier ?? 'contain';
    return createApproval({
      tenantId: req.user.tenantId,
      sourceType: body.sourceType,
      sourceId: body.sourceId,
      args: body.args,
      actionTier,
      requestedBy: req.user.id,
      reauthRequired: actionTier === 'block',
    });
  });

  app.post('/platform/approvals/:id/decide', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { decision?: 'approved' | 'rejected' };
    if (!body.decision) return reply.code(400).send({ error: 'decision required' });
    try {
      return {
        approval: await decideApproval({
          tenantId: req.user.tenantId,
          id,
          decidedBy: req.user.id,
          decision: body.decision,
          deciderRole: req.user.role,
        }),
      };
    } catch (e) {
      return reply.code(errStatus(e)).send({ error: e instanceof Error ? e.message : String(e) });
    }
  });

  app.post('/platform/approvals/:id/second-decide', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    try {
      return {
        approval: await decideSecondApproval({
          tenantId: req.user.tenantId,
          id,
          decidedBy: req.user.id,
        }),
      };
    } catch (e) {
      return reply.code(errStatus(e)).send({ error: e instanceof Error ? e.message : String(e) });
    }
  });

  // ── Phase 6: response ──────────────────────────────────────────────────
  app.get('/platform/response/game-day', auth, async () => {
    const { gameDaySummary, listGameDayLog } = await import('../services/response/gameDayLog');
    const { phase6PartnerGates } = await import('../services/response/partnerGates');
    return {
      summary: gameDaySummary(),
      entries: listGameDayLog(),
      partnerGates: phase6PartnerGates(),
      phaseStatus: 'built' as const,
      waiverNote:
        'Phase 6 Built via human waiver 2026-12-05 — partner two-week dry run / staging game-day evidence deferred; eng stubs stay non-claiming.',
      note: 'Eng stub log — partner dry-run + game-day evidence still recommended.',
    };
  });

  /** Append an eng-stub exercise (does not claim partner sign-off). */
  app.get('/platform/response/dry-run-ledger', auth, async () => {
    const { dryRunLedgerSummary, listDryRunLedger } = await import('../services/response/dryRunLedger');
    return {
      summary: dryRunLedgerSummary(),
      entries: listDryRunLedger(),
      note: 'Eng ledger stub — T-P6-DR-01 partner two-week dry run remains recommended evidence.',
    };
  });

  /** Partner archive export — partnerExitClaim always false. */
  app.get('/platform/response/dry-run-ledger/export', auth, async (req, reply) => {
    const { dryRunLedgerExport } = await import('../services/response/dryRunLedger');
    const query = req.query as { format?: string };
    const pack = dryRunLedgerExport();
    if (query.format === 'csv') {
      return reply
        .header('content-type', 'text/csv; charset=utf-8')
        .header('content-disposition', 'attachment; filename="dry-run-ledger.csv"')
        .send(pack.csv);
    }
    return pack;
  });

  app.post('/platform/response/dry-run-ledger', auth, async (req, reply) => {
    const body = (req.body ?? {}) as {
      planId?: string;
      vote?: string;
      reason?: string;
      source?: 'eng-console' | 'eng-api';
    };
    try {
      const { recordDryRunVote, dryRunLedgerSummary, listDryRunLedger } = await import(
        '../services/response/dryRunLedger'
      );
      const entry = recordDryRunVote({
        planId: body.planId ?? '',
        vote: body.vote as 'agree' | 'disagree',
        reason: body.reason,
        source: body.source === 'eng-console' ? 'eng-console' : 'eng-api',
      });
      return { entry, summary: dryRunLedgerSummary(), entries: listDryRunLedger() };
    } catch (e) {
      return reply.code(errStatus(e)).send({
        error: e instanceof Error ? e.message : String(e),
        code: (e as { code?: string }).code,
      });
    }
  });

  app.post('/platform/response/game-day', auth, async (req, reply) => {
    const body = (req.body ?? {}) as {
      scenarioId?: string;
      mode?: 'dry_run' | 'live';
      killSwitchEngaged?: boolean;
      unapprovedApplies?: number;
      rollbackOk?: boolean;
      note?: string;
    };
    if (!body.scenarioId?.trim()) return reply.code(400).send({ error: 'scenarioId required' });
    const { recordGameDay, gameDaySummary, listGameDayLog } = await import('../services/response/gameDayLog');
    const entry = recordGameDay({
      scenarioId: body.scenarioId.trim(),
      mode: body.mode === 'live' ? 'live' : 'dry_run',
      killSwitchEngaged: Boolean(body.killSwitchEngaged),
      unapprovedApplies: Math.max(0, Number(body.unapprovedApplies) || 0),
      // Explicit opt-in only — omitted must not fabricate rollback success.
      rollbackOk: body.rollbackOk === true,
      note: body.note ?? 'eng stub exercise',
    });
    return { entry, summary: gameDaySummary(), entries: listGameDayLog() };
  });

  app.get('/platform/response/settings', auth, async (req) => ({
    settings: await getResponseSettings(req.user.tenantId),
  }));

  /** WP-6.3 eng stub — in-memory page-on-call log (rate-limit halt). */
  app.get('/platform/response/pages', auth, async (req) => {
    const { listPages } = await import('../services/response/rateLimits');
    return {
      pages: listPages(req.user.tenantId),
      note: 'Eng page stub — Phase 6 Built via waiver; partner game-day rate-limit exercise remains diligence-recommended.',
    };
  });

  app.put('/platform/response/kill-switch', auth, async (req) => {
    const body = (req.body ?? {}) as { enabled?: boolean };
    const enabled = Boolean(body.enabled);
    const settings = await setKillSwitch(req.user.tenantId, enabled);
    // Real undo path: only record rollbackOk when kill actually undid expiring changes.
    if (enabled && Number((settings as { undone?: number }).undone ?? 0) > 0) {
      try {
        const { recordGameDay } = await import('../services/response/gameDayLog');
        recordGameDay({
          scenarioId: `kill-undo:${req.user.tenantId}`,
          mode: 'live',
          killSwitchEngaged: true,
          unapprovedApplies: 0,
          rollbackOk: true,
          note: `auto from kill switch undo (undone=${(settings as { undone?: number }).undone})`,
        });
      } catch {
        /* log is best-effort */
      }
    }
    return { settings };
  });

  app.get('/platform/response/playbooks', auth, async (req) => ({
    playbooks: await listPlaybooks(req.user.tenantId),
  }));

  app.post('/platform/response/playbooks', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { name?: string; body?: unknown };
    if (!body.name) return reply.code(400).send({ error: 'name required' });
    try {
      return await savePlaybook({
        tenantId: req.user.tenantId,
        name: body.name,
        body: body.body ?? {},
        createdBy: req.user.id,
      });
    } catch (e) {
      return reply.code(errStatus(e)).send({
        error: e instanceof Error ? e.message : String(e),
        code: (e as { code?: string }).code,
      });
    }
  });

  app.get('/platform/response/executions', auth, async (req) => ({
    executions: await listExecutions(req.user.tenantId),
  }));

  app.post('/platform/response/executions', auth, async (req, reply) => {
    const body = (req.body ?? {}) as {
      playbookId?: string;
      mode?: 'dry_run' | 'live';
      args?: unknown;
      alertId?: string;
    };
    if (!body.playbookId) return reply.code(400).send({ error: 'playbookId required' });
    try {
      return await planExecution({
        tenantId: req.user.tenantId,
        playbookId: body.playbookId,
        mode: body.mode ?? 'dry_run',
        createdBy: req.user.id,
        args: body.args,
        alertId: body.alertId,
      });
    } catch (e) {
      return reply.code(errStatus(e)).send({ error: e instanceof Error ? e.message : String(e) });
    }
  });

  app.post('/platform/response/executions/:id/apply', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { tokenHmac?: string; args?: unknown; alertId?: string };
    try {
      const result = await applyExecution({
        tenantId: req.user.tenantId,
        executionId: id,
        tokenHmac: body.tokenHmac,
        args: body.args,
        alertId: body.alertId,
      });
      // Eng stub: apply ≠ rollback. Record volume only; rollbackOk stays false until kill/undo/explicit exercise.
      try {
        const { recordGameDay } = await import('../services/response/gameDayLog');
        const settings = await getResponseSettings(req.user.tenantId);
        const ex = await q1<{ mode: string; approval_id: string | null }>(
          'SELECT mode, approval_id FROM playbook_executions WHERE tenant_id = $1 AND id = $2',
          [req.user.tenantId, id],
        );
        const mode = ex?.mode === 'live' ? 'live' : 'dry_run';
        const unapprovedApplies = mode === 'live' && !ex?.approval_id ? 1 : 0;
        recordGameDay({
          scenarioId: `apply:${id}`,
          mode,
          killSwitchEngaged: Boolean((settings as { kill_switch?: boolean })?.kill_switch),
          unapprovedApplies,
          rollbackOk: false,
          note: 'auto from playbook apply (not a rollback)',
        });
      } catch {
        /* log is best-effort */
      }
      return result;
    } catch (e) {
      return reply.code(errStatus(e)).send({ error: e instanceof Error ? e.message : String(e) });
    }
  });

  app.get('/platform/response/changes', auth, async (req) => ({
    changes: await listChangeRecords(req.user.tenantId),
  }));

  /** WP-6.2 eng — expire + drift sweep (not partner game-day witness). */
  app.post('/platform/response/sweep', auth, async (req) => {
    const { sweepTenant } = await import('../services/seal/sweeper');
    const body = (req.body ?? {}) as { asOfMs?: number };
    const asOf = typeof body.asOfMs === 'number' && Number.isFinite(body.asOfMs) ? body.asOfMs : Date.now();
    const result = await sweepTenant(req.user.tenantId, asOf);
    return {
      ...result,
      phaseStatus: 'built' as const,
      note: 'Eng sweep stub — Phase 6 Built via waiver; partner game-day expiry/drift exercises remain diligence-recommended.',
    };
  });

  app.get('/platform/response/protected-targets', auth, async (req) => ({
    targets: await listProtectedTargets(req.user.tenantId),
  }));

  app.post('/platform/response/protected-targets', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { kind?: string; value?: string; reason?: string };
    if (!body.kind || !body.value || !body.reason) {
      return reply.code(400).send({ error: 'kind, value, reason required' });
    }
    return addProtectedTarget({
      tenantId: req.user.tenantId,
      kind: body.kind,
      value: body.value,
      reason: body.reason,
    });
  });

  // ── Phase 7: enterprise ────────────────────────────────────────────────
  app.get('/platform/enterprise', auth, async (req) => {
    const { phase7FounderGates } = await import('../services/enterprise/founderGates');
    const { wormScheduleStub } = await import('../services/enterprise/wormSchedule');
    const { phase7PartnerGates } = await import('../services/enterprise/partnerGates');
    return {
      tenant: await getTenantEnterprise(req.user.tenantId),
      sessions: await listSessions(req.user.tenantId),
      domains: await listVerifiedDomains(req.user.tenantId),
      teams: await listTeams(req.user.tenantId),
      roles: await listCustomRoles(req.user.tenantId),
      roleBindings: await listRoleBindings(req.user.tenantId),
      runners: await listRunners(req.user.tenantId),
      anchors: await listAuditAnchors(req.user.tenantId),
      scimTokens: await listScimTokens(req.user.tenantId),
      founderGates: phase7FounderGates(),
      wormSchedule: wormScheduleStub(),
      partnerGates: phase7PartnerGates(),
      phaseStatus: 'built' as const,
      waiverNote:
        'Phase 7 Built via human waiver 2026-12-05 — partner soak / founder letters / production WORM evidence deferred; founderGates stay planned.',
    };
  });

  app.patch('/platform/enterprise', auth, async (req) => {
    const body = (req.body ?? {}) as {
      region?: string;
      deployment?: string;
      retentionPolicy?: unknown;
    };
    return {
      tenant: await updateTenantEnterprise({
        tenantId: req.user.tenantId,
        region: body.region,
        deployment: body.deployment,
        retentionPolicy: body.retentionPolicy,
      }),
    };
  });

  app.post('/platform/enterprise/sessions', auth, async (req) =>
    createSession({ tenantId: req.user.tenantId, userId: req.user.id }),
  );

  app.post('/platform/enterprise/sessions/:id/revoke', auth, async (req) => {
    const { id } = req.params as { id: string };
    await revokeSession(req.user.tenantId, id);
    return { ok: true };
  });

  app.post('/platform/enterprise/domains', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { domain?: string; enforceSso?: boolean };
    if (!body.domain) return reply.code(400).send({ error: 'domain required' });
    return addVerifiedDomain({
      tenantId: req.user.tenantId,
      domain: body.domain,
      enforceSso: body.enforceSso,
    });
  });

  app.patch('/platform/enterprise/domains/:domain', auth, async (req, reply) => {
    const { domain } = req.params as { domain: string };
    const body = (req.body ?? {}) as { enforceSso?: boolean };
    if (typeof body.enforceSso !== 'boolean') {
      return reply.code(400).send({ error: 'enforceSso boolean required' });
    }
    const result = await setDomainEnforceSso({
      tenantId: req.user.tenantId,
      domain: decodeURIComponent(domain),
      enforceSso: body.enforceSso,
    });
    if (!result.ok) {
      if ((result as { code?: string }).code === 'domain_unverified') {
        return reply.code(409).send({ error: 'Domain must be DNS-verified before enforcing SSO', code: 'domain_unverified' });
      }
      return reply.code(404).send({ error: 'Domain not found' });
    }
    return result;
  });

  app.post('/platform/enterprise/domains/:domain/verify', auth, async (req, reply) => {
    const domain = decodeURIComponent((req.params as { domain: string }).domain).toLowerCase();
    const row = await q1<{ txt_token: string }>(
      `SELECT txt_token FROM verified_domains WHERE tenant_id = $1 AND lower(domain) = lower($2)`,
      [req.user.tenantId, domain],
    );
    const verified = await verifyTenantDomainDns({
      tenantId: req.user.tenantId,
      domain,
    });
    if (!verified.ok) {
      return reply.code(400).send({
        error: 'DNS TXT verification failed',
        code: verified.reason ?? 'txt_mismatch',
        instruction: row ? domainTxtInstruction(domain, row.txt_token) : null,
      });
    }
    return verified;
  });

  app.post('/platform/enterprise/scim-tokens', auth, async (req) => {
    const body = (req.body ?? {}) as { label?: string };
    const rawToken = `scim_${randomBytes(24).toString('hex')}`;
    const created = await mintScimToken({
      tenantId: req.user.tenantId,
      label: body.label,
      rawToken,
    });
    return { ...created, rawToken };
  });

  app.post('/platform/enterprise/scim-tokens/:id/revoke', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const ok = await revokeScimToken(req.user.tenantId, id);
    if (!ok) return reply.code(404).send({ error: 'Not found' });
    return { ok: true };
  });

  app.post('/platform/enterprise/teams', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { name?: string };
    if (!body.name) return reply.code(400).send({ error: 'name required' });
    return createTeam({ tenantId: req.user.tenantId, name: body.name });
  });

  app.post('/platform/enterprise/roles', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { name?: string; capabilities?: string[] };
    if (!body.name) return reply.code(400).send({ error: 'name required' });
    return createCustomRole({
      tenantId: req.user.tenantId,
      name: body.name,
      capabilities: body.capabilities ?? [],
    });
  });

  app.post('/platform/enterprise/runners', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { name?: string; publicKey?: string };
    if (!body.name || !body.publicKey) {
      return reply.code(400).send({ error: 'name and publicKey required' });
    }
    const runner = await registerRunner({
      tenantId: req.user.tenantId,
      name: body.name,
      publicKey: body.publicKey,
    });
    const rawToken = generateRunnerBearer();
    const pollToken = await mintRunnerPollToken({
      tenantId: req.user.tenantId,
      runnerId: runner.id,
      rawToken,
    });
    return {
      ...runner,
      pollToken: rawToken,
      pollTokenId: pollToken.id,
      pollTokenExpiresAt: pollToken.expiresAt,
      poll: buildPollEnvelope(),
    };
  });

  app.get('/platform/enterprise/runners/:id/jobs', auth, async (req) => {
    return { runnerId: (req.params as { id: string }).id, ...buildPollEnvelope() };
  });

  app.post('/platform/enterprise/runner-tokens/:id/revoke', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const ok = await revokeRunnerToken(req.user.tenantId, id);
    if (!ok) return reply.code(404).send({ error: 'Not found' });
    return { ok: true };
  });

  app.get('/platform/enterprise/role-bindings', auth, async (req) => ({
    bindings: await listRoleBindings(req.user.tenantId),
  }));

  app.post('/platform/enterprise/role-bindings', auth, async (req, reply) => {
    const body = (req.body ?? {}) as { principal?: string; roleId?: string; scope?: string };
    if (!body.principal || !body.roleId) {
      return reply.code(400).send({ error: 'principal and roleId required' });
    }
    return bindRole({
      tenantId: req.user.tenantId,
      principal: body.principal,
      roleId: body.roleId,
      scope: body.scope,
    });
  });

  app.post('/platform/enterprise/audit-anchors', auth, async (req, reply) => {
    const body = (req.body ?? {}) as {
      tipHash?: string;
      tipId?: string;
      externalUri?: string;
      requireLatest?: boolean;
    };
    const { assertAuditAnchorInput } = await import('../services/enterprise/auditAnchor');
    const { latestAuditTipHash } = await import('../services/audit');
    // Opt-in: requireLatest=true refuses tipHash ≠ live audit tip (WORM honesty).
    const expectedTipHash =
      body.requireLatest === true ? await latestAuditTipHash(req.user.tenantId) : null;
    const check = assertAuditAnchorInput({
      tipHash: body.tipHash,
      tipId: body.tipId,
      expectedTipHash: expectedTipHash || null,
    });
    if (!check.ok) {
      return reply
        .code(400)
        .send({ error: check.error ?? 'tipHash and tipId required', code: check.code });
    }
    return recordAuditAnchor({
      tenantId: req.user.tenantId,
      tipHash: body.tipHash!,
      tipId: body.tipId!,
      externalUri: body.externalUri,
    });
  });

  // ── Phase 8: exit ──────────────────────────────────────────────────────
  app.get('/platform/exit', auth, async () => {
    const isolation = await assertCorporateIsolation();
    const financeAccess = await assertFinanceRoleAccess();
    const grants = await grantCatalogue();
    const checklist = hydrateChecklist(isolation.ok, financeAccess.ok);
    const {
      mockDiligenceScorecard,
      booksConnectivityStub,
      financeIdentityStub,
      dealMathStub,
      contractInventory,
      dataroomGapReport,
      gitleaksInvokeOrSkip,
      buildDataroomIndex,
      verifyDataroomInventory,
    } = await import('../services/exit/dataroom');
    const { phase8PartnerGates } = await import('../services/exit/partnerGates');
    const { gameDaySummary } = await import('../services/response/gameDayLog');
    const gameDay = gameDaySummary();
    const diligenceDir = process.env.SPECTRA_DILIGENCE_DIR || './diligence';
    const dataroomIndex = buildDataroomIndex(diligenceDir);
    return {
      isolation,
      financeAccess,
      grants,
      checklist,
      diligenceHooks: diligenceScriptHooks(),
      mockDiligence: mockDiligenceScorecard({
        exercises: gameDay.exercises,
        unapprovedApplies: gameDay.unapprovedApplies,
        rollbackRate: gameDay.rollbackRate,
        pass: gameDay.pass,
      }),
      booksConnectivity: booksConnectivityStub(),
      financeIdentity: financeIdentityStub(),
      dealMath: dealMathStub(null),
      contractInventory: contractInventory(diligenceDir),
      dataroomLite: {
        inventory: {
          id: 'T-P8-DR-01',
          inventorySha256: dataroomIndex.inventorySha256,
          files: dataroomIndex.files.length,
          partnerExitClaim: false as const,
        },
        gaps: dataroomGapReport(diligenceDir),
        verifySelf: verifyDataroomInventory(diligenceDir, dataroomIndex.inventorySha256),
        gitleaks: gitleaksInvokeOrSkip(),
      },
      partnerGates: phase8PartnerGates(),
      gameDay,
      phaseStatus: 'built' as const,
      waiverNote:
        'Phase 8 Built via human waiver 2026-12-05 — founder diligence / KEY-02 / partner letter / live books deferred; founder checklist + mockDiligence stay planned; no MRR in body.',
      note:
        'Tenant JWT sees isolation booleans only — no MRR, ARR, or pack row data. Finance numbers stay on aise_finance / separate DB.',
    };
  });

  // ── Phase exit-gate honesty (eng vs partner blockers) ──────────────────
  app.get('/platform/phase-gates', auth, async () => {
    const { listPhaseGates } = await import('../services/platform/phaseGates');
    const { phase2PartnerGates } = await import('../services/risk/partnerGates');
    const { phase3PartnerGates } = await import('../services/traffic/partnerGates');
    const { phase4PartnerGates } = await import('../services/constellate/partnerGates');
    const { phase5PartnerGates } = await import('../services/agent/partnerGates');
    const { phase6PartnerGates } = await import('../services/response/partnerGates');
    const { phase7PartnerGates } = await import('../services/enterprise/partnerGates');
    const { phase8PartnerGates } = await import('../services/exit/partnerGates');
    return {
      ...listPhaseGates(),
      partnerGateStubs: {
        2: phase2PartnerGates(),
        3: phase3PartnerGates(),
        4: phase4PartnerGates(),
        5: phase5PartnerGates(),
        6: phase6PartnerGates(),
        7: phase7PartnerGates(),
        8: phase8PartnerGates(),
      },
    };
  });

  // ── Settings summary (console Settings page) ───────────────────────────
  app.get('/platform/settings', auth, async (req) => {
    const billing = (await getBillingAccount(req.user.tenantId)) ?? null;
    const sla = await getSlaPolicy(req.user.tenantId);
    const response = await getResponseSettings(req.user.tenantId);
    const enterprise = await getTenantEnterprise(req.user.tenantId);
    const aiPolicy = await q1(`SELECT * FROM tenant_ai_policy WHERE tenant_id = $1`, [req.user.tenantId]);
    const { settingsPhaseRows, listPhaseGates } = await import('../services/platform/phaseGates');
    const { phase2PartnerGates } = await import('../services/risk/partnerGates');
    const { phase3PartnerGates } = await import('../services/traffic/partnerGates');
    const { phase4PartnerGates } = await import('../services/constellate/partnerGates');
    const { phase5PartnerGates } = await import('../services/agent/partnerGates');
    const { phase6PartnerGates } = await import('../services/response/partnerGates');
    const { phase7PartnerGates } = await import('../services/enterprise/partnerGates');
    const { phase8PartnerGates } = await import('../services/exit/partnerGates');
    const gates = listPhaseGates();
    return {
      billing,
      sla,
      response,
      enterprise,
      aiPolicy,
      // Honesty: Built = exit IDs green; Preview = wired scaffold / partner blockers open.
      phases: settingsPhaseRows(),
      phaseGatesNote: gates.note,
      partnerCloseout: gates.partnerCloseout,
      engExhaustedForPreview: gates.engExhaustedForPreview,
      partnerGateStubs: {
        2: phase2PartnerGates(),
        3: phase3PartnerGates(),
        4: phase4PartnerGates(),
        5: phase5PartnerGates(),
        6: phase6PartnerGates(),
        7: phase7PartnerGates(),
        8: phase8PartnerGates(),
      },
    };
  });
}
