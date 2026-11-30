/**
 * The traffic engine's surface (Phase 2 and Phase 13).
 *
 *   POST /traffic/events        the ASP.NET observer middleware reports exchanges
 *   POST /traffic/proxy         start an observing reverse proxy in front of an authorised upstream
 *   GET  /traffic/proxy         the proxies running for this tenant
 *   DELETE /traffic/proxy/:id   stop one
 *   GET  /traffic/endpoints     the exposure map
 *   GET  /traffic/recent        the last exchanges
 *   GET  /live/summary          counters for the dashboard
 *   GET  /live/events           the last live events, for a page that has just opened
 *   GET  /live/stream           server-sent events, one stream per open page
 *
 * Every route runs inside the tenant scope except the stream, which holds no transaction open.
 */
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { nanoid } from 'nanoid';
import { q, withTenant } from '../db/client';
import { writeAudit } from '../services/audit';
import { lifecycleCounts } from '../security-core/findingState';
import { UnauthorizedTargetError, authorizedHosts } from '../traffic/authorizedScope';
import { engineFor } from '../traffic/engine';
import { countTraffic, endpointCounts, listTraffic, recentEvents } from '../traffic/eventStore';
import type { ObserverEvent } from '../traffic/normalizer';
import { ReverseProxy } from '../traffic/proxy';
import { getSseHub } from '../traffic/sseHub';

interface RunningProxy {
  id: string;
  tenantId: string;
  projectId: string;
  upstream: string;
  listen: { host: string; port: number };
  startedBy: string;
  startedAt: string;
  proxy: ReverseProxy;
}

const proxies = new Map<string, RunningProxy>();
const MAX_PROXIES_PER_TENANT = 4;

export async function registerTrafficRoutes(app: FastifyInstance) {
  const read = { preHandler: [app.authenticate, app.authorize('finding.read')] };
  const run = { preHandler: [app.authenticate, app.authorize('scan.run')] };

  app.post('/traffic/events', run, async (req, reply) => {
    const body = (req.body ?? {}) as { projectId?: string; applicationId?: string; event?: ObserverEvent; events?: ObserverEvent[] };
    if (!body.projectId) return reply.code(400).send({ error: 'projectId is required' });
    const events = [...(body.events ?? []), ...(body.event ? [body.event] : [])];
    if (!events.length) return reply.code(400).send({ error: 'event or events is required' });
    if (events.length > 500) return reply.code(413).send({ error: 'at most 500 events per request' });

    const project = await q<{ id: string }>('SELECT id FROM projects WHERE id = $1 AND tenant_id = $2', [body.projectId, req.user.tenantId]);
    if (!project.length) return reply.code(404).send({ error: 'Not found' });

    const engine = await engineFor(req.user.tenantId, body.projectId, { applicationId: body.applicationId });
    let accepted = 0;
    let rejected = 0;
    let findings = 0;
    for (const event of events) {
      if (!event || typeof event.method !== 'string' || typeof event.path !== 'string' || typeof event.host !== 'string') {
        rejected += 1;
        continue;
      }
      const result = await engine.observeObserverEvent(
        { ...event, scheme: event.scheme === 'https' ? 'https' : 'http', port: Number(event.port) || (event.scheme === 'https' ? 443 : 80) },
        body.applicationId || undefined
      );
      accepted += 1;
      findings += result.findings.length;
    }
    await engine.flush();
    return reply.code(202).send({ accepted, rejected, findings, endpoints: engine.map.summary() });
  });

  app.post('/traffic/proxy', run, async (req, reply) => {
    const body = (req.body ?? {}) as { projectId?: string; upstream?: string; port?: number; host?: string; applicationId?: string };
    if (!body.projectId || !body.upstream) return reply.code(400).send({ error: 'projectId and upstream are required' });
    const project = await q<{ id: string }>('SELECT id FROM projects WHERE id = $1 AND tenant_id = $2', [body.projectId, req.user.tenantId]);
    if (!project.length) return reply.code(404).send({ error: 'Not found' });

    const mine = [...proxies.values()].filter((p) => p.tenantId === req.user.tenantId);
    if (mine.length >= MAX_PROXIES_PER_TENANT) return reply.code(429).send({ error: `at most ${MAX_PROXIES_PER_TENANT} proxies per tenant` });

    const tenantId = req.user.tenantId;
    const userId = req.user.id;
    const projectId = body.projectId;
    const engine = await engineFor(tenantId, projectId, { applicationId: body.applicationId });

    let proxy: ReverseProxy;
    try {
      proxy = new ReverseProxy({
        upstream: body.upstream,
        onExchange: (raw) => withTenant(tenantId, userId, () => engine.observeRaw(raw, body.applicationId || undefined).then(() => undefined)),
      });
    } catch (error) {
      if (error instanceof UnauthorizedTargetError) {
        await writeAudit({ actorUserId: userId, action: 'traffic.proxy.refused', resourceType: 'project', resourceId: projectId, metadata: { upstream: body.upstream, host: error.host, authorizedHosts: authorizedHosts() } });
        return reply.code(403).send({ error: error.message, authorizedHosts: authorizedHosts() });
      }
      return reply.code(400).send({ error: error instanceof Error ? error.message : String(error) });
    }

    const listenHost = body.host && ['127.0.0.1', 'localhost', '::1', '0.0.0.0'].includes(body.host) ? body.host : '127.0.0.1';
    let listen: { host: string; port: number };
    try {
      listen = await proxy.listen(body.port ?? 0, listenHost);
    } catch (error) {
      return reply.code(409).send({ error: `could not listen: ${error instanceof Error ? error.message : String(error)}` });
    }
    const running: RunningProxy = { id: nanoid(), tenantId, projectId, upstream: proxy.upstream.origin, listen, startedBy: userId, startedAt: new Date().toISOString(), proxy };
    proxies.set(running.id, running);
    await writeAudit({ actorUserId: userId, action: 'traffic.proxy.started', resourceType: 'project', resourceId: projectId, metadata: { proxyId: running.id, upstream: running.upstream, listen } });
    getSseHub().publish({ id: nanoid(), type: 'proxy', at: running.startedAt, tenantId, projectId, summary: `Observing ${running.upstream} on ${listen.host}:${listen.port}`, data: { proxyId: running.id } });
    return reply.code(201).send(describe(running));
  });

  app.get('/traffic/proxy', read, async (req) => ({
    proxies: [...proxies.values()].filter((p) => p.tenantId === req.user.tenantId).map(describe),
    authorizedHosts: authorizedHosts(),
  }));

  app.delete('/traffic/proxy/:id', run, async (req, reply) => {
    const { id } = req.params as { id: string };
    const running = proxies.get(id);
    if (!running || running.tenantId !== req.user.tenantId) return reply.code(404).send({ error: 'Not found' });
    proxies.delete(id);
    await running.proxy.close();
    await writeAudit({ actorUserId: req.user.id, action: 'traffic.proxy.stopped', resourceType: 'project', resourceId: running.projectId, metadata: { proxyId: id, stats: running.proxy.stats } });
    return { ok: true, stats: running.proxy.stats };
  });

  app.get('/traffic/endpoints', read, async (req, reply) => {
    const { projectId, applicationId } = req.query as { projectId?: string; applicationId?: string };
    if (!projectId) return reply.code(400).send({ error: 'projectId is required' });
    const project = await q<{ id: string }>('SELECT id FROM projects WHERE id = $1 AND tenant_id = $2', [projectId, req.user.tenantId]);
    if (!project.length) {
      return {
        domains: [],
        counts: { hosts: 0, applications: 0, routes: 0, endpoints: 0, parameters: 0, anonymous: 0, unobserved: 0 },
      };
    }
    const engine = await engineFor(req.user.tenantId, projectId);
    return engine.map.tree(applicationId || undefined);
  });

  app.get('/traffic/recent', read, async (req, reply) => {
    const { projectId, applicationId, limit } = req.query as { projectId?: string; applicationId?: string; limit?: string };
    if (!projectId) return reply.code(400).send({ error: 'projectId is required' });
    const project = await q<{ id: string }>('SELECT id FROM projects WHERE id = $1 AND tenant_id = $2', [projectId, req.user.tenantId]);
    if (!project.length) return { events: [] };
    const n = Math.min(Math.max(1, Number(limit) || 50), 500);
    const buffered = recentEvents(req.user.tenantId, projectId, applicationId ? Math.max(n * 4, 200) : n)
      .filter((e) => !applicationId || e.applicationId === applicationId)
      .slice(0, n);
    const events = buffered.length ? buffered : await listTraffic(req.user.tenantId, projectId, n, applicationId || undefined);
    return { events };
  });

  app.get('/live/summary', read, async (req) => {
    const { projectId } = req.query as { projectId?: string };
    const tenantId = req.user.tenantId;
    // Sequential on purpose: the request holds one tenant client, which takes one query at a time.
    const traffic = await countTraffic(tenantId, projectId);
    const testTraffic = await q<{ n: string }>(
      `SELECT count(*)::text AS n FROM traffic_events WHERE tenant_id = $1 AND ($2::text IS NULL OR project_id = $2) AND test_traffic = 1`,
      [tenantId, projectId ?? null]
    );
    const endpoints = await endpointCounts(tenantId, projectId);
    const lifecycle = await lifecycleCounts(tenantId, projectId);
    const severity = await q<{ severity: string; n: string }>(
      `SELECT severity, count(*)::text AS n FROM scan_findings
        WHERE tenant_id = $1 AND ($2::text IS NULL OR project_id = $2)
          AND lifecycle_state NOT IN ('resolved','false_positive','accepted_risk','fixed','rechecked')
        GROUP BY severity`,
      [tenantId, projectId ?? null]
    );
    const bySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const row of severity) bySeverity[row.severity] = Number(row.n);
    const sum = (...states: string[]) => states.reduce((n, s) => n + ((lifecycle as Record<string, number>)[s] ?? 0), 0);
    return {
      requestsAnalyzed: traffic,
      /** Of those, the ones SPECTRA sent itself (the API client, or a person using the running copy). */
      testRequests: Number(testTraffic[0]?.n ?? 0),
      endpoints: endpoints.endpoints,
      parameters: endpoints.parameters,
      anonymousEndpoints: endpoints.anonymous,
      potential: sum('observed', 'potential', 'analyzed', 'evidence_collected'),
      verified: sum('safely_confirmed', 'verified', 'risk_assessed', 'remediation_generated'),
      manualVerificationRequired: sum('manual_verification_required'),
      fixed: sum('fixed', 'rechecked'),
      resolved: sum('resolved'),
      reopened: sum('reopened'),
      falsePositive: sum('false_positive'),
      acceptedRisk: sum('accepted_risk'),
      bySeverity,
      lifecycle,
      liveSubscribers: getSseHub().subscriberCount(tenantId),
      proxies: [...proxies.values()].filter((p) => p.tenantId === tenantId).length,
    };
  });

  app.get('/live/events', read, async (req) => {
    const { limit } = req.query as { limit?: string };
    return { events: getSseHub().recent(req.user.tenantId, Math.min(Number(limit) || 50, 200)) };
  });

  // EventSource cannot set headers, so the token may arrive as a query parameter. It is checked by
  // the same authenticate hook; nothing about this route is otherwise different.
  const tokenFromQuery = async (req: FastifyRequest, reply: FastifyReply) => {
    const { token } = req.query as { token?: string };
    if (token && !req.headers.authorization) req.headers.authorization = `Bearer ${token}`;
    return app.authenticate(req, reply);
  };

  app.get('/live/stream', { preHandler: [tokenFromQuery, app.authorize('finding.read')], config: { noTenantScope: true } }, async (req, reply) => {
    const { projectId, replay } = req.query as { projectId?: string; replay?: string };
    reply.hijack();
    getSseHub().subscribe(req.user.tenantId, reply.raw, { projectId, replay: Math.min(Number(replay) || 0, 100), headers: corsHeadersFor(req.headers.origin) });
  });
}

/**
 * The CORS answer for the hijacked stream, following the same CORS_ORIGIN rule as app.ts: an empty
 * list reflects the caller's origin, otherwise only a listed origin is allowed. A browser on another
 * origin gets no allow header and refuses the stream itself.
 */
export function corsHeadersFor(origin: string | undefined): Record<string, string> {
  if (!origin) return {};
  const allowed = (process.env.CORS_ORIGIN ?? '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  if (allowed.length && !allowed.includes(origin)) return {};
  return { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true', vary: 'origin' };
}

function describe(p: RunningProxy) {
  return { id: p.id, projectId: p.projectId, upstream: p.upstream, listen: p.listen, startedAt: p.startedAt, stats: p.proxy.stats };
}

/** Stop every proxy, for a clean shutdown and for tests. */
export async function stopAllProxies(): Promise<void> {
  for (const [id, running] of proxies) {
    proxies.delete(id);
    await running.proxy.close();
  }
}
