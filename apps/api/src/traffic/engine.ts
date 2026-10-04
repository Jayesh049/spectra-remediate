/**
 * The traffic engine (Phase 2): what happens to one observed exchange.
 *
 *   capture (proxy or observer) -> normalise -> exposure map -> store -> live feed -> security pipeline
 *
 * One engine per tenant and project holds the exposure map in memory and drives the security
 * pipeline with the analyzer registry as its detector. Everything it persists goes through the
 * tenant scope the caller opened; everything it says goes to the SSE hub for that tenant only.
 */
import { nanoid } from 'nanoid';
import { AnalyzerRegistry, getDefaultRegistry } from '../analyzers/registry';
import { DefaultRiskAssessor } from '../security-core/risk';
import { SecurityPipeline, type Observation, type RequestContext } from '../security-core/pipeline';
import type { Endpoint, HttpSecurityRequest, HttpSecurityResponse, SecurityFinding } from '../security-core/models';
import { correlateMap, type SourceGraph } from '../analyzers/dotnet/correlation';
import { loadEndpoints, recordExchange, ringSize, saveEndpoints, type TrafficEvent } from './eventStore';
import { ExposureMap } from './exposureMap';
import { DbFindingSink } from './findingSink';
import { normalizeExchange, normalizeObserverEvent, type ObserverEvent, type RawExchange } from './normalizer';
import { getSseHub, type SseHub } from './sseHub';

export interface EngineOptions {
  tenantId: string;
  projectId: string;
  applicationId?: string;
  registry?: AnalyzerRegistry;
  hub?: SseHub;
  /** Write exchanges and endpoints to the database (default true). */
  persist?: boolean;
}

export interface ObserveResult {
  event: TrafficEvent;
  endpoint: Endpoint;
  isNewEndpoint: boolean;
  findings: SecurityFinding[];
}

export class TrafficEngine {
  readonly tenantId: string;
  readonly projectId: string;
  readonly applicationId: string;
  readonly map: ExposureMap;
  readonly pipeline: SecurityPipeline;
  readonly hub: SseHub;
  private readonly persist: boolean;
  private requests = 0;
  private lastFlush = 0;

  constructor(options: EngineOptions) {
    this.tenantId = options.tenantId;
    this.projectId = options.projectId;
    this.applicationId = options.applicationId ?? options.projectId;
    this.map = new ExposureMap(this.applicationId);
    this.hub = options.hub ?? getSseHub();
    this.persist = options.persist !== false;
    const registry = options.registry ?? getDefaultRegistry();

    this.pipeline = new SecurityPipeline({
      // Normalisation already happened; the stage hands the pair through.
      normalizer: { normalize: async (observation) => observation.raw as { request: HttpSecurityRequest; response?: HttpSecurityResponse } },
      context: { build: async (observation, request, response) => this.buildContext(observation, request, response) },
      detector: registry,
      sink: new DbFindingSink(),
      risk: new DefaultRiskAssessor(),
    });
    this.pipeline.onEvent((event) => this.hub.publishPipeline(event));
  }

  /**
   * Section 7: put the routes the code declares on the map and attach the sinks their inputs reach.
   * Observed routes become `both`; the rest are `source`, waiting to be seen. The caller is in tenant scope.
   */
  async attachSource(graph: SourceGraph, applicationId: string = this.applicationId): Promise<{ added: number; merged: number; sinksAttached: number; hosts: string[] }> {
    const result = correlateMap(graph, this.map, { applicationId });
    await this.flushEndpoints(true);
    this.hub.publish({
      id: nanoid(),
      type: 'endpoint_new',
      at: new Date().toISOString(),
      tenantId: this.tenantId,
      projectId: this.projectId,
      summary: `${graph.endpoints.length} route(s) declared in code: ${result.added} new on the map, ${result.merged} already observed, ${result.sinksAttached} input->sink link(s)`,
      data: { source: 'semantics', declared: graph.endpoints.length, ...result },
    });
    return result;
  }

  /** Load the endpoints persisted earlier, so a restart keeps the map. The caller is in tenant scope. */
  async warm(): Promise<number> {
    if (!this.persist) return 0;
    const endpoints = await loadEndpoints(this.tenantId, this.projectId);
    this.map.load(endpoints);
    return endpoints.length;
  }

  /** One exchange from the proxy. */
  observeRaw(raw: RawExchange, applicationId?: string): Promise<ObserveResult> {
    return this.observe(normalizeExchange(raw), applicationId);
  }

  /** One exchange from the ASP.NET observer middleware. */
  observeObserverEvent(event: ObserverEvent, applicationId?: string): Promise<ObserveResult> {
    return this.observe(normalizeObserverEvent(event), applicationId);
  }

  /** `applicationId` names the deployable that served the exchange; the engine's default when the observer did not say. */
  async observe(pair: { request: HttpSecurityRequest; response?: HttpSecurityResponse }, applicationId: string = this.applicationId): Promise<ObserveResult> {
    const { request, response } = pair;
    this.requests += 1;
    const { endpoint, isNew, newParameters } = this.map.observe(request, response, applicationId);

    const event: TrafficEvent = { id: request.id, tenantId: this.tenantId, projectId: this.projectId, applicationId, endpointId: endpoint.id, request, response };
    await recordExchange(event, { persist: this.persist });
    await this.flushEndpoints();

    this.hub.publish({
      id: nanoid(),
      type: 'traffic',
      at: request.observedAt,
      tenantId: this.tenantId,
      projectId: this.projectId,
      requestId: request.id,
      endpointId: endpoint.id,
      summary: `${request.method} ${request.path} -> ${response?.statusCode ?? '…'} (${request.source})`,
      data: { method: request.method, path: request.path, routeTemplate: endpoint.routeTemplate, status: response?.statusCode, durationMs: response?.durationMs, parameters: request.parameters.length, authentication: request.authentication.scheme },
    });
    if (isNew || newParameters.length) {
      this.hub.publish({
        id: nanoid(),
        type: 'endpoint_new',
        at: request.observedAt,
        tenantId: this.tenantId,
        projectId: this.projectId,
        endpointId: endpoint.id,
        summary: isNew ? `New endpoint ${endpoint.method} ${endpoint.routeTemplate}` : `${newParameters.length} new parameter(s) on ${endpoint.method} ${endpoint.routeTemplate}`,
        data: { isNew, newParameters: newParameters.map((p) => `${p.location}:${p.name}`), authentication: endpoint.authentication },
      });
    }

    const observation: Observation = { tenantId: this.tenantId, projectId: this.projectId, applicationId, source: request.source, raw: pair };
    let findings: SecurityFinding[] = [];
    try {
      findings = (await this.pipeline.passive(observation)).findings;
    } catch (error) {
      this.hub.publish({
        id: nanoid(),
        type: 'proxy',
        at: new Date().toISOString(),
        tenantId: this.tenantId,
        projectId: this.projectId,
        summary: `analysis failed for ${request.method} ${request.path}: ${error instanceof Error ? error.message : String(error)}`,
      });
    }
    return { event, endpoint, isNewEndpoint: isNew, findings };
  }

  private async buildContext(observation: Observation, request: HttpSecurityRequest, response?: HttpSecurityResponse): Promise<RequestContext> {
    const endpoint =
      this.map.find(request.host, request.method, request.routeTemplate ?? request.path, observation.applicationId) ?? this.map.observe(request, response, observation.applicationId).endpoint;
    return {
      tenantId: observation.tenantId,
      projectId: observation.projectId,
      request,
      response,
      endpoint,
      parameters: request.parameters,
      authentication: request.authentication,
      session: request.session,
      handler: request.handler ?? endpoint.handler,
    };
  }

  /** Persist changed endpoints, at most every 250 ms unless something is new. */
  private async flushEndpoints(force = false): Promise<void> {
    if (!this.persist) return;
    const now = Date.now();
    if (!force && now - this.lastFlush < 250) return;
    const changed = this.map.drainChanged();
    if (!changed.length) return;
    this.lastFlush = now;
    await saveEndpoints(this.tenantId, this.projectId, changed);
  }

  async flush(): Promise<void> {
    await this.flushEndpoints(true);
  }

  counters(): { requests: number; buffered: number; endpoints: ReturnType<ExposureMap['summary']> } {
    return { requests: this.requests, buffered: ringSize(this.tenantId, this.projectId), endpoints: this.map.summary() };
  }
}

const engines = new Map<string, TrafficEngine>();

/** The engine for a project, created and warmed on first use. The caller is inside the tenant scope. */
export async function engineFor(tenantId: string, projectId: string, options: Partial<EngineOptions> = {}): Promise<TrafficEngine> {
  const key = `${tenantId}|${projectId}`;
  let engine = engines.get(key);
  if (!engine) {
    engine = new TrafficEngine({ tenantId, projectId, ...options });
    engines.set(key, engine);
    await engine.warm();
  }
  return engine;
}

/** The engine already running for a project, if any. Never creates one. */
export function existingEngine(tenantId: string, projectId: string): TrafficEngine | undefined {
  return engines.get(`${tenantId}|${projectId}`);
}

export function forgetEngines(): void {
  engines.clear();
}
