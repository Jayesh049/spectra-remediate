/**
 * The exposure map (Phase 2; mandate section 6).
 *
 * Every route the application serves, with what reaches it and what guards it:
 *
 *   Domain -> Application -> Route -> Endpoint -> Method -> Parameter -> Input source -> Sink -> AuthN -> AuthZ
 *
 * Built from two directions: what traffic shows (runtime) and what the code declares (source, via
 * the semantics extractor in Phase 3). Both land on the same endpoint keyed by host, method and
 * route template, so a route the code declares but nobody has called is still on the map, marked
 * as such, and a route that traffic reached but the code did not declare stands out as well.
 */
import { nanoid } from 'nanoid';
import type { Endpoint, HttpSecurityRequest, HttpSecurityResponse, Parameter } from '../security-core/models';

export interface SourceEndpoint {
  method: Endpoint['method'];
  routeTemplate: string;
  handler?: Endpoint['handler'];
  authentication?: Endpoint['authentication'];
  authorization?: Partial<Endpoint['authorization']>;
  parameters?: Parameter[];
}

export interface ExposureTree {
  domains: Array<{
    host: string;
    applications: Array<{
      applicationId: string;
      routes: Array<{
        routeTemplate: string;
        endpoints: Array<
          Endpoint & {
            inputs: Array<{ parameter: Parameter; inputSource: string; sinks: string[] }>;
            authN: Endpoint['authentication'];
            authZ: Endpoint['authorization'];
          }
        >;
      }>;
    }>;
  }>;
  counts: { hosts: number; applications: number; routes: number; endpoints: number; parameters: number; anonymous: number; unobserved: number };
}

/** One project may run several deployables (the lab's Vulnerable and Secure twins); the application is part of an endpoint's identity. */
export function endpointKey(applicationId: string, host: string, method: string, routeTemplate: string): string {
  return `${applicationId}|${host.toLowerCase()}|${method.toUpperCase()}|${normaliseTemplate(routeTemplate)}`;
}

/** `/api/Users/{id:int}` and `/api/users/{id}` are one route. */
export function normaliseTemplate(template: string): string {
  return (
    '/' +
    template
      .replace(/^\/+|\/+$/g, '')
      .split('/')
      .map((s) => s.replace(/^\{\*{0,2}(\w+)(?::[^}]*)?\??\}$/, '{$1}').replace(/^:(\w+)$/, '{$1}'))
      .join('/')
      .toLowerCase()
  );
}

export class ExposureMap {
  private readonly endpoints = new Map<string, Endpoint>();
  private readonly changed = new Set<string>();

  /** `applicationId` is the default for observations that do not name their deployable. */
  constructor(readonly applicationId: string) {}

  /** Record one exchange. Returns the endpoint as it now stands and whether anything about it is new. */
  observe(request: HttpSecurityRequest, response?: HttpSecurityResponse, applicationId: string = this.applicationId): { endpoint: Endpoint; isNew: boolean; newParameters: Parameter[] } {
    const routeTemplate = request.routeTemplate ?? request.path;
    const key = endpointKey(applicationId, request.host, request.method, routeTemplate);
    const now = request.observedAt;
    let endpoint = this.endpoints.get(key);
    const isNew = !endpoint;
    if (!endpoint) {
      endpoint = {
        id: nanoid(),
        applicationId,
        host: request.host.toLowerCase(),
        method: request.method,
        routeTemplate: normaliseTemplate(routeTemplate),
        discoveredBy: 'runtime',
        handler: request.handler,
        authentication: 'unknown',
        authorization: { required: 'unknown', policies: [], roles: [] },
        parameters: [],
        hitCount: 0,
        firstSeenAt: now,
        lastSeenAt: now,
        statusCodes: {},
      };
      this.endpoints.set(key, endpoint);
    } else if (endpoint.discoveredBy === 'source') {
      endpoint.discoveredBy = 'both';
    }

    // SPECTRA's own test traffic is counted apart: it maps the endpoint but is not an outside hit.
    if (request.testTraffic) endpoint.testHitCount = (endpoint.testHitCount ?? 0) + 1;
    else endpoint.hitCount += 1;
    endpoint.lastSeenAt = now;
    if (request.handler && !endpoint.handler) endpoint.handler = request.handler;
    if (response) {
      const code = String(response.statusCode);
      endpoint.statusCodes = { ...(endpoint.statusCodes ?? {}), [code]: ((endpoint.statusCodes ?? {})[code] ?? 0) + 1 };
    }

    endpoint.authentication = this.judgeAuthentication(endpoint, request, response);

    const newParameters: Parameter[] = [];
    for (const p of request.parameters) {
      const existing = endpoint.parameters.find((e) => e.name === p.name && e.location === p.location);
      if (existing) {
        existing.lastSeenAt = now;
        if (existing.valueKind === 'unknown' && p.valueKind !== 'unknown') existing.valueKind = p.valueKind;
        if (p.shape) existing.shape = widen(existing.shape, p.shape);
        if (p.bindingSource && !existing.bindingSource) existing.bindingSource = p.bindingSource;
      } else if (endpoint.parameters.length < 500) {
        const added: Parameter = { ...p, firstSeenAt: now, lastSeenAt: now };
        endpoint.parameters.push(added);
        newParameters.push(added);
      }
    }
    this.changed.add(key);
    return { endpoint, isNew, newParameters };
  }

  /**
   * What traffic says about authentication. A 2xx to a request with no credential means the
   * endpoint takes anonymous calls; a 401 to such a request means it does not. Nothing else is
   * conclusive, and once something is known, an inconclusive exchange does not unknow it.
   */
  private judgeAuthentication(endpoint: Endpoint, request: HttpSecurityRequest, response?: HttpSecurityResponse): Endpoint['authentication'] {
    if (!response) return endpoint.authentication;
    const anonymous = request.authentication.scheme === 'none' || request.authentication.authenticated === false;
    if (anonymous && response.statusCode >= 200 && response.statusCode < 300 && request.method !== 'OPTIONS') return 'anonymous';
    if (anonymous && response.statusCode === 401 && endpoint.authentication !== 'anonymous') return 'required';
    if (request.authentication.authenticated === true && endpoint.authentication === 'unknown') return 'unknown';
    return endpoint.authentication;
  }

  /** Routes the code declares, from the semantics extractor. Observed endpoints become `both`. */
  mergeSource(host: string, declared: readonly SourceEndpoint[], applicationId: string = this.applicationId): { added: number; merged: number } {
    let added = 0;
    let merged = 0;
    const now = new Date().toISOString();
    for (const d of declared) {
      const key = endpointKey(applicationId, host, d.method, d.routeTemplate);
      const existing = this.endpoints.get(key);
      if (existing) {
        merged += 1;
        existing.discoveredBy = existing.discoveredBy === 'runtime' ? 'both' : existing.discoveredBy;
        if (d.handler) existing.handler = { ...(existing.handler ?? {}), ...d.handler };
        if (d.authentication && d.authentication !== 'unknown') existing.authentication = existing.authentication === 'anonymous' && d.authentication === 'required' ? 'anonymous' : d.authentication;
        if (d.authorization) existing.authorization = { ...existing.authorization, ...d.authorization };
        for (const p of d.parameters ?? []) {
          const match = existing.parameters.find((e) => e.name === p.name && (e.location === p.location || e.location === 'body'));
          if (match) {
            match.bindingSource = p.bindingSource ?? match.bindingSource;
            if (p.reachesSinks?.length) match.reachesSinks = [...new Set([...(match.reachesSinks ?? []), ...p.reachesSinks])];
          } else existing.parameters.push({ ...p });
        }
      } else {
        added += 1;
        this.endpoints.set(key, {
          id: nanoid(),
          applicationId,
          host: host.toLowerCase(),
          method: d.method,
          routeTemplate: normaliseTemplate(d.routeTemplate),
          discoveredBy: 'source',
          handler: d.handler,
          authentication: d.authentication ?? 'unknown',
          authorization: { required: 'unknown', policies: [], roles: [], ...(d.authorization ?? {}) },
          parameters: [...(d.parameters ?? [])],
          hitCount: 0,
          firstSeenAt: now,
          lastSeenAt: now,
          statusCodes: {},
        });
      }
      this.changed.add(key);
    }
    return { added, merged };
  }

  /** Attach a sink a parameter is known to reach (from correlation), by endpoint and parameter. */
  attachSink(endpointId: string, parameterName: string, sink: string): boolean {
    for (const [key, endpoint] of this.endpoints) {
      if (endpoint.id !== endpointId) continue;
      const parameter = endpoint.parameters.find((p) => p.name === parameterName);
      if (!parameter) return false;
      parameter.reachesSinks = [...new Set([...(parameter.reachesSinks ?? []), sink])];
      this.changed.add(key);
      return true;
    }
    return false;
  }

  find(host: string, method: string, routeTemplate: string, applicationId: string = this.applicationId): Endpoint | undefined {
    return this.endpoints.get(endpointKey(applicationId, host, method, routeTemplate));
  }

  byId(id: string): Endpoint | undefined {
    for (const endpoint of this.endpoints.values()) if (endpoint.id === id) return endpoint;
    return undefined;
  }

  /** Endpoints that changed since the last drain, for persistence. */
  drainChanged(): Endpoint[] {
    const out: Endpoint[] = [];
    for (const key of this.changed) {
      const endpoint = this.endpoints.get(key);
      if (endpoint) out.push(endpoint);
    }
    this.changed.clear();
    return out;
  }

  list(): Endpoint[] {
    return [...this.endpoints.values()].sort((a, b) => a.host.localeCompare(b.host) || a.routeTemplate.localeCompare(b.routeTemplate) || a.method.localeCompare(b.method));
  }

  /** Load endpoints persisted earlier, so a restart does not forget the map. */
  load(endpoints: readonly Endpoint[]): void {
    for (const e of endpoints) this.endpoints.set(endpointKey(e.applicationId, e.host, e.method, e.routeTemplate), { ...e, parameters: [...e.parameters] });
  }

  summary(): ExposureTree['counts'] {
    const all = this.list();
    return {
      hosts: new Set(all.map((e) => e.host)).size,
      applications: new Set(all.map((e) => e.applicationId)).size,
      routes: new Set(all.map((e) => `${e.host}|${e.routeTemplate}`)).size,
      endpoints: all.length,
      parameters: all.reduce((n, e) => n + e.parameters.length, 0),
      anonymous: all.filter((e) => e.authentication === 'anonymous').length,
      unobserved: all.filter((e) => e.discoveredBy === 'source').length,
    };
  }

  /** The mandate's map, as a tree (optionally narrowed to one applicationId). */
  tree(applicationId?: string): ExposureTree {
    const filtered = applicationId ? this.list().filter((e) => e.applicationId === applicationId) : this.list();
    const domains: ExposureTree['domains'] = [];
    for (const endpoint of filtered) {
      let domain = domains.find((d) => d.host === endpoint.host);
      if (!domain) domains.push((domain = { host: endpoint.host, applications: [] }));
      let application = domain.applications.find((a) => a.applicationId === endpoint.applicationId);
      if (!application) domain.applications.push((application = { applicationId: endpoint.applicationId, routes: [] }));
      let route = application.routes.find((r) => r.routeTemplate === endpoint.routeTemplate);
      if (!route) application.routes.push((route = { routeTemplate: endpoint.routeTemplate, endpoints: [] }));
      route.endpoints.push({
        ...endpoint,
        inputs: endpoint.parameters.map((parameter) => ({
          parameter,
          inputSource: parameter.bindingSource ?? parameter.location,
          sinks: parameter.reachesSinks ?? [],
        })),
        authN: endpoint.authentication,
        authZ: endpoint.authorization,
      });
    }
    const counts = applicationId
      ? {
          hosts: new Set(filtered.map((e) => e.host)).size,
          applications: filtered.length ? 1 : 0,
          routes: new Set(filtered.map((e) => `${e.host}|${e.routeTemplate}`)).size,
          endpoints: filtered.length,
          parameters: filtered.reduce((n, e) => n + e.parameters.length, 0),
          anonymous: filtered.filter((e) => e.authentication === 'anonymous').length,
          unobserved: filtered.filter((e) => e.discoveredBy === 'source').length,
        }
      : this.summary();
    return { domains, counts };
  }
}

function widen(a: Parameter['shape'], b: NonNullable<Parameter['shape']>): NonNullable<Parameter['shape']> {
  if (!a) return b;
  return { length: Math.max(a.length, b.length), digits: a.digits || b.digits, letters: a.letters || b.letters, symbols: a.symbols || b.symbols };
}
