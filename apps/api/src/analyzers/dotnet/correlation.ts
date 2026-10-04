/**
 * Runtime <-> source correlation for .NET (Phase 3, mandate section 7).
 *
 * Joins what the code declares (the semantics document) with what traffic shows (the exposure map)
 * so a finding can say which route reaches the weak line, through which controller, service and
 * repository, and whether that route has been seen live. The join works both ways:
 *
 *   endpoint -> route -> controller/action -> service -> repository -> sink   (what can this route reach?)
 *   sink -> enclosing method -> callers ... -> action -> route -> endpoint    (who can reach this line?)
 *
 * Every step keeps its resolution: `semantic` when the compiler resolved it, `syntactic` when only
 * the text did, `heuristic` when we matched a method by name across the code base. Confidence moves
 * only through Evidence records, so the number can always be explained.
 */
import type { Endpoint, Evidence, FindingOrigin, WhereFacts } from '../../security-core/models';
import { makeEvidence } from '../../security-core/evidence';
import { normaliseTemplate, type ExposureMap } from '../../traffic/exposureMap';
import { declaredEndpoints, type DeclaredEndpoint, type SemanticsDocument, type SemCall, type SemLocation, type SemMethod, type SemSink, type SemType } from './semantics';

export type StepResolution = 'semantic' | 'syntactic' | 'heuristic';

export interface ChainStep {
  kind: 'endpoint' | 'layer' | 'controller' | 'action' | 'handler' | 'service' | 'repository' | 'component' | 'sink';
  name: string;
  detail?: string;
  location?: SemLocation;
  resolution: StepResolution;
}

export interface MethodNode {
  id: string;
  typeName: string;
  typeFullName: string;
  typeKind: string;
  methodName: string;
  location: SemLocation;
  parameters: string[];
  /** The role the type plays in the chain, from its name and base types. */
  role: 'controller' | 'handler' | 'service' | 'repository' | 'component';
}

export interface ResolvedCall {
  edge: SemCall;
  target: MethodNode;
  resolution: StepResolution;
}

export interface WebConfigFacts {
  file: string;
  authenticationMode?: string;
  customErrors?: string;
  debug?: boolean;
  enableVersionHeader?: boolean;
  maxAllowedContentLength?: number;
  requestFiltering: boolean;
  httpOnlyCookies?: boolean;
  requireSSL?: boolean;
  customHeaders: string[];
  handlers: string[];
  modules: string[];
  rewrite: boolean;
}

export interface SourceGraph {
  semantics: SemanticsDocument;
  endpoints: DeclaredEndpoint[];
  methods: Map<string, MethodNode>;
  /** `Type.Method` -> method ids (overloads share a name). */
  byTypeAndName: Map<string, string[]>;
  /** method name -> method ids across the code base, for unresolved `_field.Method` calls. */
  byName: Map<string, string[]>;
  /** interface short name -> implementing type short names. */
  implementations: Map<string, string[]>;
  callsFrom: Map<string, ResolvedCall[]>;
  callsTo: Map<string, ResolvedCall[]>;
  sinks: Map<string, SemSink>;
  sinksByMethod: Map<string, SemSink[]>;
  webConfig?: WebConfigFacts;
  layers: ChainStep[];
  notes: string[];
}

const FRAMEWORK_INTERFACES = new Set(['IDisposable', 'IAsyncDisposable', 'IActionFilter', 'IAsyncActionFilter', 'IFilterMetadata', 'IEnumerable', 'IEquatable', 'IComparable', 'INotifyPropertyChanged']);
const MAX_DEPTH = 8;

// ------------------------------------------------------------------------------------------------
// Building the graph
// ------------------------------------------------------------------------------------------------

export function buildSourceGraph(semantics: SemanticsDocument, files?: Readonly<Record<string, string>>): SourceGraph {
  const graph: SourceGraph = {
    semantics,
    endpoints: declaredEndpoints(semantics),
    methods: new Map(),
    byTypeAndName: new Map(),
    byName: new Map(),
    implementations: new Map(),
    callsFrom: new Map(),
    callsTo: new Map(),
    sinks: new Map(),
    sinksByMethod: new Map(),
    layers: [],
    notes: [],
  };

  const controllerNames = new Set(semantics.controllers.map((c) => c.name));
  for (const type of semantics.types) {
    for (const iface of type.interfaces) {
      if (FRAMEWORK_INTERFACES.has(iface)) continue;
      push(graph.implementations, iface, type.name);
    }
    for (const method of type.methods) addMethod(graph, type, method, controllerNames.has(type.name) ? 'controller' : roleOf(type));
  }
  for (const endpoint of semantics.minimalEndpoints) {
    if (graph.methods.has(endpoint.id)) continue;
    graph.methods.set(endpoint.id, {
      id: endpoint.id,
      typeName: '<minimal>',
      typeFullName: '<minimal>',
      typeKind: 'lambda',
      methodName: `${endpoint.httpMethods.join('|')} ${endpoint.routeTemplate}`,
      location: endpoint.location,
      parameters: endpoint.parameters.map((p) => p.name),
      role: 'handler',
    });
  }
  // Controller actions may be absent from Types when the extractor is the fallback; make sure each handler is a node.
  for (const controller of semantics.controllers) {
    for (const action of controller.actions) {
      if (graph.methods.has(action.id)) continue;
      const node: MethodNode = { id: action.id, typeName: controller.name, typeFullName: controller.fullName, typeKind: 'class', methodName: action.name, location: action.location, parameters: action.parameters.map((p) => p.name), role: 'controller' };
      graph.methods.set(action.id, node);
      push(graph.byTypeAndName, `${controller.name}.${action.name}`, action.id);
      push(graph.byName, action.name, action.id);
    }
  }

  for (const sink of semantics.sinks) {
    graph.sinks.set(sink.id, sink);
    push(graph.sinksByMethod, sink.enclosingMethodId, sink);
  }

  for (const edge of semantics.calls) {
    for (const resolved of resolveCall(graph, edge)) {
      pushValue(graph.callsFrom, edge.from, resolved);
      pushValue(graph.callsTo, resolved.target.id, resolved);
    }
  }

  graph.layers = layersOf(semantics, graph.notes);
  if (files) {
    const webConfig = webConfigFacts(files);
    if (webConfig) {
      graph.webConfig = webConfig;
      graph.layers.unshift(webConfigLayer(webConfig));
    }
  }
  return graph;
}

function addMethod(graph: SourceGraph, type: SemType, method: SemMethod, role: MethodNode['role']): void {
  const node: MethodNode = {
    id: method.id,
    typeName: type.name,
    typeFullName: type.fullName,
    typeKind: type.kind,
    methodName: method.name,
    location: method.location,
    parameters: method.parameters.map((p) => p.name),
    role,
  };
  graph.methods.set(method.id, node);
  push(graph.byTypeAndName, `${type.name}.${method.name}`, method.id);
  push(graph.byName, method.name, method.id);
}

function roleOf(type: SemType): MethodNode['role'] {
  const name = type.name;
  if (/(Repository|Repo|Store|Dal|Dao|DbContext|Context|Gateway)$/.test(name) || type.baseTypes.some((b) => /DbContext$/.test(b))) return 'repository';
  if (/(Service|Manager|Handler|Processor|UseCase|Facade|Orchestrator|Provider)$/.test(name)) return 'service';
  return 'component';
}

/** Turn a `Type.Method` or `_field.Method` edge into concrete method nodes, with how sure we are. */
function resolveCall(graph: SourceGraph, edge: SemCall): ResolvedCall[] {
  const dot = edge.to.lastIndexOf('.');
  const receiver = dot >= 0 ? edge.to.slice(0, dot) : '';
  const methodName = dot >= 0 ? edge.to.slice(dot + 1) : edge.to;
  const from = graph.methods.get(edge.from);
  const out: ResolvedCall[] = [];
  const add = (ids: string[] | undefined, resolution: StepResolution) => {
    for (const id of ids ?? []) {
      if (id === edge.from) continue;
      const target = graph.methods.get(id);
      if (target) out.push({ edge, target, resolution });
    }
  };

  if (edge.resolution === 'semantic' && receiver) {
    // Direct hit on a type in the code base.
    add(graph.byTypeAndName.get(`${receiver}.${methodName}`), 'semantic');
    // Or a call through an interface: every implementation is a possible target.
    for (const impl of graph.implementations.get(receiver) ?? []) add(graph.byTypeAndName.get(`${impl}.${methodName}`), 'semantic');
    if (out.length) return out;
  }

  // `_repo.Find`, `service.Load`, `Helper.Run`: match on the method name across the code base.
  const bare = receiver.split('.').pop() ?? '';
  const typeCandidates = bare && /^[A-Z]/.test(bare) ? graph.byTypeAndName.get(`${bare}.${methodName}`) : undefined;
  if (typeCandidates?.length) {
    add(typeCandidates, 'syntactic');
    return out;
  }
  const candidates = (graph.byName.get(methodName) ?? []).filter((id) => {
    const node = graph.methods.get(id);
    return node && node.role !== 'controller' && node.role !== 'handler' && (!from || node.typeName !== from.typeName);
  });
  if (candidates.length > 0 && candidates.length <= 3) add(candidates, 'heuristic');
  return out;
}

function layersOf(semantics: SemanticsDocument, notes: string[]): ChainStep[] {
  const middleware = [...semantics.startup.middleware].sort((a, b) => a.order - b.order);
  if (!middleware.length) return [];
  const names = middleware.map((m) => m.api);
  const authn = names.indexOf('UseAuthentication');
  const authz = names.indexOf('UseAuthorization');
  const routing = names.indexOf('UseRouting');
  if (authz >= 0 && authn > authz) notes.push('UseAuthorization runs before UseAuthentication: policies are evaluated against an unauthenticated principal');
  if (authz >= 0 && authn < 0) notes.push('UseAuthorization without UseAuthentication: nothing establishes the principal that policies check');
  if (routing >= 0 && authz >= 0 && authz < routing) notes.push('UseAuthorization runs before UseRouting: endpoint metadata such as [Authorize] is not yet known');
  if (semantics.startup.fallbackPolicyRequiresAuthentication) notes.push('FallbackPolicy requires an authenticated user: endpoints without [AllowAnonymous] require authentication');
  return [
    {
      kind: 'layer',
      name: 'middleware',
      detail: names.join(' -> '),
      location: middleware[0].location,
      resolution: 'syntactic',
    },
  ];
}

// ------------------------------------------------------------------------------------------------
// web.config (IIS) facts
// ------------------------------------------------------------------------------------------------

const WEB_CONFIG = /(^|\/)web\.config$/i;

export function webConfigFacts(files: Readonly<Record<string, string>>): WebConfigFacts | undefined {
  const entry = Object.entries(files).find(([name]) => WEB_CONFIG.test(name.replace(/\\/g, '/')));
  if (!entry) return undefined;
  const [file, xml] = entry;
  const attr = (element: RegExp, name: string): string | undefined => {
    const m = element.exec(xml);
    if (!m) return undefined;
    const a = new RegExp(`\\b${name}\\s*=\\s*"([^"]*)"`, 'i').exec(m[0]);
    return a ? a[1] : undefined;
  };
  const names = (section: RegExp): string[] => {
    const m = section.exec(xml);
    if (!m) return [];
    return [...m[0].matchAll(/<(?:add|remove)\s+[^>]*\bname\s*=\s*"([^"]*)"/gi)].map((x) => x[1]);
  };
  const maxLength = attr(/<requestLimits\b[^>]*>/i, 'maxAllowedContentLength');
  return {
    file,
    authenticationMode: attr(/<authentication\b[^>]*>/i, 'mode'),
    customErrors: attr(/<customErrors\b[^>]*>/i, 'mode'),
    debug: bool(attr(/<compilation\b[^>]*>/i, 'debug')),
    enableVersionHeader: bool(attr(/<httpRuntime\b[^>]*>/i, 'enableVersionHeader')),
    maxAllowedContentLength: maxLength ? Number(maxLength) : undefined,
    requestFiltering: /<requestFiltering\b/i.test(xml),
    httpOnlyCookies: bool(attr(/<httpCookies\b[^>]*>/i, 'httpOnlyCookies')),
    requireSSL: bool(attr(/<httpCookies\b[^>]*>/i, 'requireSSL')),
    customHeaders: names(/<customHeaders\b[\s\S]*?<\/customHeaders>/i),
    handlers: names(/<handlers\b[\s\S]*?<\/handlers>/i),
    modules: names(/<modules\b[\s\S]*?<\/modules>/i),
    rewrite: /<rewrite\b/i.test(xml),
  };
}

function bool(value: string | undefined): boolean | undefined {
  if (value === undefined) return undefined;
  return /^true$/i.test(value);
}

function webConfigLayer(facts: WebConfigFacts): ChainStep {
  const parts: string[] = [];
  if (facts.authenticationMode) parts.push(`authentication=${facts.authenticationMode}`);
  if (facts.requestFiltering) parts.push(`requestFiltering${facts.maxAllowedContentLength ? ` (max ${facts.maxAllowedContentLength} bytes)` : ''}`);
  if (facts.customErrors) parts.push(`customErrors=${facts.customErrors}`);
  if (facts.debug !== undefined) parts.push(`debug=${facts.debug}`);
  if (facts.customHeaders.length) parts.push(`headers: ${facts.customHeaders.join(', ')}`);
  if (facts.rewrite) parts.push('rewrite rules');
  return { kind: 'layer', name: 'IIS web.config', detail: parts.join('; ') || 'present', location: { file: facts.file, line: 1, endLine: 1 }, resolution: 'syntactic' };
}

// ------------------------------------------------------------------------------------------------
// Forward: what can a route reach?
// ------------------------------------------------------------------------------------------------

export interface ReachableSink {
  sink: SemSink;
  /** Handler -> ... -> the method that holds the sink. */
  path: MethodNode[];
  /** The weakest link on the way. */
  resolution: StepResolution;
  depth: number;
}

export function reachableSinks(graph: SourceGraph, handlerId: string, maxDepth = MAX_DEPTH): ReachableSink[] {
  const start = graph.methods.get(handlerId);
  const out: ReachableSink[] = [];
  const seen = new Map<string, number>();
  const queue: Array<{ id: string; path: MethodNode[]; resolution: StepResolution; depth: number }> = [{ id: handlerId, path: start ? [start] : [], resolution: 'semantic', depth: 0 }];
  while (queue.length) {
    const current = queue.shift()!;
    const previous = seen.get(current.id);
    if (previous !== undefined && previous <= current.depth) continue;
    seen.set(current.id, current.depth);
    for (const sink of graph.sinksByMethod.get(current.id) ?? []) out.push({ sink, path: current.path, resolution: current.resolution, depth: current.depth });
    if (current.depth >= maxDepth) continue;
    for (const call of graph.callsFrom.get(current.id) ?? []) {
      queue.push({ id: call.target.id, path: [...current.path, call.target], resolution: weaker(current.resolution, weaker(call.resolution, call.edge.resolution)), depth: current.depth + 1 });
    }
  }
  return out;
}

function weaker(a: StepResolution, b: StepResolution): StepResolution {
  const rank: Record<StepResolution, number> = { semantic: 0, syntactic: 1, heuristic: 2 };
  return rank[a] >= rank[b] ? a : b;
}

export interface EndpointCorrelation {
  declared: DeclaredEndpoint;
  handler: MethodNode | undefined;
  chain: ChainStep[];
  sinks: ReachableSink[];
  /** Input parameter -> sinks its text is known to reach, with the hop where it was seen. */
  parameterFlows: Array<{ parameter: string; sinkId: string; sinkLabel: string; via: string[]; resolution: StepResolution }>;
}

/** Find the declared endpoint behind an observed one. Templates compare after normalisation; methods exactly. */
export function matchDeclared(graph: SourceGraph, method: string, routeTemplate: string): DeclaredEndpoint | undefined {
  const wanted = normaliseTemplate(routeTemplate);
  const verb = method.toUpperCase();
  return graph.endpoints.find((e) => e.method === verb && normaliseTemplate(e.routeTemplate) === wanted) ?? graph.endpoints.find((e) => e.method === verb && sameShape(normaliseTemplate(e.routeTemplate), wanted));
}

/** `/api/users/{id}` also matches the concrete `/api/users/42` when a runtime source had no template. */
function sameShape(template: string, concrete: string): boolean {
  const a = template.split('/');
  const b = concrete.split('/');
  if (a.length !== b.length) return false;
  return a.every((seg, i) => seg === b[i] || /^\{\w+\}$/.test(seg));
}

export function correlateEndpoint(graph: SourceGraph, endpoint: { method: string; routeTemplate: string }): EndpointCorrelation | undefined {
  const declared = matchDeclared(graph, endpoint.method, endpoint.routeTemplate);
  if (!declared) return undefined;
  return describeDeclared(graph, declared);
}

export function describeDeclared(graph: SourceGraph, declared: DeclaredEndpoint): EndpointCorrelation {
  const handler = graph.methods.get(declared.handlerId);
  const sinks = reachableSinks(graph, declared.handlerId);
  const chain: ChainStep[] = [
    { kind: 'endpoint', name: `${declared.method} ${declared.routeTemplate}`, detail: declared.authentication === 'required' ? 'authentication required' : declared.authentication === 'anonymous' ? 'anonymous' : 'authentication unknown', location: handler?.location, resolution: 'semantic' },
    ...graph.layers,
  ];
  if (handler) {
    if (handler.role === 'controller') {
      chain.push({ kind: 'controller', name: handler.typeName, location: handler.location, resolution: 'semantic' });
      chain.push({ kind: 'action', name: handler.methodName, detail: `parameters: ${handler.parameters.join(', ') || 'none'}`, location: handler.location, resolution: 'semantic' });
    } else {
      chain.push({ kind: 'handler', name: handler.methodName, detail: `parameters: ${handler.parameters.join(', ') || 'none'}`, location: handler.location, resolution: 'semantic' });
    }
  }
  // The longest path shows the deepest chain; the other paths are summarised on the sink steps.
  const longest = sinks.reduce<ReachableSink | undefined>((best, s) => (!best || s.path.length > best.path.length ? s : best), undefined);
  for (const node of longest?.path.slice(1) ?? []) chain.push({ kind: node.role === 'controller' ? 'component' : node.role, name: `${node.typeName}.${node.methodName}`, location: node.location, resolution: longest?.resolution ?? 'semantic' });
  for (const reached of sinks) {
    chain.push({
      kind: 'sink',
      name: `${reached.sink.category}: ${reached.sink.api}`,
      detail: `${reached.sink.verdict} - ${reached.sink.argument.reason ?? reached.sink.argument.kind}${reached.depth ? ` (via ${reached.path.slice(1).map((n) => `${n.typeName}.${n.methodName}`).join(' -> ')})` : ''}`,
      location: reached.sink.location,
      resolution: weaker(reached.resolution, reached.sink.resolution === 'semantic' ? 'semantic' : 'syntactic'),
    });
  }
  return { declared, handler, chain, sinks, parameterFlows: parameterFlows(declared, handler, sinks) };
}

/**
 * Which inputs reach which sinks. At depth 0 the sink's own argument facts name the parameters. Deeper,
 * a handler parameter is matched to a callee parameter by name, which is a heuristic and is labelled one.
 */
function parameterFlows(declared: DeclaredEndpoint, handler: MethodNode | undefined, sinks: ReachableSink[]): EndpointCorrelation['parameterFlows'] {
  const inputs = new Set((declared.parameters ?? []).map((p) => p.name));
  const flows: EndpointCorrelation['parameterFlows'] = [];
  for (const reached of sinks) {
    const label = `${reached.sink.category}:${reached.sink.api}@${reached.sink.location.file}:${reached.sink.location.line}`;
    const via = reached.path.slice(1).map((n) => `${n.typeName}.${n.methodName}`);
    if (reached.depth === 0) {
      for (const name of reached.sink.argument.parameters) if (inputs.has(name)) flows.push({ parameter: name, sinkId: reached.sink.id, sinkLabel: label, via, resolution: reached.sink.resolution === 'semantic' ? 'semantic' : 'syntactic' });
      for (const source of reached.sink.argument.requestSources) flows.push({ parameter: source, sinkId: reached.sink.id, sinkLabel: label, via, resolution: 'syntactic' });
      continue;
    }
    // Deeper: the sink's argument names a parameter of the holding method; if the handler has one with the same name, assume it is passed along.
    const holder = reached.path[reached.path.length - 1];
    for (const name of reached.sink.argument.parameters) {
      if (holder && holder.parameters.includes(name) && inputs.has(name) && handler?.parameters.includes(name)) flows.push({ parameter: name, sinkId: reached.sink.id, sinkLabel: label, via, resolution: 'heuristic' });
    }
  }
  return flows;
}

/**
 * Put the declared routes on the exposure map and attach the sinks their inputs reach. Declared routes
 * go under every host the map already knows for the application (or `fallbackHost` when it knows none).
 */
export function correlateMap(graph: SourceGraph, map: ExposureMap, options: { applicationId?: string; hosts?: string[]; fallbackHost?: string } = {}): { added: number; merged: number; sinksAttached: number; hosts: string[] } {
  const applicationId = options.applicationId ?? map.applicationId;
  const known = map.list().filter((e) => e.applicationId === applicationId).map((e) => e.host);
  const hosts = options.hosts ?? (known.length ? [...new Set(known)] : [options.fallbackHost ?? 'localhost']);
  let added = 0;
  let merged = 0;
  let sinksAttached = 0;
  for (const host of hosts) {
    const result = map.mergeSource(host, graph.endpoints, applicationId);
    added += result.added;
    merged += result.merged;
    for (const declared of graph.endpoints) {
      const endpoint = map.find(host, declared.method, declared.routeTemplate, applicationId);
      if (!endpoint) continue;
      const correlation = describeDeclared(graph, declared);
      for (const flow of correlation.parameterFlows) {
        const name = flow.parameter.startsWith('Request.') ? undefined : flow.parameter;
        if (name && map.attachSink(endpoint.id, name, flow.sinkLabel)) sinksAttached += 1;
      }
    }
  }
  return { added, merged, sinksAttached, hosts };
}

// ------------------------------------------------------------------------------------------------
// Backward: who can reach this line?
// ------------------------------------------------------------------------------------------------

export type Exposure = 'observed' | 'declared' | 'unreachable' | 'unknown';

export interface LocationCorrelation {
  /** The sink at the location, when the semantics know one. */
  sink?: SemSink;
  /** The method holding the location. */
  method?: MethodNode;
  /** Routes that reach it, nearest first. Observed ones carry the runtime endpoint. */
  routes: Array<{ declared: DeclaredEndpoint; handler: MethodNode | undefined; path: MethodNode[]; resolution: StepResolution; observed?: Endpoint }>;
  exposure: Exposure;
  chain: ChainStep[];
  origin: FindingOrigin;
  where: Partial<WhereFacts>;
  notes: string[];
}

function sameFile(a: string, b: string): boolean {
  const x = a.replace(/\\/g, '/').toLowerCase();
  const y = b.replace(/\\/g, '/').toLowerCase();
  return x === y || x.endsWith(`/${y}`) || y.endsWith(`/${x}`);
}

export function methodAt(graph: SourceGraph, file: string, line: number): MethodNode | undefined {
  let best: MethodNode | undefined;
  for (const node of graph.methods.values()) {
    if (!sameFile(node.location.file, file)) continue;
    if (node.location.line <= line && line <= node.location.endLine) {
      if (!best || node.location.endLine - node.location.line < best.location.endLine - best.location.line) best = node;
    }
  }
  return best;
}

export function sinkAt(graph: SourceGraph, file: string, line: number, tolerance = 1): SemSink | undefined {
  let best: SemSink | undefined;
  for (const sink of graph.sinks.values()) {
    if (!sameFile(sink.location.file, file)) continue;
    const distance = Math.abs(sink.location.line - line);
    if (distance <= tolerance && (!best || distance < Math.abs(best.location.line - line))) best = sink;
  }
  return best;
}

/** Handlers (declared endpoints) from which `methodId` is reachable, with the path handler -> ... -> method. */
export function routesReaching(graph: SourceGraph, methodId: string, maxDepth = MAX_DEPTH): Array<{ declared: DeclaredEndpoint; handler: MethodNode | undefined; path: MethodNode[]; resolution: StepResolution }> {
  const byHandler = new Map<string, DeclaredEndpoint[]>();
  for (const e of graph.endpoints) push(byHandler, e.handlerId, e);
  const out: Array<{ declared: DeclaredEndpoint; handler: MethodNode | undefined; path: MethodNode[]; resolution: StepResolution }> = [];
  const seen = new Set<string>();
  const start = graph.methods.get(methodId);
  const queue: Array<{ id: string; path: MethodNode[]; resolution: StepResolution; depth: number }> = [{ id: methodId, path: start ? [start] : [], resolution: 'semantic', depth: 0 }];
  while (queue.length) {
    const current = queue.shift()!;
    if (seen.has(current.id)) continue;
    seen.add(current.id);
    for (const declared of byHandler.get(current.id) ?? []) out.push({ declared, handler: graph.methods.get(current.id), path: [...current.path].reverse(), resolution: current.resolution });
    if (current.depth >= maxDepth) continue;
    for (const call of graph.callsTo.get(current.id) ?? []) {
      const caller = graph.methods.get(call.edge.from);
      if (!caller) continue;
      queue.push({ id: caller.id, path: [...current.path, caller], resolution: weaker(current.resolution, weaker(call.resolution, call.edge.resolution)), depth: current.depth + 1 });
    }
  }
  return out;
}

const SETTING_SINKS = new Set(['TypeNameHandling', 'DtdProcessing', 'XmlResolver', 'ProhibitDtd']);

/**
 * Correlate one code location (a rule hit, a sink) with the routes that reach it and the traffic
 * seen on those routes.
 */
export function correlateLocation(graph: SourceGraph, where: { file: string; line?: number }, observed: readonly Endpoint[] = [], ruleId = ''): LocationCorrelation {
  const line = where.line ?? 0;
  const sink = line ? sinkAt(graph, where.file, line) : undefined;
  const method = sink ? graph.methods.get(sink.enclosingMethodId) ?? methodAt(graph, where.file, line) : line ? methodAt(graph, where.file, line) : undefined;
  const notes = [...graph.notes];
  const result: LocationCorrelation = { sink, method, routes: [], exposure: 'unknown', chain: [], origin: 'CODE', where: {}, notes };

  if (method) {
    result.where.className = method.typeName === '<minimal>' ? undefined : method.typeName;
    result.where.methodName = method.methodName;
    result.routes = routesReaching(graph, method.id).map((r) => {
      const runtime = observed.find((e) => e.method === r.declared.method && normaliseTemplate(e.routeTemplate) === normaliseTemplate(r.declared.routeTemplate));
      return runtime ? { ...r, observed: runtime } : r;
    });
    result.routes.sort((a, b) => Number(!!b.observed) - Number(!!a.observed) || a.path.length - b.path.length);
    result.exposure = result.routes.some((r) => r.observed) ? 'observed' : result.routes.length ? 'declared' : graph.endpoints.length ? 'unreachable' : 'unknown';
  } else if (sink) {
    result.exposure = graph.endpoints.length ? 'unreachable' : 'unknown';
  }

  const nearest = result.routes[0];
  if (nearest) {
    result.where.endpoint = { method: nearest.declared.method, routeTemplate: nearest.declared.routeTemplate };
    const inputs = new Set((nearest.declared.parameters ?? []).map((p) => p.name));
    const flowing = sink?.argument.parameters.find((p) => inputs.has(p));
    if (flowing) {
      const declaredParameter = nearest.declared.parameters!.find((p) => p.name === flowing)!;
      result.where.parameter = { name: declaredParameter.name, location: declaredParameter.location };
    } else if (sink?.argument.requestSources.length) {
      const source = sink.argument.requestSources[0];
      const location = source.endsWith('Query') ? 'query' : source.endsWith('Form') ? 'form' : source.endsWith('Headers') ? 'header' : source.endsWith('Cookies') ? 'cookie' : source.endsWith('RouteValues') ? 'path' : 'body';
      result.where.parameter = { name: source, location };
    }
    result.chain = chainFor(graph, nearest, sink);
  } else if (method) {
    if (method.role === 'controller') result.chain.push({ kind: 'controller', name: method.typeName, location: method.location, resolution: 'semantic' });
    result.chain.push({ kind: method.role === 'controller' ? 'action' : method.role, name: `${method.typeName}.${method.methodName}`, location: method.location, resolution: 'semantic' });
    if (sink) result.chain.push(sinkStep(sink, 'semantic'));
  }

  result.origin = originFor(sink, ruleId, result);
  return result;
}

function chainFor(graph: SourceGraph, route: LocationCorrelation['routes'][number], sink: SemSink | undefined): ChainStep[] {
  const chain: ChainStep[] = [
    {
      kind: 'endpoint',
      name: `${route.declared.method} ${route.declared.routeTemplate}`,
      detail: route.observed ? `observed ${route.observed.hitCount} time(s); ${route.observed.authentication} authentication` : `declared, not yet observed; ${route.declared.authentication ?? 'unknown'} authentication`,
      location: route.handler?.location,
      resolution: 'semantic',
    },
    ...graph.layers,
  ];
  route.path.forEach((node, index) => {
    if (index === 0 && node.role === 'controller') {
      chain.push({ kind: 'controller', name: node.typeName, location: node.location, resolution: 'semantic' });
      chain.push({ kind: 'action', name: node.methodName, detail: `parameters: ${node.parameters.join(', ') || 'none'}`, location: node.location, resolution: 'semantic' });
      return;
    }
    if (index === 0) {
      chain.push({ kind: 'handler', name: node.methodName, detail: `parameters: ${node.parameters.join(', ') || 'none'}`, location: node.location, resolution: 'semantic' });
      return;
    }
    chain.push({ kind: node.role === 'controller' ? 'component' : node.role, name: `${node.typeName}.${node.methodName}`, location: node.location, resolution: route.resolution });
  });
  if (sink) chain.push(sinkStep(sink, route.resolution));
  return chain;
}

function sinkStep(sink: SemSink, resolution: StepResolution): ChainStep {
  return {
    kind: 'sink',
    name: `${sink.category}: ${sink.api}`,
    detail: `${sink.verdict} - ${sink.argument.reason ?? sink.argument.kind}`,
    location: sink.location,
    resolution: weaker(resolution, sink.resolution === 'semantic' ? 'semantic' : 'syntactic'),
  };
}

/** Where the weakness lives, from what the code says. Rule-name heuristics stay in `classifyOrigin`; this adds what correlation knows. */
export function originFor(sink: SemSink | undefined, ruleId: string, correlation: Pick<LocationCorrelation, 'routes' | 'notes'>): FindingOrigin {
  if (sink && SETTING_SINKS.has(sink.api)) return 'CONFIGURATION';
  if (/\b(?:missing-auth|missing-authorization|idor|bola)\b/.test(ruleId)) return 'ARCHITECTURE';
  if (/\b(?:middleware-order|auth-order)\b/.test(ruleId) && correlation.notes.length) return 'ARCHITECTURE';
  return 'CODE';
}

/** The evidence correlation adds: reachability from traffic raises confidence, an unreachable sink lowers it. */
export function correlationEvidence(correlation: LocationCorrelation): Evidence[] {
  const out: Evidence[] = [];
  const nearest = correlation.routes[0];
  const location = correlation.sink ? { path: correlation.sink.location.file, line: correlation.sink.location.line } : correlation.method ? { path: correlation.method.location.file, line: correlation.method.location.line } : undefined;
  const chain = correlation.chain.map((s) => ({ kind: s.kind, name: s.name, detail: s.detail, file: s.location?.file, line: s.location?.line, resolution: s.resolution }));
  switch (correlation.exposure) {
    case 'observed': {
      const observed = correlation.routes.filter((r) => r.observed);
      const e = observed[0].observed!;
      out.push(
        makeEvidence({
          kind: 'evidence-correlation',
          summary: `Reachable from ${nearest.declared.method} ${nearest.declared.routeTemplate}, observed ${e.hitCount} time(s) with ${e.authentication} authentication${nearest.path.length > 1 ? ` through ${nearest.path.length - 1} call(s)` : ''}`,
          detail: { exposure: 'observed', routes: observed.map((r) => `${r.declared.method} ${r.declared.routeTemplate}`), hitCount: e.hitCount, authentication: e.authentication, resolution: nearest.resolution, chain },
          location,
          weight: nearest.resolution === 'heuristic' ? 0.6 : 1,
        }),
      );
      break;
    }
    case 'declared':
      out.push(
        makeEvidence({
          kind: 'evidence-correlation',
          summary: `Reachable from declared route ${nearest.declared.method} ${nearest.declared.routeTemplate} (${nearest.declared.authentication ?? 'unknown'} authentication); the route has not been observed yet`,
          detail: { exposure: 'declared', routes: correlation.routes.map((r) => `${r.declared.method} ${r.declared.routeTemplate}`), resolution: nearest.resolution, chain },
          location,
          weight: nearest.resolution === 'heuristic' ? 0.35 : 0.6,
        }),
      );
      break;
    case 'unreachable':
      out.push(
        makeEvidence({
          kind: 'evidence-correlation',
          summary: `No declared route reaches ${correlation.method ? `${correlation.method.typeName}.${correlation.method.methodName}` : 'this line'}; the code may be unused or reached only through paths the call graph does not see`,
          detail: { exposure: 'unreachable', declaredRoutes: correlation.routes.length, chain },
          location,
          direction: 'weakens',
          weight: 0.6,
        }),
      );
      break;
    default:
      break;
  }
  if (correlation.sink && correlation.sink.verdict === 'unsafe') {
    out.push(
      makeEvidence({
        kind: 'static-analysis',
        summary: `${correlation.sink.api} receives ${correlation.sink.argument.kind === 'none' ? 'no argument to protect it' : `${correlation.sink.argument.kind} text`}: ${correlation.sink.argument.reason ?? 'caller-controlled text reaches the sink'}`,
        detail: { sink: correlation.sink.api, category: correlation.sink.category, argument: correlation.sink.argument, resolution: correlation.sink.resolution },
        location: { path: correlation.sink.location.file, line: correlation.sink.location.line, endLine: correlation.sink.location.endLine },
        weight: correlation.sink.resolution === 'semantic' ? 1 : 0.7,
      }),
    );
  } else if (correlation.sink && correlation.sink.verdict === 'safe') {
    out.push(
      makeEvidence({
        kind: 'static-analysis',
        summary: `${correlation.sink.api} is used safely here: ${correlation.sink.argument.reason ?? correlation.sink.argument.kind}`,
        detail: { sink: correlation.sink.api, category: correlation.sink.category, argument: correlation.sink.argument, resolution: correlation.sink.resolution },
        location: { path: correlation.sink.location.file, line: correlation.sink.location.line },
        direction: 'weakens',
        weight: correlation.sink.resolution === 'semantic' ? 1 : 0.6,
      }),
    );
  }
  return out;
}

// ------------------------------------------------------------------------------------------------

function push<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const list = map.get(key);
  if (list) {
    if (!list.includes(value)) list.push(value);
  } else map.set(key, [value]);
}

function pushValue<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}
