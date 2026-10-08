/**
 * Normalisation (Phase 2).
 *
 * Whatever observed the exchange, the engine reasons about one shape. The proxy hands over raw
 * headers and a bounded slice of each body; the ASP.NET observer hands over what the framework
 * already knows (route template, action, bound parameters, authentication result). Both end here,
 * as an `HttpSecurityRequest` and an `HttpSecurityResponse` with every credential and every body
 * value already gone.
 */
import { nanoid } from 'nanoid';
import type {
  AuthenticationContext,
  BodySummary,
  HandlerLocation,
  HttpMethod,
  HttpSecurityRequest,
  HttpSecurityResponse,
  Parameter,
  SessionContext,
} from '../security-core/models';
import {
  CREDENTIAL_HEADERS,
  authenticationFrom,
  cookieNames,
  hashValue,
  headerParameters,
  headerValue,
  redactHeaders,
  sessionFrom,
  sha256,
  shapeOf,
  valueKindOf,
} from './redaction';

export type RawHeaders = Record<string, string | string[] | undefined>;

/** What the proxy captured. Bodies are bounded slices, present only for analysis, never stored. */
export interface RawExchange {
  source: HttpSecurityRequest['source'];
  observedAt?: string;
  method: string;
  /** Full URL or origin-form path; host and scheme come from the URL or from `host`/`scheme`. */
  url: string;
  scheme?: 'http' | 'https';
  host?: string;
  port?: number;
  headers: RawHeaders;
  body?: Buffer;
  /** Total request body bytes, which may exceed the slice in `body`. */
  bodyBytes?: number;
  clientAddress?: string;
  routeTemplate?: string;
  handler?: HandlerLocation;
  /** True when SPECTRA sent the request itself; see HttpSecurityRequest.testTraffic. */
  testTraffic?: boolean;
  response?: {
    statusCode: number;
    headers: RawHeaders;
    body?: Buffer;
    bodyBytes?: number;
    durationMs: number;
  };
}

/** What the ASP.NET observer middleware sends: already redacted, framework facts included. */
export interface ObserverEvent {
  observedAt?: string;
  method: string;
  scheme: 'http' | 'https';
  host: string;
  port: number;
  path: string;
  query?: Record<string, string | string[]> | string;
  routeTemplate?: string;
  handler?: HandlerLocation;
  /** Names with values only where the observer kept them; the observer applies the same allow-list. */
  headers?: Record<string, string | null>;
  cookieNames?: string[];
  contentType?: string | null;
  body?: BodySummary;
  boundParameters?: Array<{ name: string; bindingSource?: string; location?: Parameter['location']; valueKind?: Parameter['valueKind']; shape?: Parameter['shape'] }>;
  authentication?: Partial<AuthenticationContext>;
  sessionHash?: string;
  clientHash?: string;
  response?: {
    statusCode: number;
    headers?: Record<string, string | null>;
    contentType?: string | null;
    bytes?: number;
    durationMs?: number;
    redirectLocation?: string | null;
  };
}

const METHODS: readonly HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD', 'TRACE', 'CONNECT'];
const MAX_FIELDS = 200;
const MAX_DEPTH_BYTES = 1024 * 1024;

export function methodOf(value: string): HttpMethod {
  const upper = value.toUpperCase();
  return (METHODS as readonly string[]).includes(upper) ? (upper as HttpMethod) : 'GET';
}

/** A route template guessed from a path: numbers, GUIDs and long hashes become placeholders. */
export function inferRouteTemplate(path: string): string {
  return path
    .split('/')
    .map((segment) => {
      if (!segment) return segment;
      if (/^\d+$/.test(segment)) return '{id}';
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segment)) return '{guid}';
      if (/^[0-9a-f]{24,}$/i.test(segment)) return '{hash}';
      if (/^[A-Za-z0-9_-]{20,}$/.test(segment) && /\d/.test(segment) && /[A-Za-z]/.test(segment)) return '{token}';
      return segment;
    })
    .join('/');
}

/** Values of `{name}` or `:name` segments of a template, matched against a real path. */
export function pathParameters(template: string, path: string): Parameter[] {
  const templateSegments = template.split('/');
  const pathSegments = path.split('/');
  const params: Parameter[] = [];
  for (let i = 0; i < templateSegments.length && i < pathSegments.length; i += 1) {
    const t = templateSegments[i];
    const m = /^\{\*{0,2}(\w+)(?::[^}]*)?\??\}$|^:(\w+)$/.exec(t);
    if (!m) continue;
    const name = m[1] ?? m[2];
    const value = decodeURIComponent(pathSegments.slice(i).join('/').split('/')[0] ?? '');
    params.push({ name, location: 'path', valueKind: /^-?\d+(\.\d+)?$/.test(value) ? 'number' : 'string', shape: shapeOf(value), bindingSource: 'route' });
  }
  return params;
}

export function queryParameters(search: string | URLSearchParams | Record<string, string | string[]>): Parameter[] {
  const params: Parameter[] = [];
  const seen = new Set<string>();
  const add = (name: string, value: string) => {
    if (seen.has(name) || params.length >= MAX_FIELDS) return;
    seen.add(name);
    params.push({ name, location: 'query', valueKind: /^-?\d+(\.\d+)?$/.test(value) ? 'number' : value === 'true' || value === 'false' ? 'boolean' : 'string', shape: shapeOf(value), bindingSource: 'query' });
  };
  if (typeof search === 'string' || search instanceof URLSearchParams) {
    const sp = typeof search === 'string' ? new URLSearchParams(search.startsWith('?') ? search.slice(1) : search) : search;
    for (const [name, value] of sp) add(name, value);
  } else {
    for (const [name, value] of Object.entries(search)) add(name, Array.isArray(value) ? value.join(',') : value);
  }
  return params;
}

/** The body, summarised: kind, size, field names and file facts. The bytes themselves are not kept. */
export function summariseBody(contentType: string | null, body: Buffer | undefined, totalBytes: number): { summary: BodySummary; parameters: Parameter[] } {
  const type = (contentType ?? '').toLowerCase();
  const bytes = totalBytes || body?.length || 0;
  if (!bytes) return { summary: { kind: 'none', bytes: 0 }, parameters: [] };
  const digest = body ? sha256(body.toString('latin1')) : undefined;
  const text = body && body.length <= MAX_DEPTH_BYTES ? body.toString('utf8') : undefined;

  if (type.includes('json')) {
    const fieldNames: string[] = [];
    const parameters: Parameter[] = [];
    if (text) {
      try {
        const parsed = JSON.parse(text) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          for (const [name, value] of Object.entries(parsed as Record<string, unknown>).slice(0, MAX_FIELDS)) {
            fieldNames.push(name);
            parameters.push({ name, location: 'body', valueKind: valueKindOf(value), shape: typeof value === 'string' ? shapeOf(value) : undefined, bindingSource: 'body' });
          }
        } else if (Array.isArray(parsed)) {
          parameters.push({ name: '$', location: 'body', valueKind: 'array', bindingSource: 'body' });
        }
      } catch {
        /* not valid JSON: a fact for the analyzers, not an error */
      }
    }
    return { summary: { kind: 'json', bytes, fieldNames, digest }, parameters };
  }

  if (type.includes('application/x-www-form-urlencoded')) {
    const params = text ? queryParameters(text).map((p) => ({ ...p, location: 'form' as const, bindingSource: 'form' })) : [];
    return { summary: { kind: 'form', bytes, fieldNames: params.map((p) => p.name), digest }, parameters: params };
  }

  if (type.includes('multipart/')) {
    const boundary = /boundary=("?)([^";]+)\1/i.exec(contentType ?? '')?.[2];
    const parsed = body && boundary ? parseMultipart(body, boundary) : { fields: [], files: [] };
    const parameters: Parameter[] = [
      ...parsed.fields.map((f) => ({ name: f.name, location: 'multipart' as const, valueKind: 'string' as const, shape: shapeOf(f.value), bindingSource: 'form' })),
      ...parsed.files.map((f) => ({ name: f.fieldName, location: 'file' as const, valueKind: 'file' as const, bindingSource: 'form' })),
    ];
    return {
      summary: { kind: 'multipart', bytes, fieldNames: parsed.fields.map((f) => f.name), files: parsed.files, digest },
      parameters,
    };
  }

  if (type.includes('xml')) {
    const parameters: Parameter[] = [];
    const fieldNames: string[] = [];
    if (text) {
      const root = /<([A-Za-z_][\w.-]*)[\s>]/.exec(text.replace(/<\?xml[^>]*\?>/, '').replace(/<!DOCTYPE[^>]*>/i, ''))?.[1];
      if (root) fieldNames.push(root);
      const children = new Set<string>();
      for (const m of text.matchAll(/<([A-Za-z_][\w.-]*)(?:\s[^>]*)?>[^<]*<\/\1>/g)) {
        if (children.size >= MAX_FIELDS) break;
        children.add(m[1]);
      }
      for (const name of children) {
        fieldNames.push(name);
        parameters.push({ name, location: 'body', valueKind: 'string', bindingSource: 'xml' });
      }
      if (/<!DOCTYPE|<!ENTITY/i.test(text)) parameters.push({ name: '<!DOCTYPE>', location: 'body', valueKind: 'unknown', bindingSource: 'xml' });
    }
    return { summary: { kind: 'xml', bytes, fieldNames, digest }, parameters };
  }

  if (type.startsWith('text/') || !type) {
    return { summary: { kind: 'text', bytes, digest }, parameters: text ? [{ name: '$body', location: 'body', valueKind: 'string', shape: shapeOf(text) }] : [] };
  }
  return { summary: { kind: 'binary', bytes, digest }, parameters: [{ name: '$body', location: 'body', valueKind: 'file' }] };
}

interface MultipartResult {
  fields: Array<{ name: string; value: string }>;
  files: Array<{ fieldName: string; fileName: string | null; contentType: string | null; bytes: number }>;
}

/** A small multipart reader: part headers and sizes. Field values are used for shape only. */
export function parseMultipart(body: Buffer, boundary: string): MultipartResult {
  const result: MultipartResult = { fields: [], files: [] };
  const delimiter = Buffer.from(`--${boundary}`);
  let position = body.indexOf(delimiter);
  while (position !== -1 && result.fields.length + result.files.length < MAX_FIELDS) {
    const start = position + delimiter.length;
    if (body.slice(start, start + 2).toString() === '--') break;
    const headerEnd = body.indexOf('\r\n\r\n', start);
    if (headerEnd === -1) break;
    const next = body.indexOf(delimiter, headerEnd);
    const contentEnd = next === -1 ? body.length : next - 2;
    const headers = body.slice(start, headerEnd).toString('utf8');
    const disposition = /content-disposition:[^\n]*?name="([^"]*)"(?:[^\n]*?filename="([^"]*)")?/i.exec(headers);
    const partType = /content-type:\s*([^\r\n;]+)/i.exec(headers)?.[1]?.trim() ?? null;
    const name = disposition?.[1] ?? `part${result.fields.length + result.files.length + 1}`;
    const fileName = disposition?.[2];
    const size = Math.max(0, contentEnd - (headerEnd + 4));
    if (fileName !== undefined || partType) {
      result.files.push({ fieldName: name, fileName: fileName ?? null, contentType: partType, bytes: size });
    } else {
      result.fields.push({ name, value: body.slice(headerEnd + 4, contentEnd).toString('utf8').slice(0, 4096) });
    }
    position = next;
  }
  return result;
}

function parseUrl(raw: RawExchange): { scheme: 'http' | 'https'; host: string; port: number; path: string; search: string } {
  let url: URL;
  if (/^https?:\/\//i.test(raw.url)) {
    url = new URL(raw.url);
  } else {
    const hostHeader = raw.host ?? headerValue(raw.headers, 'host') ?? 'localhost';
    url = new URL(raw.url, `${raw.scheme ?? 'http'}://${hostHeader}`);
  }
  const scheme = (raw.scheme ?? (url.protocol === 'https:' ? 'https' : 'http')) as 'http' | 'https';
  const port = raw.port ?? (url.port ? Number(url.port) : scheme === 'https' ? 443 : 80);
  return { scheme, host: raw.host ?? url.hostname, port, path: url.pathname, search: url.search };
}

/** The proxy's raw capture to the engine's shape. */
export function normalizeExchange(raw: RawExchange): { request: HttpSecurityRequest; response?: HttpSecurityResponse } {
  const { scheme, host, port, path, search } = parseUrl(raw);
  const method = methodOf(raw.method);
  const contentType = headerValue(raw.headers, 'content-type') ?? null;
  const declaredBytes = Number(headerValue(raw.headers, 'content-length') ?? 0) || 0;
  const bodyBytes = raw.bodyBytes ?? Math.max(declaredBytes, raw.body?.length ?? 0);
  const { summary, parameters: bodyParams } = summariseBody(contentType, raw.body, bodyBytes);
  const routeTemplate = raw.routeTemplate ?? inferRouteTemplate(path);
  const names = cookieNames(raw.headers.cookie);

  const parameters: Parameter[] = [
    ...pathParameters(routeTemplate, path),
    ...queryParameters(search),
    ...headerParameters(raw.headers),
    ...names.map((name): Parameter => ({ name, location: 'cookie', valueKind: 'string' })),
    ...bodyParams,
  ];

  const request: HttpSecurityRequest = {
    id: nanoid(),
    observedAt: raw.observedAt ?? new Date().toISOString(),
    source: raw.source,
    method,
    scheme,
    host,
    port,
    path,
    routeTemplate,
    parameters,
    headers: redactHeaders(raw.headers),
    cookieNames: names,
    contentType,
    body: summary,
    authentication: authenticationFrom(raw.headers),
    session: sessionFrom(raw.headers, raw.response?.headers['set-cookie']),
    clientHash: raw.clientAddress ? hashValue(raw.clientAddress) : undefined,
    handler: raw.handler,
    ...(raw.testTraffic ? { testTraffic: true } : {}),
  };

  let response: HttpSecurityResponse | undefined;
  if (raw.response) {
    const responseType = headerValue(raw.response.headers, 'content-type') ?? null;
    const location = headerValue(raw.response.headers, 'location');
    response = {
      requestId: request.id,
      statusCode: raw.response.statusCode,
      headers: redactHeaders(raw.response.headers),
      contentType: responseType,
      bytes: raw.response.bodyBytes ?? raw.response.body?.length ?? 0,
      durationMs: raw.response.durationMs,
      redirectLocation: raw.response.statusCode >= 300 && raw.response.statusCode < 400 && location ? location : undefined,
      digest: raw.response.body ? sha256(raw.response.body.toString('latin1')) : undefined,
    };
  }
  return { request, response };
}

/** The observer's event to the engine's shape. The observer already redacted; this only completes. */
export function normalizeObserverEvent(event: ObserverEvent): { request: HttpSecurityRequest; response?: HttpSecurityResponse } {
  const method = methodOf(event.method);
  const path = event.path.startsWith('/') ? event.path : `/${event.path}`;
  const routeTemplate = event.routeTemplate ?? inferRouteTemplate(path);
  const query = event.query ? queryParameters(event.query) : [];
  const names = event.cookieNames ?? [];
  const bound: Parameter[] = (event.boundParameters ?? []).map((p) => ({
    name: p.name,
    location: p.location ?? locationOfBinding(p.bindingSource),
    valueKind: p.valueKind ?? 'unknown',
    bindingSource: p.bindingSource,
    shape: p.shape,
  }));
  const seen = new Set(bound.map((p) => `${p.location}:${p.name}`));
  const parameters = [
    ...bound,
    ...pathParameters(routeTemplate, path).filter((p) => !seen.has(`path:${p.name}`)),
    ...query.filter((p) => !seen.has(`query:${p.name}`)),
    ...names.filter((n) => !seen.has(`cookie:${n}`)).map((name): Parameter => ({ name, location: 'cookie', valueKind: 'string' })),
  ];

  // The observer applies the same allow-list; credential headers lose their value here regardless.
  const safeHeaders: Record<string, string | null> = {};
  for (const [name, value] of Object.entries(event.headers ?? {})) {
    const key = name.toLowerCase();
    safeHeaders[key] = CREDENTIAL_HEADERS.has(key) ? null : value;
  }

  const authentication: AuthenticationContext = {
    scheme: event.authentication?.scheme ?? 'unknown',
    authenticated: event.authentication?.authenticated ?? 'unknown',
    principalHash: event.authentication?.principalHash,
    claimNames: event.authentication?.claimNames,
    tokenType: event.authentication?.tokenType,
    jwt: event.authentication?.jwt,
  };
  const session: SessionContext = { sessionHash: event.sessionHash, cookieNames: names };

  const request: HttpSecurityRequest = {
    id: nanoid(),
    observedAt: event.observedAt ?? new Date().toISOString(),
    source: 'observer',
    method,
    scheme: event.scheme,
    host: event.host,
    port: event.port,
    path,
    routeTemplate,
    parameters,
    headers: safeHeaders,
    cookieNames: names,
    contentType: event.contentType ?? null,
    body: event.body ?? { kind: 'none', bytes: 0 },
    authentication,
    session,
    clientHash: event.clientHash,
    handler: event.handler,
  };

  const response: HttpSecurityResponse | undefined = event.response
    ? {
        requestId: request.id,
        statusCode: event.response.statusCode,
        headers: Object.fromEntries(Object.entries(event.response.headers ?? {}).map(([k, v]) => [k.toLowerCase(), k.toLowerCase() === 'set-cookie' ? null : v])),
        contentType: event.response.contentType ?? null,
        bytes: event.response.bytes ?? 0,
        durationMs: event.response.durationMs ?? 0,
        redirectLocation: event.response.redirectLocation ?? undefined,
      }
    : undefined;
  return { request, response };
}

function locationOfBinding(binding: string | undefined): Parameter['location'] {
  switch ((binding ?? '').toLowerCase()) {
    case 'path':
    case 'route':
      return 'path';
    case 'query':
      return 'query';
    case 'header':
      return 'header';
    case 'form':
      return 'form';
    case 'formfile':
    case 'file':
      return 'file';
    case 'body':
    default:
      return 'body';
  }
}
