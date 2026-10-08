/**
 * Sending one request (7 October 2026), on Node's `http` and `https` modules alone, as the proxy is.
 *
 * The request is built from what the person typed (query rows appended, auth turned into a header or
 * a query parameter, the body encoded for its mode), checked against the authorised scope, sent, and
 * the answer read in full up to 2 MB. Redirects are not followed unless asked; when they are, every
 * hop is checked against the scope again, and a hop that points outside it ends the send as refused
 * with nothing sent to that host. One deadline covers the whole chain. TRACE goes only to this
 * computer or to a running copy, over plain http, as the retest checks already do.
 */
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import zlib from 'node:zlib';
import { nanoid } from 'nanoid';
import { UnauthorizedTargetError } from '../../traffic/authorizedScope';
import { ApiClientError } from './errors';
import { isCredentialHeader } from './postman';
import { assertTargetAllowed, isInternalAddress, type AllowedTarget, type TargetKind, type TargetScope } from './targets';
import { MAX_BODY_BYTES, enabledRows, type AuthSpec, type FormField, type KeyValue, type RequestSpec } from './types';

export const MAX_TIMEOUT_MS = 30_000;
export const MAX_REDIRECTS = 5;
export const USER_AGENT = 'SPECTRA-API-client/1';

export interface SendOptions {
  /** For the whole chain, redirects included. At most 30 s. */
  timeoutMs?: number;
  followRedirects?: boolean;
  /** At most 5. */
  maxRedirects?: number;
  /** Accept a certificate this computer does not trust. Honoured only for loopback and app-run targets. */
  insecureTls?: boolean;
  /** The collection's or folder's auth, used when the request says `inherit`. */
  inheritedAuth?: AuthSpec;
}

/** A body as sent or as received. Text when it reads as text, base64 otherwise, cut at 2 MB. */
export interface BodyCapture {
  kind: 'text' | 'base64' | 'none';
  text?: string;
  base64?: string;
  /** Bytes on the wire, before any decoding. */
  bytes: number;
  truncated: boolean;
  contentType: string | null;
  /** A content-encoding that was decoded before the body was read. */
  encoding?: string;
  note?: string;
}

export interface RedirectHop {
  hop: number;
  status: number;
  from: string;
  location: string;
}

export interface SentRequest {
  method: string;
  url: string;
  headers: KeyValue[];
  body: BodyCapture;
  /** What was sent differently from what was written, in plain words (a Host row left out, for one). */
  notes?: string[];
}

export interface SendResult {
  status: number;
  statusText: string;
  headers: KeyValue[];
  body: BodyCapture;
  timing: { totalMs: number; firstByteMs: number };
  requestBytes: number;
  redirects: RedirectHop[];
  target: { kind: TargetKind; sessionId?: string };
  finalUrl: string;
  sent: SentRequest;
  /** The method of the last hop: a POST answered by 303 is followed as a GET. */
  finalMethod?: string;
  /** Whether the last hop carried a body (a redirect to GET drops it). */
  finalHasBody?: boolean;
  /** What was not read as received, in plain words (headers past the limit, for one). */
  notes?: string[];
}

/** Node reads at most this many response headers (2,000 raw entries); the rest are dropped. */
const MAX_RESPONSE_HEADERS = 1000;

export interface SendPartial {
  sent: SentRequest;
  redirects: RedirectHop[];
  requestBytes: number;
  totalMs: number;
  /** The hop that was refused, when that is what ended the send: 0 is the address itself, before anything was sent. */
  hop?: number;
  host?: string;
  /** Absent when the address itself was refused. */
  target?: { kind: TargetKind; sessionId?: string };
}

/** The send did not produce an answer: the target refused on a redirect hop, time ran out, or the connection failed. */
export class SendFailure extends Error {
  constructor(
    readonly outcome: 'refused' | 'timeout' | 'error',
    message: string,
    readonly partial: SendPartial
  ) {
    super(message);
    this.name = 'SendFailure';
  }
}

/** Tests map an authorised name to a local port here; the routes never pass one. */
export interface Transport {
  lookup?: LookupFunction;
  /** Tests only: let a workspace-authorised name resolve to this computer, where the test target listens. */
  allowInternal?: (address: string) => boolean;
}

/** A workspace-authorised name resolved to an internal address at the moment of connecting. */
export class InternalAddressError extends Error {
  constructor(
    readonly host: string,
    readonly address: string
  ) {
    super(`${host} resolves to ${address}, an internal address. A host a workspace authorises must be on the internet; only the server's operator can allow internal addresses, in SPECTRA_AUTHORIZED_HOSTS. Nothing was sent.`);
    this.name = 'InternalAddressError';
  }
}

/**
 * The resolver for a host a workspace authorised by name: the address it really connects to is checked
 * at the moment of connecting, so a name that points (or is re-pointed) at this server's internal
 * network, a cloud metadata address or loopback is refused. Checking the name alone would let any
 * tenant reach those through DNS. The server's own list and loopback are not checked: an operator chose them.
 */
function guardedLookup(transport: Transport): LookupFunction {
  const base = transport.lookup ?? (dns.lookup as unknown as LookupFunction);
  return ((hostname: string, options: dns.LookupOptions, callback: (error: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void) => {
    base(hostname, options, (error, address, family) => {
      if (error) return callback(error, address, family);
      const list = Array.isArray(address) ? address : [{ address, family: family ?? 4 }];
      const internal = list.find((a) => isInternalAddress(a.address) && !transport.allowInternal?.(a.address));
      if (internal) return callback(Object.assign(new InternalAddressError(hostname, internal.address), { code: 'EINTERNALADDRESS' }), address, family);
      callback(null, address, family);
    });
  }) as LookupFunction;
}

export function parseSendOptions(value: unknown): SendOptions {
  if (value === undefined || value === null) return {};
  if (typeof value !== 'object') throw new ApiClientError(400, 'INVALID_REQUEST', 'options must be an object.');
  const o = value as Record<string, unknown>;
  const out: SendOptions = {};
  if (o.timeoutMs !== undefined) {
    if (typeof o.timeoutMs !== 'number' || !Number.isFinite(o.timeoutMs) || o.timeoutMs <= 0) throw new ApiClientError(400, 'INVALID_REQUEST', 'options.timeoutMs must be a number of milliseconds.');
    out.timeoutMs = Math.min(Math.round(o.timeoutMs), MAX_TIMEOUT_MS);
  }
  if (o.followRedirects !== undefined) {
    if (typeof o.followRedirects !== 'boolean') throw new ApiClientError(400, 'INVALID_REQUEST', 'options.followRedirects must be true or false.');
    out.followRedirects = o.followRedirects;
  }
  if (o.maxRedirects !== undefined) {
    if (typeof o.maxRedirects !== 'number' || !Number.isInteger(o.maxRedirects) || o.maxRedirects < 0) throw new ApiClientError(400, 'INVALID_REQUEST', 'options.maxRedirects must be a whole number.');
    out.maxRedirects = Math.min(o.maxRedirects, MAX_REDIRECTS);
  }
  if (o.insecureTls !== undefined) {
    if (typeof o.insecureTls !== 'boolean') throw new ApiClientError(400, 'INVALID_REQUEST', 'options.insecureTls must be true or false.');
    out.insecureTls = o.insecureTls;
  }
  return out;
}

// ---- building the request ----------------------------------------------------------------------------------

type OutHeaders = Record<string, string | string[]>;

export interface PreparedRequest {
  url: URL;
  method: string;
  headers: OutHeaders;
  body: Buffer | null;
  notes: string[];
  /** Lower-case names of headers that carry a credential: never sent on to another origin by a redirect. */
  credentialHeaders: string[];
}

/** Headers Node sets itself from the connection and the body; a typed one would only conflict. */
const MANAGED_HEADERS = new Set(['content-length', 'host', 'transfer-encoding', 'connection']);

const RAW_TYPES: Record<string, string> = {
  json: 'application/json',
  xml: 'application/xml',
  html: 'text/html',
  javascript: 'application/javascript',
  text: 'text/plain',
};

function addHeader(headers: OutHeaders, name: string, value: string): void {
  const key = name.toLowerCase();
  const existing = headers[key];
  if (existing === undefined) headers[key] = value;
  else headers[key] = Array.isArray(existing) ? [...existing, value] : [existing, value];
}

function partName(text: string): string {
  return text.replace(/["\r\n]/g, (c) => (c === '"' ? '%22' : ''));
}

function multipart(fields: readonly FormField[]): { body: Buffer; contentType: string } {
  const boundary = `----spectra${nanoid()}`;
  const parts: Buffer[] = [];
  for (const field of enabledRows(fields)) {
    if (field.kind === 'file') {
      const head = `--${boundary}\r\nContent-Disposition: form-data; name="${partName(field.key)}"; filename="${partName(field.fileName ?? 'file')}"\r\nContent-Type: ${field.contentType ?? 'application/octet-stream'}\r\n\r\n`;
      parts.push(Buffer.from(head, 'utf8'), Buffer.from(field.value, 'base64'), Buffer.from('\r\n'));
    } else {
      parts.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${partName(field.key)}"\r\n\r\n${field.value}\r\n`, 'utf8'));
    }
  }
  parts.push(Buffer.from(`--${boundary}--\r\n`));
  return { body: Buffer.concat(parts), contentType: `multipart/form-data; boundary=${boundary}` };
}

/** The request as it will go on the wire. Throws INVALID_URL and BODY_TOO_LARGE. */
export function buildRequest(spec: RequestSpec, inheritedAuth?: AuthSpec): PreparedRequest {
  let url: URL;
  try {
    url = new URL(spec.url);
  } catch {
    // The resolved address is not repeated: it may carry a secret variable's value, and a run keeps this message.
    throw new ApiClientError(400, 'INVALID_URL', 'That is not a complete address. Start it with http:// or https:// and a host name.');
  }
  // Params rows are added after the query typed in the address, which goes out exactly as written:
  // searchParams.append would re-encode all of it (%20 as +, a bare flag as flag=), and how a server
  // reads an unusual query is often what is being tested.
  const extra: string[] = [];
  for (const row of enabledRows(spec.query)) extra.push(queryPair(row.key, row.value));

  const notes: string[] = [];
  const headers: OutHeaders = {};
  const leftOut = new Set<string>();
  for (const row of enabledRows(spec.headers)) {
    if (MANAGED_HEADERS.has(row.key.toLowerCase())) {
      leftOut.add(row.key.toLowerCase());
      continue;
    }
    addHeader(headers, row.key, row.value);
  }
  if (leftOut.has('host')) notes.push('The Host header comes from the address, so the Host row was not sent.');
  const framing = [...leftOut].filter((k) => k !== 'host');
  if (framing.length) notes.push(`${framing.join(', ')} ${framing.length === 1 ? 'is' : 'are'} set from the body and the connection, so ${framing.length === 1 ? 'that row was' : 'those rows were'} not sent.`);

  // Credentials typed into the address (http://user:password@host) go out as Basic auth, as a browser
  // sends them, and leave the address so they are not repeated in the answer or anywhere it is kept.
  if (url.username || url.password) {
    if (headers.authorization === undefined) headers.authorization = `Basic ${Buffer.from(`${decodeURIComponent(url.username)}:${decodeURIComponent(url.password)}`, 'utf8').toString('base64')}`;
    url.username = '';
    url.password = '';
  }

  const auth = spec.auth.type === 'inherit' ? (inheritedAuth ?? { type: 'noauth' }) : spec.auth;
  if (auth.type === 'bearer' && headers.authorization === undefined) headers.authorization = `Bearer ${auth.token}`;
  else if (auth.type === 'basic' && headers.authorization === undefined) headers.authorization = `Basic ${Buffer.from(`${auth.username}:${auth.password}`, 'utf8').toString('base64')}`;
  else if (auth.type === 'apikey' && auth.key) {
    if (auth.in === 'query') extra.push(queryPair(auth.key, auth.value));
    else if (headers[auth.key.toLowerCase()] === undefined) addHeader(headers, auth.key, auth.value);
  }
  // Every header that carries a credential: the known names, and the one the API key setting named.
  // The import's own test: the known names (Authorization, Cookie, X-API-Key...) and names that read as one (X-Session-Token, Private-Token).
  const credentialHeaders = Object.keys(headers).filter((name) => isCredentialHeader(name) || name === 'proxy-authorization');
  if (auth.type === 'apikey' && auth.key && auth.in !== 'query' && !credentialHeaders.includes(auth.key.toLowerCase())) credentialHeaders.push(auth.key.toLowerCase());

  let body: Buffer | null = null;
  let contentType: string | undefined;
  switch (spec.body.mode) {
    case 'none':
      break;
    case 'raw':
      // An empty raw body is no body: no Content-Type for text that is not there.
      if (!spec.body.text) break;
      body = Buffer.from(spec.body.text, 'utf8');
      contentType = spec.body.contentType ?? `${RAW_TYPES[spec.body.language ?? 'text']}; charset=utf-8`;
      break;
    case 'urlencoded': {
      const params = new URLSearchParams();
      for (const row of enabledRows(spec.body.fields)) params.append(row.key, row.value);
      body = Buffer.from(params.toString(), 'utf8');
      contentType = 'application/x-www-form-urlencoded; charset=utf-8';
      break;
    }
    case 'formdata': {
      const built = multipart(spec.body.fields);
      body = built.body;
      contentType = built.contentType;
      break;
    }
    case 'binary':
      body = Buffer.from(spec.body.base64, 'base64');
      contentType = spec.body.contentType ?? 'application/octet-stream';
      break;
  }
  if (body && body.length > MAX_BODY_BYTES) throw new ApiClientError(400, 'BODY_TOO_LARGE', `The request body is ${body.length} bytes; at most ${MAX_BODY_BYTES / 1024 / 1024} MB can be sent.`);
  if (body && contentType && headers['content-type'] === undefined) headers['content-type'] = contentType;
  if (body) headers['content-length'] = String(body.length);

  if (headers['user-agent'] === undefined) headers['user-agent'] = USER_AGENT;
  if (headers.accept === undefined) headers.accept = '*/*';
  if (headers['accept-encoding'] === undefined) headers['accept-encoding'] = 'gzip, deflate, br';
  if (extra.length) {
    const typed = url.search.replace(/^\?/, '');
    url.search = `?${typed ? `${typed}&` : ''}${extra.join('&')}`;
  }
  return { url, method: spec.method, headers, body, notes, credentialHeaders };
}

/** One Params row as `key=value`, each part encoded the way encodeURIComponent does (a space as %20). */
function queryPair(key: string, value: string): string {
  return `${encodeURIComponent(key)}=${encodeURIComponent(value)}`;
}

// ---- reading a body ----------------------------------------------------------------------------------------

const TEXT_TYPE = /^(?:text\/|application\/(?:json|xml|javascript|ecmascript|x-www-form-urlencoded|graphql|x-ndjson|problem\+json|[\w.-]+\+(?:json|xml))|image\/svg)/i;

/**
 * Text when the content type says so, or when nothing says otherwise. A NUL byte anywhere makes it
 * bytes whatever the type claims: history keeps text in PostgreSQL, which cannot hold a NUL, so such a
 * body is kept as base64 instead (a 2 MB scan at most, once per body).
 */
function looksLikeText(buffer: Buffer, contentType: string | null): boolean {
  if (buffer.includes(0)) return false;
  const type = (contentType ?? '').trim();
  if (type && TEXT_TYPE.test(type)) return true;
  return !type || /^application\/octet-stream/i.test(type);
}

function decode(buffer: Buffer, encoding: string): Buffer | null {
  try {
    switch (encoding) {
      case 'gzip':
      case 'x-gzip':
        return zlib.gunzipSync(buffer);
      case 'deflate':
        try {
          return zlib.inflateSync(buffer);
        } catch {
          return zlib.inflateRawSync(buffer);
        }
      case 'br':
        return zlib.brotliDecompressSync(buffer);
      default:
        return null;
    }
  } catch {
    return null;
  }
}

/** Turn bytes into what history keeps and the console shows. `bytes` is the total on the wire; `buffer` is the slice read. */
/** The text of a body in the charset its Content-Type names; UTF-8 when it names none or one Node does not know. */
function textOf(data: Buffer, contentType: string | null): string {
  const charset = /;\s*charset\s*=\s*"?([^";\s]+)/i.exec(contentType ?? '')?.[1]?.toLowerCase();
  if (charset && charset !== 'utf-8' && charset !== 'utf8') {
    try {
      return new TextDecoder(charset).decode(data);
    } catch {
      /* a label TextDecoder does not know: read as UTF-8 */
    }
  }
  return data.toString('utf8');
}

/** `honourCharset` is for answers: a request body is always built as UTF-8, whatever its Content-Type says. */
export function captureBody(buffer: Buffer | null, bytes: number, contentType: string | null, contentEncoding?: string, honourCharset = false): BodyCapture {
  if (!buffer || bytes === 0) return { kind: 'none', bytes: 0, truncated: false, contentType };
  let data = buffer;
  let truncated = buffer.length < bytes;
  const notes: string[] = [];
  let encoding: string | undefined;
  const enc = (contentEncoding ?? '').trim().toLowerCase();
  if (enc && enc !== 'identity') {
    if (truncated) notes.push(`compressed (${enc}) and larger than ${MAX_BODY_BYTES / 1024 / 1024} MB, so it is shown as received`);
    else {
      const decoded = decode(buffer, enc);
      if (decoded) {
        data = decoded;
        encoding = enc;
      } else notes.push(`could not decode content-encoding ${enc}; shown as received`);
    }
  }
  if (data.length > MAX_BODY_BYTES) {
    data = data.subarray(0, MAX_BODY_BYTES);
    truncated = true;
  }
  if (truncated) notes.unshift(`cut at ${MAX_BODY_BYTES / 1024 / 1024} MB; the whole body was ${bytes} bytes${encoding ? ' before decoding' : ''}`);
  const base = { bytes, truncated, contentType, ...(encoding ? { encoding } : {}), ...(notes.length ? { note: notes.join('; ') } : {}) };
  if (encoding || !enc || enc === 'identity') {
    if (looksLikeText(data, contentType)) return { kind: 'text', text: honourCharset ? textOf(data, contentType) : data.toString('utf8'), ...base };
  }
  return { kind: 'base64', base64: data.toString('base64'), ...base };
}

// ---- one hop ------------------------------------------------------------------------------------------------

class TimeoutSignal extends Error {
  constructor() {
    super('timeout');
    this.name = 'TimeoutSignal';
  }
}

interface HopResponse {
  status: number;
  statusText: string;
  headers: http.IncomingHttpHeaders;
  rawHeaders: string[];
  body: Buffer;
  bytes: number;
  firstByteMs: number;
}

function oneHop(request: PreparedRequest, deadline: number, insecureTls: boolean, lookup: LookupFunction | undefined): Promise<HopResponse> {
  return new Promise((resolve, reject) => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) return reject(new TimeoutSignal());
    const lib = request.url.protocol === 'https:' ? https : http;
    const started = Date.now();
    let done = false;
    const finish = (fn: () => void) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      fn();
    };
    const req = lib.request(
      {
        protocol: request.url.protocol,
        hostname: request.url.hostname.replace(/^\[(.*)\]$/, '$1'),
        port: request.url.port || (request.url.protocol === 'https:' ? 443 : 80),
        method: request.method,
        path: `${request.url.pathname}${request.url.search}`,
        headers: request.headers,
        agent: false,
        timeout: remaining,
        lookup,
        rejectUnauthorized: !insecureTls,
      } as https.RequestOptions,
      (res) => {
        const firstByteMs = Date.now() - started;
        const chunks: Buffer[] = [];
        let kept = 0;
        let bytes = 0;
        res.on('data', (chunk: Buffer) => {
          bytes += chunk.length;
          if (kept < MAX_BODY_BYTES) {
            const room = MAX_BODY_BYTES - kept;
            chunks.push(chunk.length > room ? chunk.subarray(0, room) : chunk);
            kept += Math.min(chunk.length, room);
          }
        });
        res.on('end', () => finish(() => resolve({ status: res.statusCode ?? 0, statusText: res.statusMessage ?? '', headers: res.headers, rawHeaders: res.rawHeaders, body: Buffer.concat(chunks), bytes, firstByteMs })));
        res.on('error', (error) => finish(() => reject(error)));
        res.on('aborted', () => finish(() => reject(new Error('the connection closed before the answer was complete'))));
      }
    );
    const timer = setTimeout(() => req.destroy(new TimeoutSignal()), remaining);
    req.on('timeout', () => req.destroy(new TimeoutSignal()));
    req.on('error', (error) => finish(() => reject(error)));
    if (request.body) req.write(request.body);
    req.end();
  });
}

// ---- the chain ----------------------------------------------------------------------------------------------

function toKeyValues(headers: OutHeaders): KeyValue[] {
  const out: KeyValue[] = [];
  for (const [key, value] of Object.entries(headers)) {
    if (Array.isArray(value)) for (const v of value) out.push({ key, value: v });
    else out.push({ key, value });
  }
  return out;
}

function rawToKeyValues(raw: string[]): KeyValue[] {
  const out: KeyValue[] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) out.push({ key: raw[i], value: raw[i + 1] });
  return out;
}

function approximateBytes(request: PreparedRequest): number {
  let n = Buffer.byteLength(`${request.method} ${request.url.pathname}${request.url.search} HTTP/1.1\r\n`);
  if (request.headers.host === undefined) n += Buffer.byteLength(`host: ${request.url.host}\r\n`);
  for (const { key, value } of toKeyValues(request.headers)) n += Buffer.byteLength(`${key}: ${value}\r\n`);
  return n + 2 + (request.body?.length ?? 0);
}

function headerString(headers: OutHeaders, name: string): string | null {
  const v = headers[name];
  return v === undefined ? null : Array.isArray(v) ? v.join(', ') : v;
}

function isRedirect(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

/** The request for the next hop: GET without a body after 301, 302 and 303 as browsers do; credentials dropped across origins. */
function nextRequest(current: PreparedRequest, next: URL, status: number): PreparedRequest {
  const headers: OutHeaders = { ...current.headers };
  let method = current.method;
  let body = current.body;
  if ((status === 301 || status === 302) && method !== 'GET' && method !== 'HEAD') method = 'GET';
  if (status === 303 && method !== 'HEAD') method = 'GET';
  if (method !== current.method || method === 'GET' || method === 'HEAD') {
    body = null;
    delete headers['content-type'];
    delete headers['content-length'];
  }
  // Another origin never gets this one's credentials: Authorization, Cookie, API keys under any name.
  if (next.origin !== current.url.origin) {
    delete headers.authorization;
    delete headers.cookie;
    for (const name of current.credentialHeaders) delete headers[name];
  }
  return { url: next, method, headers, body, notes: current.notes, credentialHeaders: current.credentialHeaders };
}

/**
 * Why a connection failed, never an empty string. Node tries every address a name has (::1 then
 * 127.0.0.1 for localhost) and, when all fail, rejects with an AggregateError whose own message is
 * empty: the reasons are in its errors and its code.
 */
export function connectionProblem(error: unknown, url: URL): string {
  if (!(error instanceof Error)) return String(error) || `The connection to ${url.host} failed.`;
  if (error.message) return error.message;
  const inner = error instanceof AggregateError ? [...new Set(error.errors.map((e) => (e instanceof Error ? e.message : String(e))).filter(Boolean))] : [];
  if (inner.length) return inner.join('; ');
  const code = (error as NodeJS.ErrnoException).code;
  if (code === 'ECONNREFUSED') return `Nothing answered at ${url.host}: the connection was refused (ECONNREFUSED).`;
  return code ? `The connection to ${url.host} failed (${code}).` : `The connection to ${url.host} failed.`;
}

function describe(target: AllowedTarget): { kind: TargetKind; sessionId?: string } {
  return { kind: target.kind, ...(target.appRun ? { sessionId: target.appRun.id } : {}) };
}

/**
 * Send one request and read the answer. Throws ApiClientError for a request that cannot be built or
 * may not be sent as written, and SendFailure when no answer came: the address was refused before a
 * byte left (hop 0), a redirect pointed outside the scope, time ran out, or the connection failed.
 */
export async function sendRequest(spec: RequestSpec, scope: TargetScope, options: SendOptions = {}, transport: Transport = {}): Promise<SendResult> {
  const prepared = buildRequest(spec, options.inheritedAuth);
  const timeoutMs = Math.min(Math.max(1, Math.round(options.timeoutMs ?? MAX_TIMEOUT_MS)), MAX_TIMEOUT_MS);
  const maxRedirects = options.followRedirects ? Math.min(Math.max(0, options.maxRedirects ?? MAX_REDIRECTS), MAX_REDIRECTS) : 0;

  const sent: SentRequest = {
    method: prepared.method,
    url: prepared.url.href,
    headers: toKeyValues(prepared.headers),
    body: captureBody(prepared.body, prepared.body?.length ?? 0, headerString(prepared.headers, 'content-type')),
    ...(prepared.notes.length ? { notes: prepared.notes } : {}),
  };
  const requestBytes = approximateBytes(prepared);
  const redirects: RedirectHop[] = [];

  let target: AllowedTarget;
  try {
    target = assertTargetAllowed(prepared.url, scope);
  } catch (error) {
    if (error instanceof UnauthorizedTargetError) throw new SendFailure('refused', error.message, { sent, redirects, requestBytes, totalMs: 0, hop: 0, host: error.host });
    throw error;
  }
  if (spec.method === 'TRACE' && !((target.kind === 'loopback' || target.kind === 'app_run') && prepared.url.protocol === 'http:')) {
    throw new ApiClientError(400, 'METHOD_NOT_ALLOWED', 'TRACE is sent only to this computer or to a running copy, over plain http.');
  }
  const insecure = (t: AllowedTarget) => options.insecureTls === true && (t.kind === 'loopback' || t.kind === 'app_run');

  const started = Date.now();
  const deadline = started + timeoutMs;
  const partial = (extra: Partial<SendPartial> = {}): SendPartial => ({ sent, redirects, requestBytes, totalMs: Date.now() - started, target: describe(target), ...extra });

  let current = prepared;
  for (let hop = 0; ; hop += 1) {
    let res: HopResponse;
    try {
      res = await oneHop(current, deadline, insecure(target), target.kind === 'tenant_allowlist' ? guardedLookup(transport) : transport.lookup);
    } catch (error) {
      if (error instanceof TimeoutSignal) throw new SendFailure('timeout', `No answer within ${timeoutMs} ms.`, partial());
      if (error instanceof InternalAddressError) throw new SendFailure('refused', error.message, partial({ hop, host: error.host }));
      throw new SendFailure('error', connectionProblem(error, current.url), partial());
    }

    const location = res.headers.location;
    if (hop < maxRedirects && isRedirect(res.status) && typeof location === 'string' && location) {
      let next: URL | null = null;
      try {
        next = new URL(location, current.url);
      } catch {
        next = null;
      }
      if (next) {
        redirects.push({ hop: hop + 1, status: res.status, from: current.url.href, location: next.href });
        try {
          target = assertTargetAllowed(next, scope);
        } catch (error) {
          if (error instanceof UnauthorizedTargetError) {
            throw new SendFailure('refused', `Redirect ${hop + 1} points at ${error.host}, which this workspace may not send to. Nothing was sent to it.`, partial({ hop: hop + 1, host: error.host }));
          }
          // file:, gopher:, javascript: and the like: the hop is refused; the request already sent is kept.
          if (error instanceof ApiClientError) {
            throw new SendFailure('refused', `Redirect ${hop + 1} points at a ${next.protocol.replace(/:$/, '')}: address; only http and https are followed. Nothing was sent to it.`, partial({ hop: hop + 1, host: next.protocol }));
          }
          throw error;
        }
        const following = nextRequest(current, next, res.status);
        // TRACE keeps its method through a 307 or 308, so the "only this computer" rule is checked on every hop.
        if (following.method === 'TRACE' && !((target.kind === 'loopback' || target.kind === 'app_run') && next.protocol === 'http:')) {
          throw new SendFailure('refused', `Redirect ${hop + 1} would send TRACE to ${next.host}; TRACE goes only to this computer or a running copy, over plain http. Nothing was sent to it.`, partial({ hop: hop + 1, host: next.hostname }));
        }
        current = following;
        continue;
      }
    }

    const contentType = typeof res.headers['content-type'] === 'string' ? res.headers['content-type'] : null;
    const encoding = typeof res.headers['content-encoding'] === 'string' ? res.headers['content-encoding'] : undefined;
    return {
      status: res.status,
      statusText: res.statusText,
      headers: rawToKeyValues(res.rawHeaders),
      body: captureBody(res.body, res.bytes, contentType, encoding, true),
      timing: { totalMs: Date.now() - started, firstByteMs: res.firstByteMs },
      requestBytes,
      redirects,
      target: describe(target),
      finalUrl: current.url.href,
      finalMethod: current.method,
      finalHasBody: current.body !== null,
      sent,
      ...(res.rawHeaders.length >= MAX_RESPONSE_HEADERS * 2 ? { notes: [`The answer has more than ${MAX_RESPONSE_HEADERS} headers; only the first ${MAX_RESPONSE_HEADERS} are shown and judged.`] } : {}),
    };
  }
}
