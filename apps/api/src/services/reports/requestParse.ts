/**
 * The request a tester sent, read from whatever their tool gave them (5 Oct 2026).
 *
 * Burp copies a request as raw HTTP; Postman gives a cURL command or a collection export; a browser's
 * developer tools save a HAR file. All four are read into one shape. Credentials are taken out before
 * anything is stored: a Cookie or Authorization value, a token in a header, a query parameter or a
 * body field whose name says it is a secret. What is kept is enough to replay the request against a
 * local copy of the application, never enough to sign in as anyone.
 *
 * The API client (7 October 2026) reads imports through the same functions, with larger limits.
 */

export interface ParsedRequest {
  method: string;
  /** The full address as the tester used it, when the tool recorded one. */
  url: string | null;
  host: string | null;
  /** Path and query, always starting with "/". */
  path: string;
  headers: Array<{ name: string; value: string }>;
  body: string | null;
  /** True when the body was cut at the reader's body limit. */
  bodyTruncated?: boolean;
  /** Multipart fields from cURL -F; a file field names the file, its bytes are not in the command. */
  form?: Array<{ name: string; value: string; file?: string }>;
  /** The user name from cURL -u; the password is never kept. */
  basicUser?: string;
}

export type RequestFormat = 'raw' | 'curl' | 'har' | 'postman';

export type ParseResult = { format: RequestFormat; requests: ParsedRequest[] } | { error: string };

export interface ParseLimits {
  /** Most characters of text read at all. */
  maxText?: number;
  /** Most characters of one body kept; a longer one is cut and marked bodyTruncated. */
  maxBody?: number;
  /** Most requests read from a HAR file or collection. */
  maxRequests?: number;
}

export const MAX_REQUEST_TEXT = 2 * 1024 * 1024;
export const MAX_REQUESTS = 50;
const MAX_BODY = 64 * 1024;
const METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE', 'TRACK', 'CONNECT', 'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK', 'REPORT', 'SEARCH', 'LINK', 'UNLINK', 'PURGE']);

export const REDACTED = '<redacted>';
export const SECRET_HEADERS = new Set(['cookie', 'set-cookie', 'authorization', 'proxy-authorization', 'postman-token']);
/** A name that says its value is a credential: a header, a query parameter or a body field. */
export const SECRET_NAME = /token|secret|passw|pwd|session|auth|apikey|api[-_]key|access[-_]?code|signature|credential|otp/i;

interface Limits {
  maxText: number;
  maxBody: number;
  maxRequests: number;
}

function limitsOf(limits: ParseLimits): Limits {
  return { maxText: limits.maxText ?? MAX_REQUEST_TEXT, maxBody: limits.maxBody ?? MAX_BODY, maxRequests: limits.maxRequests ?? MAX_REQUESTS };
}

function cutBody(body: string, limits: Limits): { body: string; bodyTruncated?: boolean } {
  return body.length > limits.maxBody ? { body: body.slice(0, limits.maxBody), bodyTruncated: true } : { body };
}

/** Read the request (or requests) in `text`, whichever of the four forms it is in. */
export function parseRequests(text: string, options: ParseLimits = {}): ParseResult {
  const limits = limitsOf(options);
  if (text.length > limits.maxText) return { error: `The request text is larger than ${limits.maxText / 1024 / 1024} MB.` };
  const trimmed = text.replace(/^﻿/, '').trim();
  if (!trimmed) return { error: 'There is no request in this text.' };

  if (trimmed.startsWith('{')) {
    let data: unknown;
    try {
      data = JSON.parse(trimmed);
    } catch {
      return { error: 'This looks like JSON but cannot be read as JSON.' };
    }
    if (isHar(data)) return limited('har', harRequests(data, limits), limits);
    if (isPostman(data)) return limited('postman', postmanRequests(data.item, limits), limits);
    return { error: 'This JSON is neither a HAR file from a browser nor a Postman collection.' };
  }
  if (/^curl(\.exe)?\s/i.test(trimmed)) {
    const request = curlRequest(trimmed, limits);
    return 'error' in request ? request : { format: 'curl', requests: [request] };
  }
  const request = rawRequest(trimmed, limits);
  return 'error' in request ? request : { format: 'raw', requests: [request] };
}

function limited(format: RequestFormat, requests: ParsedRequest[], limits: Limits): ParseResult {
  if (!requests.length) return { error: `The ${format === 'har' ? 'HAR file' : 'collection'} holds no requests.` };
  return { format, requests: requests.slice(0, limits.maxRequests) };
}

// ---- raw HTTP (Burp) -----------------------------------------------------------------------------------

function rawRequest(text: string, limits: Limits): ParsedRequest | { error: string } {
  const [head, ...rest] = text.split(/\r?\n\r?\n/);
  const lines = head.split(/\r?\n/);
  const start = /^([A-Z]+)\s+(\S+)(?:\s+HTTP\/[\d.]+)?\s*$/.exec(lines[0].trim());
  if (!start) {
    return { error: 'The first line is not a request line such as "GET /path HTTP/1.1". Paste the raw request, a cURL command, a HAR file or a Postman collection.' };
  }
  if (!METHODS.has(start[1])) return { error: `${start[1]} is not an HTTP method this reader knows.` };
  const headers: ParsedRequest['headers'] = [];
  for (const line of lines.slice(1)) {
    const at = line.indexOf(':');
    if (at > 0) headers.push({ name: line.slice(0, at).trim(), value: line.slice(at + 1).trim() });
  }
  const host = headers.find((h) => h.name.toLowerCase() === 'host')?.value ?? null;
  const target = start[2];
  const url = /^https?:\/\//i.test(target) ? target : host ? `https://${host}${target.startsWith('/') ? '' : '/'}${target}` : null;
  const body = rest.join('\n\n');
  return { method: start[1], url, host: hostOf(url) ?? host, path: pathOf(target), headers, ...(body ? cutBody(body, limits) : { body: null }) };
}

// ---- cURL (Postman's code snippet, a browser's "Copy as cURL", bash or Windows cmd) ------------------

/** Value-taking options a request does not depend on: skipped with their value so it is never read as the address. */
const CURL_VALUE_OPTIONS = new Set([
  '-o', '--output', '-m', '--max-time', '--connect-timeout', '-x', '--proxy', '--cacert', '--capath', '--cert', '--key', '-w', '--write-out',
  '-c', '--cookie-jar', '-T', '--upload-file', '-r', '--range', '-z', '--time-cond', '--retry', '--retry-delay', '--retry-max-time',
  '--limit-rate', '--resolve', '--connect-to', '--interface', '-K', '--config', '--max-redirs', '--proxy-user', '-U', '--dns-servers',
  '--local-port', '--keepalive-time', '--expect100-timeout', '-Y', '--speed-limit', '-y', '--speed-time', '--trace', '--trace-ascii',
  '--stderr', '--ciphers', '--tls-max', '--cert-type', '--key-type', '--pass', '--engine', '--hostpubmd5', '--pubkey', '--crlfile',
]);

/**
 * Chrome and Edge copy a request for Windows cmd as `curl ^"https://...^" ^ -H ^"name: value^"`: the
 * caret escapes the next character and a caret at a line end continues the line. Undone here, the
 * command reads like the bash form.
 */
function fromCmd(text: string): string {
  if (!/\^"/.test(text)) return text;
  return text.replace(/\^\r?\n/g, ' ').replace(/\^(.)/g, '$1');
}

function curlRequest(input: string, limits: Limits): ParsedRequest | { error: string } {
  const args = shellWords(fromCmd(input).replace(/\\\r?\n|\^\r?\n/g, ' '));
  let method: string | null = null;
  let url: string | null = null;
  const headers: ParsedRequest['headers'] = [];
  const data: string[] = [];
  const form: NonNullable<ParsedRequest['form']> = [];
  let head = false;
  let get = false;
  let json = false;
  let basicUser: string | undefined;
  for (let i = 1; i < args.length; i += 1) {
    const arg = args[i];
    const next = () => args[++i] ?? '';
    const attached = /^(--[\w-]+)=(.*)$/s.exec(arg);
    const name = attached ? attached[1] : arg;
    const value = () => (attached ? attached[2] : next());
    if (name === '-X' || name === '--request') method = value().toUpperCase();
    else if (/^-X[A-Za-z]+$/.test(arg)) method = arg.slice(2).toUpperCase();
    else if (name === '-H' || name === '--header') {
      const h = value();
      const at = h.indexOf(':');
      if (at > 0) headers.push({ name: h.slice(0, at).trim(), value: h.slice(at + 1).trim() });
    } else if (['-d', '--data', '--data-raw', '--data-binary', '--data-ascii', '--data-urlencode'].includes(name)) data.push(value());
    else if (name === '--json') {
      data.push(value());
      json = true;
    } else if (name === '-F' || name === '--form' || name === '--form-string') {
      const field = value();
      const at = field.indexOf('=');
      if (at > 0) {
        const fieldValue = field.slice(at + 1);
        form.push(name !== '--form-string' && fieldValue.startsWith('@') ? { name: field.slice(0, at), value: '', file: fieldValue.slice(1).split(';')[0] } : { name: field.slice(0, at), value: fieldValue });
      }
    } else if (name === '-G' || name === '--get') get = true;
    else if (name === '-b' || name === '--cookie') headers.push({ name: 'Cookie', value: value() });
    else if (name === '-u' || name === '--user') {
      const user = value();
      basicUser = user.split(':')[0] || undefined;
      headers.push({ name: 'Authorization', value: REDACTED });
    } else if (name === '-A' || name === '--user-agent') headers.push({ name: 'User-Agent', value: value() });
    else if (name === '-e' || name === '--referer') headers.push({ name: 'Referer', value: value() });
    else if (name === '--url') url = value();
    else if (name === '-I' || name === '--head') head = true;
    else if (/^-/.test(arg)) {
      if (CURL_VALUE_OPTIONS.has(name) && !attached) next();
    } else if (!url) url = arg;
  }
  if (!url) return { error: 'The cURL command has no address.' };
  if (json) {
    if (!headers.some((h) => h.name.toLowerCase() === 'content-type')) headers.push({ name: 'Content-Type', value: 'application/json' });
    if (!headers.some((h) => h.name.toLowerCase() === 'accept')) headers.push({ name: 'Accept', value: 'application/json' });
  }
  let body = data.length ? data.join('&') : null;
  // -G puts the data in the query string of a GET instead of the body.
  if (get && body) {
    url = `${url}${url.includes('?') ? '&' : '?'}${body}`;
    body = null;
  }
  const hasForm = form.length > 0;
  return {
    method: method ?? (head ? 'HEAD' : get ? 'GET' : body || hasForm ? 'POST' : 'GET'),
    url,
    host: hostOf(url),
    path: pathOf(url),
    headers,
    ...(body ? cutBody(body, limits) : { body: null }),
    ...(hasForm ? { form } : {}),
    ...(basicUser ? { basicUser } : {}),
  };
}

/** Split a command line into words the way a POSIX shell would for quotes and escapes. */
function shellWords(line: string): string[] {
  const words: string[] = [];
  let word = '';
  let inWord = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'") {
      const end = line.indexOf("'", i + 1);
      word += line.slice(i + 1, end < 0 ? line.length : end);
      i = end < 0 ? line.length : end;
      inWord = true;
    } else if (ch === '"') {
      i += 1;
      for (; i < line.length && line[i] !== '"'; i += 1) {
        if (line[i] === '\\' && i + 1 < line.length && '"\\$`'.includes(line[i + 1])) i += 1;
        word += line[i];
      }
      inWord = true;
    } else if (ch === '\\' && i + 1 < line.length) {
      word += line[++i];
      inWord = true;
    } else if (/\s/.test(ch)) {
      if (inWord) words.push(word);
      word = '';
      inWord = false;
    } else {
      word += ch;
      inWord = true;
    }
  }
  if (inWord) words.push(word);
  return words;
}

// ---- HAR (browser developer tools) -----------------------------------------------------------------------

interface HarFile {
  log: {
    entries: Array<{
      request?: {
        method?: string;
        url?: string;
        headers?: Array<{ name?: string; value?: string }>;
        postData?: { text?: string; mimeType?: string; params?: Array<{ name?: string; value?: string }> };
      };
    }>;
  };
}

export function isHar(data: unknown): data is HarFile {
  return Array.isArray((data as HarFile)?.log?.entries);
}

function harRequests(har: HarFile, limits: Limits): ParsedRequest[] {
  return har.log.entries
    .map((e) => e.request)
    .filter((r): r is NonNullable<typeof r> => Boolean(r?.url && r.method))
    .map((r) => {
      // Firefox can write a form post as params without text; the body is rebuilt from them.
      const params = r.postData?.params ?? [];
      const text = r.postData?.text || (params.length ? params.map((p) => `${encodeURIComponent(String(p.name ?? ''))}=${encodeURIComponent(String(p.value ?? ''))}`).join('&') : '');
      return {
        method: String(r.method).toUpperCase(),
        url: String(r.url),
        host: hostOf(String(r.url)),
        path: pathOf(String(r.url)),
        // HTTP/2 pseudo-headers (":authority") are not headers a replay sends.
        headers: (r.headers ?? []).filter((h) => h.name && !h.name.startsWith(':')).map((h) => ({ name: String(h.name), value: String(h.value ?? '') })),
        ...(text ? cutBody(text, limits) : { body: null }),
      };
    });
}

// ---- Postman collection (v2.0 and v2.1) -----------------------------------------------------------------

interface PostmanItem {
  item?: PostmanItem[];
  request?: string | { method?: string; url?: string | { raw?: string }; header?: Array<{ key?: string; value?: string; disabled?: boolean }>; body?: { mode?: string; raw?: string } };
}

export function isPostman(data: unknown): data is { item: PostmanItem[] } {
  const info = (data as { info?: { schema?: string } })?.info;
  return Array.isArray((data as { item?: unknown })?.item) && typeof info?.schema === 'string' && /getpostman|postman/i.test(info.schema);
}

function postmanRequests(items: PostmanItem[], limits: Limits, out: ParsedRequest[] = []): ParsedRequest[] {
  for (const item of items) {
    if (out.length >= limits.maxRequests) break;
    if (item.item) postmanRequests(item.item, limits, out);
    const r = item.request;
    if (!r) continue;
    const url = typeof r === 'string' ? r : typeof r.url === 'string' ? r.url : r.url?.raw ?? '';
    if (!url) continue;
    const raw = typeof r !== 'string' && r.body?.mode === 'raw' && r.body.raw ? r.body.raw : '';
    out.push({
      method: (typeof r === 'string' ? 'GET' : r.method ?? 'GET').toUpperCase(),
      url,
      host: hostOf(url),
      path: pathOf(url),
      headers: typeof r === 'string' ? [] : (r.header ?? []).filter((h) => h.key && !h.disabled).map((h) => ({ name: String(h.key), value: String(h.value ?? '') })),
      ...(raw ? cutBody(raw, limits) : { body: null }),
    });
  }
  return out;
}

// ---- addresses ---------------------------------------------------------------------------------------------

function hostOf(url: string | null): string | null {
  if (!url) return null;
  try {
    return new URL(url).host || null;
  } catch {
    return null;
  }
}

/** The path and query of an address, or of a request target that is already a path. */
export function pathOf(target: string): string {
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(target)) {
      const u = new URL(target);
      return `${u.pathname || '/'}${u.search}`;
    }
  } catch {
    /* not an address; fall through and treat it as a path */
  }
  // Postman keeps variables such as {{baseUrl}} in place of the host.
  const path = target.replace(/^\{\{[^}]+\}\}/, '');
  return path.startsWith('/') ? path : `/${path}`;
}

// ---- taking credentials out ------------------------------------------------------------------------------

function redactQuery(path: string): string {
  const at = path.indexOf('?');
  if (at < 0) return path;
  const query = path
    .slice(at + 1)
    .split('&')
    .map((pair) => {
      const eq = pair.indexOf('=');
      const name = decodeSafe(eq < 0 ? pair : pair.slice(0, eq));
      return eq >= 0 && SECRET_NAME.test(name) ? `${pair.slice(0, eq)}=${REDACTED}` : pair;
    })
    .join('&');
  return `${path.slice(0, at)}?${query}`;
}

function decodeSafe(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

function redactJson(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactJson);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, SECRET_NAME.test(k) && (typeof v !== 'object' || v === null) ? REDACTED : redactJson(v)]));
  }
  return value;
}

function redactBody(body: string | null): string | null {
  if (!body) return body;
  const trimmed = body.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.stringify(redactJson(JSON.parse(trimmed)), null, 2);
    } catch {
      /* not JSON after all */
    }
  }
  if (/^[^=&\s]+=[^&]*(&[^=&\s]+=[^&]*)*$/.test(trimmed)) return redactQuery(`?${trimmed}`).slice(1);
  return body;
}

/** The request with every credential value replaced by <redacted>. */
export function redactRequest(r: ParsedRequest): ParsedRequest {
  return {
    ...r,
    url: r.url ? redactUrl(r.url) : null,
    path: redactQuery(r.path),
    headers: r.headers.map((h) => (SECRET_HEADERS.has(h.name.toLowerCase()) || SECRET_NAME.test(h.name) ? { name: h.name, value: REDACTED } : h)),
    body: redactBody(r.body),
    ...(r.form ? { form: r.form.map((f) => (SECRET_NAME.test(f.name) && !f.file ? { ...f, value: REDACTED } : f)) } : {}),
  };
}

function redactUrl(url: string): string {
  try {
    const u = new URL(url);
    if (u.username || u.password) {
      u.username = '';
      u.password = '';
    }
    return `${u.origin}${redactQuery(`${u.pathname}${u.search}`)}${u.hash}`;
  } catch {
    return redactQuery(url);
  }
}

/** The request written out as raw HTTP, the way Burp shows it. */
export function requestText(r: ParsedRequest): string {
  const lines = [`${r.method} ${r.path} HTTP/1.1`];
  if (r.host && !r.headers.some((h) => h.name.toLowerCase() === 'host')) lines.push(`Host: ${r.host}`);
  for (const h of r.headers) lines.push(`${h.name}: ${h.value}`);
  return r.body ? `${lines.join('\n')}\n\n${r.body}` : lines.join('\n');
}
