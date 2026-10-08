/**
 * Postman collections in and out (7 October 2026).
 *
 * Reading: a Postman v2.0 or v2.1 export keeps its folders, order and names, url objects with their
 * disabled query rows and path variables, headers, bodies in every mode, auth at every level, and
 * collection variables. A HAR file, a cURL command (bash or Windows cmd) or a raw HTTP request go
 * through the report reader and land in one flat collection. A Postman environment export becomes an
 * environment. Scripts are counted and ignored: checks here are declarative.
 *
 * The credential rule: SPECTRA never stores a credential. A literal bearer token, basic password or
 * API key in an auth block, a literal value in a credential header (Cookie, Authorization, X-API-Key,
 * any name ending in token, secret, session or key), a credential in a query parameter or in the
 * address (user:password@host, a JWT), and a variable marked secret or named like one, each become a
 * {{variable}} in the request and a secret variable in a new environment, and their values are dropped.
 * The person fills them in the browser. Request bodies are left as they are: a sign-in form's password
 * field is the request, not a stored credential. The same rules decide what may be saved by hand
 * (collections.ts), so an imported request can always be saved again.
 *
 * A request that cannot be sent from here (no address, an address over 16 KB, a method such as LINK)
 * is skipped with a warning naming it, so a collection never holds a row that cannot be opened.
 *
 * Writing: v2.1, with the folder tree, url objects, bodies by mode, auth and variables. SPECTRA's own
 * checks and a body's content type ride along in a `spectra` field Postman ignores, so a collection
 * exported and imported again reads back the same.
 */
import { nanoid } from 'nanoid';
import { CREDENTIAL_HEADERS } from '../../traffic/redaction';
import { SECRET_HEADERS, SECRET_NAME, isHar, isPostman, parseRequests, pathOf, type ParsedRequest } from '../reports/requestParse';
import { parseChecks, type RequestCheck } from './checks';
import { ApiClientError } from './errors';
import { METHODS, parseRequestSpec, type AuthSpec, type BodySpec, type FormField, type KeyValue, type Method, type RawLanguage, type RequestSpec } from './types';
import { PLACEHOLDER, type EnvironmentVariable } from './variables';

export type ImportFormat = 'postman' | 'curl' | 'har' | 'raw' | 'postman-environment';

export interface ImportedRequest {
  name: string;
  description: string;
  /** Place among its siblings, folders and requests together, as the export listed them. */
  position: number;
  request: RequestSpec;
  checks: RequestCheck[];
}

export interface ImportedFolder {
  name: string;
  description: string;
  position: number;
  auth: AuthSpec;
  folders: ImportedFolder[];
  requests: ImportedRequest[];
}

export interface ImportSummary {
  format: ImportFormat;
  requests: number;
  folders: number;
  variables: number;
  scriptsIgnored: number;
  /** Names of the secret variables made from literal credentials. */
  credentialsReplaced: string[];
  warnings: string[];
}

export interface ImportedCollection {
  name: string;
  description: string;
  variables: KeyValue[];
  auth: AuthSpec;
  folders: ImportedFolder[];
  requests: ImportedRequest[];
  /** Secret variables the import needs; their values were never kept. */
  secretVariables: string[];
  summary: ImportSummary;
}

export interface ImportedEnvironment {
  name: string;
  variables: EnvironmentVariable[];
  summary: ImportSummary;
}

export const POSTMAN_SCHEMA = 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json';
/** The API client reads more than the report reader: whole collections, bodies up to the send limit. */
export const IMPORT_LIMITS = { maxText: 4 * 1024 * 1024, maxBody: 2 * 1024 * 1024, maxRequests: 1000 };
const MAX_REQUESTS = IMPORT_LIMITS.maxRequests;
const MAX_DEPTH = 12;
const MAX_URL = 16 * 1024;
const VARIABLE_NAME = /^[A-Za-z_][\w.-]*$/;

// ---- the credential rules, shared with saving ------------------------------------------------------------

/** Variable names an import treats as secret. Broad on purpose: a secret the person must type is cheap; a stored token is not. */
const SECRET_VARIABLE = /token|secret|passw|pwd|api[-_]?key|credential|otp|private[-_]?key|cookie|session|access[-_]?key|authorization|auth[-_]?header|auth[-_]?token/i;
/** For names typed by hand, only names that END in a credential word: tokenUrl is not a secret, github_token is. */
const CREDENTIAL_NAME = /(?:token|secret|password|passwd|pwd|passphrase|api[-_]?key|access[-_]?key|private[-_]?key|session[-_]?id|cookie|credentials?)$/i;
/** Values that are credentials whatever they are called: authorization schemes with a value, JWTs, and well-known key formats. */
const CREDENTIAL_VALUE =
  /^(?:Bearer|Basic|Token|Digest|Bot)\s+\S{8,}|^eyJ[\w-]{10,}\.[\w-]{10,}\.|^(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{10,}|^gh[pousr]_[A-Za-z0-9]{20,}|^github_pat_\w{20,}|^glpat-[\w-]{16,}|^xox[abpr]-[\w-]{10,}|^AKIA[0-9A-Z]{16}$|^AIza[\w-]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----/;
const JWT_ANYWHERE = /eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*/;
/** Header names that carry a credential beyond the engine's exact list: any name ending in a credential word. */
const CREDENTIAL_HEADER_NAME = /(?:^|[-_])(?:token|secret|password|passwd|session|session[-_]?id|api[-_]?key|apikey|access[-_]?key|private[-_]?token|subscription[-_]?key|auth[-_]?token|signature)$/i;
const MASKED_HEADERS: ReadonlySet<string> = new Set([...CREDENTIAL_HEADERS, ...SECRET_HEADERS]);
/** Query parameter names that carry a credential. */
const QUERY_SECRET = new RegExp(`${SECRET_NAME.source}|access[-_]?key|^sig$|^key$`, 'i');
const AUTH_SCHEME = /^\s*(?:Bearer|Basic|Token|Digest|Bot|ApiKey)\s+/i;

function placeholders(): RegExp {
  return new RegExp(PLACEHOLDER.source, 'g');
}

/** A value that names a variable somewhere. */
export function isTemplated(value: string): boolean {
  return placeholders().test(value);
}

/** Nothing but {{variables}} and spaces: no literal part that could be a credential. */
export function onlyTemplates(value: string): boolean {
  return value.replace(placeholders(), '').trim() === '';
}

export function isCredentialHeader(name: string): boolean {
  const n = name.trim().toLowerCase();
  return MASKED_HEADERS.has(n) || CREDENTIAL_HEADER_NAME.test(n);
}

/** A credential written out, with the {{variables}} in it taken away first: "Bearer {{token}}" is not one. */
export function looksLikeCredential(value: string): boolean {
  return CREDENTIAL_VALUE.test(value.replace(placeholders(), '').trim());
}

/** A variable name that says its value is a credential (for names typed by hand). */
export function isCredentialName(name: string): boolean {
  return CREDENTIAL_NAME.test(name.trim());
}

/** A plain variable that would store a credential: a credential name or value, with a literal value. */
export function credentialInVariable(name: string, value: string): boolean {
  return value.trim() !== '' && !onlyTemplates(value) && (isCredentialName(name) || looksLikeCredential(value));
}

/**
 * A credential header whose value has a literal part. Cookies are judged pair by pair (the cookie names
 * are not secret, their values are); other credential headers may carry an auth scheme word in front.
 */
export function literalInCredentialHeader(name: string, value: string): boolean {
  if (!value.trim()) return false;
  const n = name.trim().toLowerCase();
  if (n === 'cookie' || n === 'set-cookie') {
    return value.split(';').some((pair) => {
      const at = pair.indexOf('=');
      const v = at >= 0 ? pair.slice(at + 1) : pair;
      return v.trim() !== '' && !onlyTemplates(v);
    });
  }
  return !onlyTemplates(value.replace(AUTH_SCHEME, ''));
}

/** A literal credential in a header row: in a credential header, or any value shaped like a credential. */
export function headerHoldsCredential(name: string, value: string): boolean {
  return (isCredentialHeader(name) && literalInCredentialHeader(name, value)) || looksLikeCredential(value);
}

/** A literal credential in a query parameter. */
export function queryHoldsCredential(name: string, value: string): boolean {
  if (!value.trim() || onlyTemplates(value)) return false;
  let decoded = name;
  try {
    decoded = decodeURIComponent(name);
  } catch {
    /* keep it as written */
  }
  return QUERY_SECRET.test(decoded) || looksLikeCredential(value) || JWT_ANYWHERE.test(value);
}

/** Why an address may not be stored as written, or null: a password in it, a JWT, a credential query parameter. */
export function credentialInAddress(url: string): string | null {
  const userinfo = /^[a-z][a-z0-9+.-]*:\/\/([^/?#@]*)@/i.exec(url);
  if (userinfo && userinfo[1].includes(':') && !onlyTemplates(userinfo[1].slice(userinfo[1].indexOf(':') + 1))) {
    return 'The address carries a password (user:password@host). Use Auth > Basic with the password as a {{secret}} variable.';
  }
  const withoutTemplates = url.replace(placeholders(), '');
  if (JWT_ANYWHERE.test(withoutTemplates)) return 'The address carries a JWT. Put it in a secret variable and write {{name}} in its place.';
  const at = url.indexOf('?');
  if (at >= 0) {
    for (const pair of url.slice(at + 1).split('#')[0].split('&')) {
      const eq = pair.indexOf('=');
      if (eq > 0 && queryHoldsCredential(pair.slice(0, eq), pair.slice(eq + 1))) return `The address's ${pair.slice(0, eq)} parameter holds a credential. Put it in a secret variable and write {{name}} in its place.`;
    }
  }
  return null;
}

/** `X-API-Key` becomes `xApiKey`; `Cookie` becomes `cookie`. */
export function variableNameFor(header: string): string {
  const words = header.split(/[^A-Za-z0-9]+/).filter(Boolean);
  if (!words.length) return 'credential';
  const name = words.map((w, i) => (i === 0 ? w.toLowerCase() : w[0].toUpperCase() + w.slice(1).toLowerCase())).join('');
  return /^[A-Za-z_]/.test(name) ? name : `v${name}`;
}

class Credentials {
  readonly names: string[] = [];
  replace(name: string): string {
    if (!this.names.includes(name)) this.names.push(name);
    return `{{${name}}}`;
  }
}

function text(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && typeof (value as { content?: unknown }).content === 'string') return (value as { content: string }).content;
  return '';
}

/** A trimmed name, or the fallback when it is blank. */
function nameOr(value: unknown, fallback: string): string {
  const name = text(value).trim();
  return name || fallback;
}

type RowKind = 'header' | 'query' | 'plain';

function rows(list: unknown, credentials: Credentials | null, kind: RowKind): KeyValue[] {
  if (!Array.isArray(list)) return [];
  const out: KeyValue[] = [];
  for (const entry of list) {
    if (!entry || typeof entry !== 'object') continue;
    const e = entry as { key?: unknown; value?: unknown; disabled?: unknown };
    if (typeof e.key !== 'string' || !e.key) continue;
    let value = e.value === null || e.value === undefined ? '' : String(e.value);
    if (credentials) {
      const holds = kind === 'header' ? headerHoldsCredential(e.key, value) : kind === 'query' ? queryHoldsCredential(e.key, value) : false;
      if (holds) value = credentials.replace(variableNameFor(e.key));
    }
    out.push({ key: e.key, value, ...(e.disabled === true ? { enabled: false } : {}) });
  }
  return out;
}

function headerRows(header: unknown, credentials: Credentials): KeyValue[] {
  if (typeof header === 'string') {
    return rows(
      header
        .split(/\r?\n/)
        .map((line) => {
          const at = line.indexOf(':');
          return at > 0 ? { key: line.slice(0, at).trim(), value: line.slice(at + 1).trim() } : null;
        })
        .filter(Boolean),
      credentials,
      'header'
    );
  }
  return rows(header, credentials, 'header');
}

function paramsOf(block: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (Array.isArray(block)) {
    for (const entry of block) {
      const e = entry as { key?: unknown; value?: unknown };
      if (e && typeof e.key === 'string') out[e.key] = e.value === null || e.value === undefined ? '' : String(e.value);
    }
  } else if (block && typeof block === 'object') {
    for (const [k, v] of Object.entries(block as Record<string, unknown>)) out[k] = v === null || v === undefined ? '' : String(v);
  }
  return out;
}

function readAuth(auth: unknown, credentials: Credentials, warnings: string[], absent: AuthSpec): AuthSpec {
  if (!auth || typeof auth !== 'object') return absent;
  const a = auth as Record<string, unknown>;
  const type = typeof a.type === 'string' ? a.type : 'noauth';
  const secretOr = (value: string, name: string) => (value && !onlyTemplates(value) ? credentials.replace(name) : value);
  switch (type) {
    case 'noauth':
      return { type: 'noauth' };
    case 'inherit':
      return { type: 'inherit' };
    case 'bearer':
      return { type: 'bearer', token: secretOr(paramsOf(a.bearer).token ?? '', 'bearerToken') };
    case 'basic': {
      const p = paramsOf(a.basic);
      return { type: 'basic', username: p.username ?? '', password: secretOr(p.password ?? '', 'basicPassword') };
    }
    case 'apikey': {
      const p = paramsOf(a.apikey);
      return { type: 'apikey', key: p.key ?? '', value: secretOr(p.value ?? '', 'apiKeyValue'), in: p.in === 'query' ? 'query' : 'header' };
    }
    default:
      warnings.push(`auth type "${type}" is not supported here; set to none`);
      return { type: 'noauth' };
  }
}

const LANGUAGES: Record<string, RawLanguage> = { json: 'json', xml: 'xml', html: 'html', javascript: 'javascript', text: 'text' };

interface ScrubbedAddress {
  url: string;
  /** From user:password@host: the person signs in with Basic auth and a secret password instead. */
  basic?: { username: string; password: string };
}

/**
 * An address made safe to store: a password in the user part becomes Basic auth with a secret, a
 * credential in the query string becomes a {{variable}}, and a JWT anywhere becomes {{jwt}}.
 */
function scrubAddress(raw: string, credentials: Credentials): ScrubbedAddress {
  let url = raw;
  let basic: ScrubbedAddress['basic'];
  const userinfo = /^([a-z][a-z0-9+.-]*:\/\/)([^/?#@]*)@/i.exec(url);
  if (userinfo) {
    const [user, ...rest] = userinfo[2].split(':');
    const password = rest.join(':');
    url = `${userinfo[1]}${url.slice(userinfo[0].length)}`;
    if (password && !onlyTemplates(password)) basic = { username: decodeSafe(user), password: credentials.replace('basicPassword') };
    else if (user) basic = { username: decodeSafe(user), password };
  }
  const at = url.indexOf('?');
  if (at >= 0) {
    const hash = url.indexOf('#', at);
    const query = url.slice(at + 1, hash >= 0 ? hash : undefined);
    const rebuilt = query
      .split('&')
      .map((pair) => {
        const eq = pair.indexOf('=');
        if (eq <= 0) return pair;
        const name = pair.slice(0, eq);
        return queryHoldsCredential(name, decodeSafe(pair.slice(eq + 1))) ? `${name}=${credentials.replace(variableNameFor(decodeSafe(name)))}` : pair;
      })
      .join('&');
    url = `${url.slice(0, at + 1)}${rebuilt}${hash >= 0 ? url.slice(hash) : ''}`;
  }
  if (JWT_ANYWHERE.test(url.replace(placeholders(), ''))) url = url.replace(new RegExp(JWT_ANYWHERE.source, 'g'), credentials.replace('jwt'));
  return { url, ...(basic ? { basic } : {}) };
}

function decodeSafe(value: string): string {
  try {
    return decodeURIComponent(value.replace(/\+/g, ' '));
  } catch {
    return value;
  }
}

/** One path or host part of a Postman url object: a string, or {type, value}. */
function part(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && typeof (value as { value?: unknown }).value === 'string') return (value as { value: string }).value;
  return String(value ?? '');
}

interface ReadAddress {
  url: string;
  query: KeyValue[];
}

function readUrl(url: unknown, credentials: Credentials, warnings: string[], name: string, needsBase: { value: boolean }): ReadAddress {
  let raw: string;
  let query: KeyValue[] = [];
  if (typeof url === 'string') raw = url;
  else if (url && typeof url === 'object') {
    const u = url as { raw?: unknown; protocol?: unknown; host?: unknown; path?: unknown; port?: unknown; query?: unknown; variable?: unknown };
    const join = (v: unknown, sep: string) => (Array.isArray(v) ? v.map(part).join(sep) : typeof v === 'string' ? v : '');
    raw = typeof u.raw === 'string' && u.raw ? u.raw : `${u.protocol ? `${String(u.protocol)}://` : ''}${join(u.host, '.')}${u.port ? `:${String(u.port)}` : ''}${u.path ? `/${join(u.path, '/')}` : ''}`;
    query = rows(u.query, credentials, 'query');
    if (query.length) {
      // The rows are the query; parameters written only in the address are kept as rows too.
      const at = raw.indexOf('?');
      if (at >= 0) {
        const inRows = new Set(query.map((q) => q.key));
        for (const pair of raw.slice(at + 1).split('#')[0].split('&')) {
          if (!pair) continue;
          const eq = pair.indexOf('=');
          const key = eq >= 0 ? pair.slice(0, eq) : pair;
          if (inRows.has(key)) continue;
          const value = eq >= 0 ? pair.slice(eq + 1) : '';
          query.push({ key, value: queryHoldsCredential(key, value) ? credentials.replace(variableNameFor(key)) : value });
        }
        raw = raw.slice(0, at);
      }
    }
    // Postman path variables: /users/:id with id = 42 is sent as /users/42.
    for (const entry of Array.isArray(u.variable) ? u.variable : []) {
      const e = entry as { key?: unknown; value?: unknown } | null;
      if (!e || typeof e.key !== 'string' || !e.key) continue;
      const value = e.value === null || e.value === undefined || e.value === '' ? `{{${e.key}}}` : String(e.value);
      if (value === `{{${e.key}}}`) warnings.push(`${name}: the path variable :${e.key} has no value; it is sent as {{${e.key}}}`);
      raw = raw.replace(new RegExp(`/:${e.key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?=/|\\?|#|$)`, 'g'), `/${value}`);
    }
  } else raw = '';
  raw = raw.trim();
  if (raw.startsWith('/')) {
    raw = `{{baseUrl}}${raw}`;
    needsBase.value = true;
    warnings.push(`${name}: the address had no host; {{baseUrl}} stands in for it`);
  } else if (raw && !/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) && !raw.startsWith('{{')) {
    raw = `http://${raw}`;
    warnings.push(`${name}: ${raw.slice(7)} had no scheme; http:// was assumed, as Postman does`);
  }
  return { url: raw, query };
}

function rawBody(textValue: string, language: RawLanguage | undefined, contentType: string | undefined, warnings: string[], name: string): BodySpec {
  // A NUL cannot be kept as text; the same bytes are kept as a binary body.
  if (textValue.includes('\u0000')) {
    warnings.push(`${name}: the body holds a NUL character, so it is kept as a binary body`);
    return { mode: 'binary', base64: Buffer.from(textValue, 'utf8').toString('base64'), ...(contentType ? { contentType } : {}) };
  }
  return { mode: 'raw', text: textValue, ...(language ? { language } : {}), ...(contentType ? { contentType } : {}) };
}

function readBody(body: unknown, warnings: string[], name: string): BodySpec {
  if (!body || typeof body !== 'object') return { mode: 'none' };
  const b = body as Record<string, unknown>;
  if (b.disabled === true) return { mode: 'none' };
  switch (b.mode) {
    case 'raw': {
      const options = (b.options as { raw?: { language?: unknown } } | undefined)?.raw?.language;
      const language = typeof options === 'string' ? LANGUAGES[options.toLowerCase()] : undefined;
      return rawBody(typeof b.raw === 'string' ? b.raw : '', language, undefined, warnings, name);
    }
    case 'urlencoded':
      return { mode: 'urlencoded', fields: rows(b.urlencoded, null, 'plain') };
    case 'formdata': {
      const fields: FormField[] = [];
      for (const entry of Array.isArray(b.formdata) ? b.formdata : []) {
        const e = entry as { key?: unknown; value?: unknown; type?: unknown; src?: unknown; disabled?: unknown; contentType?: unknown };
        if (!e || typeof e.key !== 'string') continue;
        const enabled = e.disabled === true ? { enabled: false } : {};
        if (e.type === 'file') {
          const src = Array.isArray(e.src) ? String(e.src[0] ?? '') : typeof e.src === 'string' ? e.src : '';
          const fileName = src.split(/[\\/]/).pop() || 'file';
          fields.push({ key: e.key, value: '', kind: 'file', fileName, ...(typeof e.contentType === 'string' ? { contentType: e.contentType } : {}), ...enabled });
          warnings.push(`${name}: the file "${fileName}" is named in the export but its contents are not; choose it again before sending`);
        } else fields.push({ key: e.key, value: e.value === null || e.value === undefined ? '' : String(e.value), ...enabled });
      }
      return { mode: 'formdata', fields };
    }
    case 'file': {
      const src = (b.file as { src?: unknown } | undefined)?.src;
      const fileName = (typeof src === 'string' ? src : '').split(/[\\/]/).pop() || 'file';
      warnings.push(`${name}: the file "${fileName}" is named in the export but its contents are not; choose it again before sending`);
      return { mode: 'binary', base64: '', fileName };
    }
    case 'graphql': {
      const g = (b.graphql as { query?: unknown; variables?: unknown } | undefined) ?? {};
      let variables: unknown = {};
      if (typeof g.variables === 'string' && g.variables.trim()) {
        try {
          variables = JSON.parse(g.variables);
        } catch {
          variables = g.variables;
        }
      } else if (g.variables && typeof g.variables === 'object') variables = g.variables;
      return { mode: 'raw', text: JSON.stringify({ query: typeof g.query === 'string' ? g.query : '', variables }, null, 2), language: 'json', contentType: 'application/json' };
    }
    default:
      return { mode: 'none' };
  }
}

/** SPECTRA's own fields on an exported item: checks and a body content type Postman has no place for. */
interface SpectraExtension {
  checks?: unknown;
  contentType?: unknown;
}

function applyExtension(request: RequestSpec, extension: unknown, warnings: string[], name: string): RequestCheck[] {
  if (!extension || typeof extension !== 'object') return [];
  const ext = extension as SpectraExtension;
  if (typeof ext.contentType === 'string' && ext.contentType && (request.body.mode === 'raw' || request.body.mode === 'binary')) request.body = { ...request.body, contentType: ext.contentType };
  if (ext.checks === undefined) return [];
  try {
    return parseChecks(ext.checks);
  } catch (error) {
    warnings.push(`${name}: its checks could not be read (${error instanceof Error ? error.message : String(error)}) and were left out`);
    return [];
  }
}

/**
 * The request as the sender will read it. Anything it would refuse (no address, too long an address)
 * is reported and skipped, so a collection never holds a row that cannot be opened.
 */
function sendable(request: RequestSpec, warnings: string[], name: string): RequestSpec | null {
  if (!request.url) {
    warnings.push(`${name}: it has no address, so it was skipped`);
    return null;
  }
  if (request.url.length > MAX_URL) {
    warnings.push(`${name}: its address is longer than ${MAX_URL} characters, so it was skipped`);
    return null;
  }
  try {
    return parseRequestSpec(request);
  } catch (error) {
    warnings.push(`${name}: ${error instanceof Error ? error.message : String(error)} It was skipped.`);
    return null;
  }
}

function countScripts(events: unknown): number {
  if (!Array.isArray(events)) return 0;
  let n = 0;
  for (const event of events) {
    const exec = (event as { script?: { exec?: unknown } } | null)?.script?.exec;
    if ((Array.isArray(exec) && exec.some((line) => String(line).trim())) || (typeof exec === 'string' && exec.trim())) n += 1;
  }
  return n;
}

interface Reader {
  credentials: Credentials;
  warnings: string[];
  scripts: number;
  requests: number;
  folders: number;
  limitReached: boolean;
  needsBase: { value: boolean };
}

function readItems(items: unknown, reader: Reader, depth: number): { folders: ImportedFolder[]; requests: ImportedRequest[] } {
  const folders: ImportedFolder[] = [];
  const requests: ImportedRequest[] = [];
  if (!Array.isArray(items)) return { folders, requests };
  let position = 0;
  for (const item of items) {
    if (reader.limitReached) break;
    if (!item || typeof item !== 'object') continue;
    const it = item as Record<string, unknown>;
    reader.scripts += countScripts(it.event);
    if (Array.isArray(it.item)) {
      if (depth >= MAX_DEPTH) {
        reader.warnings.push(`folder "${nameOr(it.name, 'unnamed')}" is nested deeper than ${MAX_DEPTH} levels and was flattened`);
        const inner = readItems(it.item, reader, depth);
        for (const f of inner.folders) folders.push({ ...f, position: position++ });
        for (const r of inner.requests) requests.push({ ...r, position: position++ });
        continue;
      }
      const inner = readItems(it.item, reader, depth + 1);
      // The folder where the request limit was reached, with nothing read into it, is left out: it would
      // be created empty. A folder that is empty in the export is still kept (the limit was not reached).
      if (reader.limitReached && !inner.folders.length && !inner.requests.length) break;
      reader.folders += 1;
      folders.push({ name: nameOr(it.name, 'Folder'), description: text(it.description), position: position++, auth: readAuth(it.auth, reader.credentials, reader.warnings, { type: 'inherit' }), folders: inner.folders, requests: inner.requests });
      continue;
    }
    if (it.request === undefined) continue;
    if (reader.requests >= MAX_REQUESTS) {
      reader.warnings.push(`only the first ${MAX_REQUESTS} requests were read; the rest of the collection was left out`);
      reader.limitReached = true;
      break;
    }
    const r = typeof it.request === 'string' ? { url: it.request } : (it.request as Record<string, unknown>);
    const methodText = String(r.method ?? 'GET').toUpperCase();
    const fallback = `${methodText} ${pathOf(typeof r.url === 'string' ? r.url : String((r.url as { raw?: unknown } | undefined)?.raw ?? '/')).split('?')[0]}`;
    const name = nameOr(it.name, fallback);
    if (!(METHODS as readonly string[]).includes(methodText)) {
      reader.warnings.push(`${name}: method ${methodText} cannot be sent from here, so it was skipped`);
      continue;
    }
    const address = readUrl(r.url, reader.credentials, reader.warnings, name, reader.needsBase);
    const scrubbed = scrubAddress(address.url, reader.credentials);
    let auth = readAuth(r.auth, reader.credentials, reader.warnings, { type: 'inherit' });
    if (scrubbed.basic && (auth.type === 'inherit' || auth.type === 'noauth')) auth = { type: 'basic', ...scrubbed.basic };
    const draft: RequestSpec = { method: methodText as Method, url: scrubbed.url, query: address.query, headers: headerRows(r.header, reader.credentials), body: readBody(r.body, reader.warnings, name), auth };
    const checks = applyExtension(draft, it.spectra, reader.warnings, name);
    const request = sendable(draft, reader.warnings, name);
    if (!request) continue;
    reader.requests += 1;
    requests.push({ name, description: text(r.description), position: position++, request, checks });
  }
  return { folders, requests };
}

/** A Postman v2.0 or v2.1 export. */
export function readPostmanCollection(data: unknown, options: { name?: string } = {}): ImportedCollection {
  if (!isPostman(data)) throw new ApiClientError(400, 'INVALID_IMPORT', 'This JSON is not a Postman collection (v2.0 or v2.1).');
  const doc = data as { info?: { name?: unknown; description?: unknown }; item: unknown; auth?: unknown; variable?: unknown; event?: unknown };
  const reader: Reader = { credentials: new Credentials(), warnings: [], scripts: countScripts(doc.event), requests: 0, folders: 0, limitReached: false, needsBase: { value: false } };

  const variables: KeyValue[] = [];
  const secretVariables: string[] = [];
  for (const entry of Array.isArray(doc.variable) ? doc.variable : []) {
    const e = entry as { key?: unknown; value?: unknown; type?: unknown; disabled?: unknown } | null;
    if (!e || typeof e.key !== 'string' || !e.key.trim()) continue;
    const key = e.key.trim();
    if (!VARIABLE_NAME.test(key)) {
      reader.warnings.push(`the variable "${key}" cannot be written as {{${key}}}, so it was left out`);
      continue;
    }
    const value = e.value === null || e.value === undefined ? '' : String(e.value);
    const secret = e.type === 'secret' || (value !== '' && !onlyTemplates(value) && (SECRET_VARIABLE.test(key) || looksLikeCredential(value)));
    if (secret) {
      if (!secretVariables.includes(key)) secretVariables.push(key);
      continue;
    }
    variables.push({ key, value, ...(e.disabled === true ? { enabled: false } : {}) });
  }

  const auth = readAuth(doc.auth, reader.credentials, reader.warnings, { type: 'noauth' });
  const tree = readItems(doc.item, reader, 0);
  for (const name of reader.credentials.names) if (!secretVariables.includes(name)) secretVariables.push(name);
  if (reader.needsBase.value && !variables.some((v) => v.key === 'baseUrl') && !secretVariables.includes('baseUrl')) variables.push({ key: 'baseUrl', value: '' });

  const summary: ImportSummary = {
    format: 'postman',
    requests: reader.requests,
    folders: reader.folders,
    variables: variables.length,
    scriptsIgnored: reader.scripts,
    credentialsReplaced: [...secretVariables],
    warnings: [...new Set(reader.warnings)],
  };
  return {
    name: options.name?.trim() || nameOr(doc.info?.name, 'Imported collection'),
    description: text(doc.info?.description),
    variables,
    auth: auth.type === 'inherit' ? { type: 'noauth' } : auth,
    folders: tree.folders,
    requests: tree.requests,
    secretVariables,
    summary,
  };
}

/** A Postman environment export: `_postman_variable_scope: "environment"`, or a name and a list of values. */
export function isPostmanEnvironment(data: unknown): boolean {
  const d = data as { _postman_variable_scope?: unknown; values?: unknown; name?: unknown; item?: unknown; info?: unknown } | null;
  if (!d || typeof d !== 'object') return false;
  return d._postman_variable_scope === 'environment' || (Array.isArray(d.values) && typeof d.name === 'string' && d.item === undefined && d.info === undefined);
}

/** A Postman environment: plain values kept, secret ones (marked, or named or shaped like a credential) kept by name only. */
export function readPostmanEnvironment(data: unknown, options: { name?: string } = {}): ImportedEnvironment {
  const d = data as { name?: unknown; values?: unknown };
  const warnings: string[] = [];
  const variables: EnvironmentVariable[] = [];
  const secrets: string[] = [];
  for (const entry of Array.isArray(d.values) ? d.values : []) {
    const e = entry as { key?: unknown; value?: unknown; type?: unknown; enabled?: unknown } | null;
    if (!e || typeof e.key !== 'string' || !e.key.trim()) continue;
    const key = e.key.trim();
    if (!VARIABLE_NAME.test(key)) {
      warnings.push(`the variable "${key}" cannot be written as {{${key}}}, so it was left out`);
      continue;
    }
    if (variables.some((v) => v.key === key)) continue;
    const value = e.value === null || e.value === undefined ? '' : String(e.value);
    const secret = e.type === 'secret' || (value !== '' && !onlyTemplates(value) && (SECRET_VARIABLE.test(key) || looksLikeCredential(value)));
    if (secret) secrets.push(key);
    variables.push({ key, value: secret ? '' : value, ...(secret ? { secret: true } : {}), ...(e.enabled === false ? { enabled: false } : {}) });
  }
  return {
    name: options.name?.trim() || nameOr(d.name, 'Imported environment'),
    variables,
    summary: { format: 'postman-environment', requests: 0, folders: 0, variables: variables.length, scriptsIgnored: 0, credentialsReplaced: secrets, warnings },
  };
}

function languageOf(headers: readonly KeyValue[]): RawLanguage | undefined {
  const type = headers.find((h) => h.key.toLowerCase() === 'content-type')?.value.toLowerCase() ?? '';
  if (type.includes('json')) return 'json';
  if (type.includes('xml')) return 'xml';
  if (type.includes('html')) return 'html';
  if (type.includes('javascript')) return 'javascript';
  return type.startsWith('text/') ? 'text' : undefined;
}

const LOOPBACK_HOST = /^(?:localhost|127\.\d+\.\d+\.\d+|\[::1\])(?::\d+)?$/i;

/** HAR, cURL or raw HTTP, through the report reader, into one flat collection. */
export function readParsedRequests(textValue: string, options: { name?: string } = {}): ImportedCollection {
  const parsed = parseRequests(textValue, IMPORT_LIMITS);
  if ('error' in parsed) throw new ApiClientError(400, 'INVALID_IMPORT', parsed.error);
  const credentials = new Credentials();
  const warnings: string[] = [];
  const requests: ImportedRequest[] = [];
  let needsBase = false;
  // A raw request whose target is a full address said its scheme; only a path with a Host header leaves it unsaid.
  const rawSaidScheme = parsed.format === 'raw' && /^\s*[A-Z]+\s+[a-z][a-z0-9+.-]*:\/\//i.test(textValue);
  for (const r of parsed.requests as ParsedRequest[]) {
    const name = `${r.method} ${pathOf(r.path).split('?')[0]}`;
    if (!(METHODS as readonly string[]).includes(r.method)) {
      warnings.push(`${name}: method ${r.method} cannot be sent from here, so it was skipped`);
      continue;
    }
    let url = r.url ?? '';
    if (!url) {
      url = `{{baseUrl}}${r.path}`;
      needsBase = true;
    } else if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(url) && !url.startsWith('{{')) {
      url = `http://${url}`;
      warnings.push(`${name}: the address had no scheme; http:// was assumed`);
    } else if (parsed.format === 'raw' && !rawSaidScheme && url.startsWith('https://') && r.host && LOOPBACK_HOST.test(r.host)) {
      // A raw request names only a host; for this computer, plain http is the likely scheme.
      url = `http://${url.slice('https://'.length)}`;
      warnings.push(`${name}: a raw request does not say http or https; http was assumed for this computer`);
    } else if (parsed.format === 'raw' && !rawSaidScheme) warnings.push(`${name}: a raw request does not say http or https; https was assumed`);
    if (r.bodyTruncated) warnings.push(`${name}: its body is larger than ${IMPORT_LIMITS.maxBody / 1024 / 1024} MB and was cut`);

    let headerList = r.headers.filter((h) => !['host', 'content-length', 'transfer-encoding', 'connection'].includes(h.name.toLowerCase()) && !h.name.startsWith(':'));
    let auth: AuthSpec = { type: 'inherit' };
    if (r.basicUser) {
      // cURL -u: Basic auth with the user name, and the password as a secret.
      headerList = headerList.filter((h) => h.name.toLowerCase() !== 'authorization');
      auth = { type: 'basic', username: r.basicUser, password: credentials.replace('basicPassword') };
    }
    const headers = rows(headerList.map((h) => ({ key: h.name, value: h.value })), credentials, 'header');
    let body: BodySpec = r.body ? rawBody(r.body, languageOf(headers), undefined, warnings, name) : { mode: 'none' };
    if (r.form?.length) {
      body = { mode: 'formdata', fields: r.form.map((f) => (f.file ? { key: f.name, value: '', kind: 'file' as const, fileName: f.file.split(/[\\/]/).pop() || 'file' } : { key: f.name, value: f.value })) };
      for (const f of r.form) if (f.file) warnings.push(`${name}: the file "${f.file}" is named in the command but its contents are not; choose it again before sending`);
      headerList = headerList.filter((h) => h.name.toLowerCase() !== 'content-type');
    }
    const scrubbed = scrubAddress(url, credentials);
    if (scrubbed.basic && auth.type === 'inherit') auth = { type: 'basic', ...scrubbed.basic };
    const request = sendable({ method: r.method as Method, url: scrubbed.url, query: [], headers: r.form?.length ? headers.filter((h) => h.key.toLowerCase() !== 'content-type') : headers, body, auth }, warnings, name);
    if (!request) continue;
    requests.push({ name, description: '', position: requests.length, request, checks: [] });
  }
  if (needsBase) warnings.push('some requests carried no host; {{baseUrl}} stands in for it, set it in the collection variables');
  if (parsed.format === 'har') {
    try {
      const entries = (JSON.parse(textValue) as { log?: { entries?: unknown[] } }).log?.entries?.length ?? 0;
      if (entries > parsed.requests.length) warnings.push(`the HAR file holds ${entries} requests; the first ${parsed.requests.length} were read`);
    } catch {
      /* counted above already */
    }
  }
  const defaultName = parsed.format === 'har' ? 'HAR import' : parsed.format === 'curl' ? 'cURL import' : 'Imported request';
  return {
    name: options.name?.trim() || defaultName,
    description: '',
    variables: needsBase ? [{ key: 'baseUrl', value: '' }] : [],
    auth: { type: 'noauth' },
    folders: [],
    requests,
    secretVariables: [...credentials.names],
    summary: { format: parsed.format, requests: requests.length, folders: 0, variables: needsBase ? 1 : 0, scriptsIgnored: 0, credentialsReplaced: [...credentials.names], warnings: [...new Set(warnings)] },
  };
}

export type ImportedAny = { kind: 'collection'; collection: ImportedCollection } | { kind: 'environment'; environment: ImportedEnvironment };

/** Whatever the person pasted or uploaded: a Postman collection or environment, a HAR file, a cURL command or a raw request. */
export function readImportAny(textValue: string, options: { name?: string } = {}): ImportedAny {
  const trimmed = textValue.replace(/^\uFEFF/, '').trim();
  if (!trimmed) throw new ApiClientError(400, 'INVALID_IMPORT', 'There is nothing to import.');
  if (trimmed.length > IMPORT_LIMITS.maxText) throw new ApiClientError(400, 'INVALID_IMPORT', `The text is larger than ${IMPORT_LIMITS.maxText / 1024 / 1024} MB.`);
  if (trimmed.startsWith('{')) {
    let data: unknown;
    try {
      data = JSON.parse(trimmed);
    } catch {
      throw new ApiClientError(400, 'INVALID_IMPORT', 'This looks like JSON but cannot be read as JSON.');
    }
    if (isPostman(data)) return { kind: 'collection', collection: readPostmanCollection(data, options) };
    if (isPostmanEnvironment(data)) return { kind: 'environment', environment: readPostmanEnvironment(data, options) };
    if (isHar(data)) return { kind: 'collection', collection: readParsedRequests(trimmed, options) };
    throw new ApiClientError(400, 'INVALID_IMPORT', 'This JSON is not a Postman collection, a Postman environment or a HAR file.');
  }
  return { kind: 'collection', collection: readParsedRequests(trimmed, options) };
}

/** A collection import (environments go through readImportAny). */
export function readImport(textValue: string, options: { name?: string } = {}): ImportedCollection {
  const read = readImportAny(textValue, options);
  if (read.kind !== 'collection') throw new ApiClientError(400, 'INVALID_IMPORT', 'This is a Postman environment, not a collection.');
  return read.collection;
}

// ---- writing -----------------------------------------------------------------------------------------------

export interface ExportCollection {
  id: string;
  name: string;
  description: string;
  variables: KeyValue[];
  auth: AuthSpec;
}

export interface ExportFolder {
  id: string;
  parentId: string | null;
  name: string;
  description: string;
  position: number;
  auth: AuthSpec;
}

export interface ExportRequest {
  id: string;
  folderId: string | null;
  name: string;
  description: string;
  position: number;
  method: Method;
  url: string;
  query: KeyValue[];
  headers: KeyValue[];
  body: BodySpec;
  auth: AuthSpec;
  checks?: RequestCheck[];
}

function writeRows(list: readonly KeyValue[]): Array<Record<string, unknown>> {
  return list.map((row) => ({ key: row.key, value: row.value, type: 'text', ...(row.enabled === false ? { disabled: true } : {}) }));
}

function writeAuth(auth: AuthSpec): Record<string, unknown> | undefined {
  switch (auth.type) {
    case 'inherit':
      return undefined;
    case 'noauth':
      return { type: 'noauth' };
    case 'bearer':
      return { type: 'bearer', bearer: [{ key: 'token', value: auth.token, type: 'string' }] };
    case 'basic':
      return { type: 'basic', basic: [{ key: 'username', value: auth.username, type: 'string' }, { key: 'password', value: auth.password, type: 'string' }] };
    case 'apikey':
      return { type: 'apikey', apikey: [{ key: 'key', value: auth.key, type: 'string' }, { key: 'value', value: auth.value, type: 'string' }, { key: 'in', value: auth.in, type: 'string' }] };
  }
}

function writeBody(body: BodySpec): Record<string, unknown> | undefined {
  switch (body.mode) {
    case 'none':
      return undefined;
    case 'raw':
      return { mode: 'raw', raw: body.text, ...(body.language ? { options: { raw: { language: body.language } } } : {}) };
    case 'urlencoded':
      return { mode: 'urlencoded', urlencoded: writeRows(body.fields) };
    case 'formdata':
      return {
        mode: 'formdata',
        formdata: body.fields.map((f) =>
          f.kind === 'file'
            ? { key: f.key, type: 'file', src: f.fileName ?? 'file', ...(f.contentType ? { contentType: f.contentType } : {}), ...(f.enabled === false ? { disabled: true } : {}) }
            : { key: f.key, value: f.value, type: 'text', ...(f.enabled === false ? { disabled: true } : {}) }
        ),
      };
    case 'binary':
      return { mode: 'file', file: { src: body.fileName ?? 'file' } };
  }
}

/**
 * The url object. When the address already carries a query string and the request has query rows too,
 * the address's own parameters are listed in the query array beside the rows, because a reader that
 * finds query rows takes them as the whole query.
 */
function writeUrl(url: string, query: readonly KeyValue[]): Record<string, unknown> {
  const at = url.indexOf('?');
  const base = query.length && at >= 0 ? url.slice(0, at) : url;
  const own: KeyValue[] = query.length && at >= 0 ? url.slice(at + 1).split('#')[0].split('&').filter(Boolean).map((pair) => {
    const eq = pair.indexOf('=');
    return eq >= 0 ? { key: pair.slice(0, eq), value: pair.slice(eq + 1) } : { key: pair, value: '' };
  }) : [];
  const all = [...own, ...query];
  const enabled = all.filter((q) => q.enabled !== false);
  const raw = query.length ? `${base}${enabled.length ? `?${enabled.map((q) => `${q.key}=${q.value}`).join('&')}` : ''}` : url;
  const out: Record<string, unknown> = { raw };
  const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]+)(\/[^?#]*)?/i.exec(base);
  if (m) {
    out.protocol = m[1];
    const hostPort = m[2].split(':');
    out.host = hostPort[0].split('.');
    if (hostPort[1]) out.port = hostPort[1];
    const path = (m[3] ?? '').replace(/^\//, '');
    if (path) out.path = path.split('/');
  } else if (base.startsWith('{{')) {
    const slash = base.indexOf('/');
    out.host = [slash >= 0 ? base.slice(0, slash) : base];
    const path = slash >= 0 ? base.slice(slash + 1) : '';
    if (path) out.path = path.split('?')[0].split('/');
  }
  if (all.length) out.query = all.map((q) => ({ key: q.key, value: q.value, ...(q.enabled === false ? { disabled: true } : {}) }));
  return out;
}

function writeRequest(r: ExportRequest): Record<string, unknown> {
  const auth = writeAuth(r.auth);
  const body = writeBody(r.body);
  const contentType = (r.body.mode === 'raw' || r.body.mode === 'binary') && r.body.contentType ? r.body.contentType : undefined;
  const spectra = { ...(r.checks?.length ? { checks: r.checks } : {}), ...(contentType ? { contentType } : {}) };
  return {
    name: r.name,
    request: {
      method: r.method,
      header: writeRows(r.headers),
      url: writeUrl(r.url, r.query),
      ...(body ? { body } : {}),
      ...(auth ? { auth } : {}),
      ...(r.description ? { description: r.description } : {}),
    },
    response: [],
    ...(Object.keys(spectra).length ? { spectra } : {}),
  };
}

const byOrder = <T extends { position: number; name: string }>(a: T, b: T) => a.position - b.position || a.name.localeCompare(b.name);

function writeItems(parentId: string | null, folders: readonly ExportFolder[], requests: readonly ExportRequest[]): Array<Record<string, unknown>> {
  const items: Array<{ position: number; name: string; item: Record<string, unknown> }> = [];
  for (const folder of folders.filter((f) => f.parentId === parentId)) {
    const auth = writeAuth(folder.auth);
    items.push({ position: folder.position, name: folder.name, item: { name: folder.name, ...(folder.description ? { description: folder.description } : {}), item: writeItems(folder.id, folders, requests), ...(auth ? { auth } : {}) } });
  }
  for (const request of requests.filter((r) => r.folderId === parentId)) items.push({ position: request.position, name: request.name, item: writeRequest(request) });
  return items.sort(byOrder).map((i) => i.item);
}

/** A Postman v2.1 collection. */
export function writePostmanCollection(collection: ExportCollection, folders: readonly ExportFolder[], requests: readonly ExportRequest[]): Record<string, unknown> {
  const auth = writeAuth(collection.auth);
  return {
    info: {
      _postman_id: collection.id,
      name: collection.name,
      ...(collection.description ? { description: collection.description } : {}),
      schema: POSTMAN_SCHEMA,
      _exporter_id: 'spectra',
    },
    item: writeItems(null, folders, requests),
    ...(auth ? { auth } : {}),
    variable: collection.variables.map((v) => ({ key: v.key, value: v.value, type: 'string', ...(v.enabled === false ? { disabled: true } : {}) })),
  };
}

/** A Postman environment. Secret values are blank: they were never here. */
export function writePostmanEnvironment(environment: { id: string; name: string; variables: readonly EnvironmentVariable[] }): Record<string, unknown> {
  return {
    id: environment.id || nanoid(),
    name: environment.name,
    values: environment.variables.map((v) => ({ key: v.key, value: v.secret ? '' : v.value, type: v.secret ? 'secret' : 'default', enabled: v.enabled !== false })),
    _postman_variable_scope: 'environment',
    _postman_exported_at: new Date().toISOString(),
    _postman_exported_using: 'SPECTRA',
  };
}
