/**
 * The shape of a request in the API client (7 October 2026), and how one is read from a route body.
 *
 * A request is what a person typed: method, address, query rows, header rows, a body in one of five
 * modes, and how to authenticate. Values may carry {{variables}}; they are filled in at send time by
 * variables.ts, never here. Reading is strict: anything that is not the documented shape is refused
 * with INVALID_REQUEST and the reason, so a saved request is always one the sender can send.
 */
import { ApiClientError } from './errors';

export const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE'] as const;
export type Method = (typeof METHODS)[number];

export interface KeyValue {
  key: string;
  value: string;
  /** A row switched off stays in the saved request and is not sent. Absent means enabled. */
  enabled?: boolean;
}

export interface FormField extends KeyValue {
  /** `file` fields carry base64 in `value`. Absent means text. */
  kind?: 'text' | 'file';
  fileName?: string;
  contentType?: string;
}

export type RawLanguage = 'json' | 'text' | 'xml' | 'html' | 'javascript';

export type BodySpec =
  | { mode: 'none' }
  | { mode: 'raw'; text: string; language?: RawLanguage; contentType?: string }
  | { mode: 'urlencoded'; fields: KeyValue[] }
  | { mode: 'formdata'; fields: FormField[] }
  | { mode: 'binary'; base64: string; contentType?: string; fileName?: string };

export type AuthSpec =
  | { type: 'inherit' }
  | { type: 'noauth' }
  | { type: 'bearer'; token: string }
  | { type: 'basic'; username: string; password: string }
  | { type: 'apikey'; key: string; value: string; in: 'header' | 'query' };

export interface RequestSpec {
  method: Method;
  url: string;
  query: KeyValue[];
  headers: KeyValue[];
  body: BodySpec;
  auth: AuthSpec;
}

/** Most bytes a request body may carry, and most bytes of a response kept. */
export const MAX_BODY_BYTES = 2 * 1024 * 1024;
const MAX_ROWS = 500;
const MAX_KEY = 1024;
const MAX_VALUE = 256 * 1024;
const MAX_URL = 16 * 1024;
const BASE64 = /^[A-Za-z0-9+/=\r\n]*$/;

function invalid(message: string): never {
  throw new ApiClientError(400, 'INVALID_REQUEST', message);
}

/**
 * A text field. A NUL character is refused everywhere a value is stored as text (PostgreSQL text and
 * jsonb cannot hold one, so it used to end in a 500); only a raw body may carry one, because a body
 * is kept as bytes when it is not plain text.
 */
function text(value: unknown, field: string, max: number, allowNul = false): string {
  if (typeof value !== 'string') invalid(`${field} must be text.`);
  if (value.length > max) invalid(`${field} is longer than ${max} characters.`);
  if (!allowNul && value.includes('\u0000')) invalid(`${field} contains a NUL character, which cannot be sent or kept.`);
  return value;
}

/** True when the text has a NUL character anywhere. */
export function hasNul(value: string): boolean {
  return value.includes('\u0000');
}

/** Rows of {key, value, enabled}. Missing rows are an empty list; anything else must be a list. */
export function parseKeyValues(value: unknown, field: string): KeyValue[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) invalid(`${field} must be a list of rows.`);
  if (value.length > MAX_ROWS) invalid(`${field} has more than ${MAX_ROWS} rows.`);
  return value.map((row, i) => {
    if (!row || typeof row !== 'object') invalid(`${field} row ${i + 1} is not an object.`);
    const r = row as Record<string, unknown>;
    const out: KeyValue = { key: text(r.key ?? '', `${field} row ${i + 1} key`, MAX_KEY), value: text(r.value ?? '', `${field} row ${i + 1} value`, MAX_VALUE) };
    if (r.enabled !== undefined) {
      if (typeof r.enabled !== 'boolean') invalid(`${field} row ${i + 1} enabled must be true or false.`);
      out.enabled = r.enabled;
    }
    return out;
  });
}

function parseFormFields(value: unknown): FormField[] {
  const rows = parseKeyValues(value, 'body.fields');
  const list = Array.isArray(value) ? (value as Array<Record<string, unknown>>) : [];
  return rows.map((row, i) => {
    const raw = list[i] ?? {};
    const out: FormField = { ...row };
    if (raw.kind !== undefined) {
      if (raw.kind !== 'text' && raw.kind !== 'file') invalid(`body.fields row ${i + 1} kind must be "text" or "file".`);
      out.kind = raw.kind;
    }
    if (out.kind === 'file' && !BASE64.test(out.value)) invalid(`body.fields row ${i + 1} is a file and must carry base64.`);
    if (raw.fileName !== undefined) out.fileName = text(raw.fileName, `body.fields row ${i + 1} fileName`, 512);
    if (raw.contentType !== undefined) out.contentType = text(raw.contentType, `body.fields row ${i + 1} contentType`, 256);
    return out;
  });
}

export function parseBody(value: unknown): BodySpec {
  if (value === undefined || value === null) return { mode: 'none' };
  if (typeof value !== 'object') invalid('body must be an object with a mode.');
  const b = value as Record<string, unknown>;
  switch (b.mode ?? 'none') {
    case 'none':
      return { mode: 'none' };
    case 'raw': {
      const out: BodySpec = { mode: 'raw', text: text(b.text ?? '', 'body.text', MAX_BODY_BYTES * 2, true) };
      if (b.language !== undefined) {
        if (!['json', 'text', 'xml', 'html', 'javascript'].includes(String(b.language))) invalid('body.language must be json, text, xml, html or javascript.');
        out.language = b.language as RawLanguage;
      }
      if (b.contentType !== undefined) out.contentType = text(b.contentType, 'body.contentType', 256);
      return out;
    }
    case 'urlencoded':
      return { mode: 'urlencoded', fields: parseKeyValues(b.fields, 'body.fields') };
    case 'formdata':
      return { mode: 'formdata', fields: parseFormFields(b.fields) };
    case 'binary': {
      const base64 = text(b.base64 ?? '', 'body.base64', MAX_BODY_BYTES * 2);
      if (!BASE64.test(base64)) invalid('body.base64 must be base64.');
      const out: BodySpec = { mode: 'binary', base64 };
      if (b.contentType !== undefined) out.contentType = text(b.contentType, 'body.contentType', 256);
      if (b.fileName !== undefined) out.fileName = text(b.fileName, 'body.fileName', 512);
      return out;
    }
    default:
      return invalid('body.mode must be none, raw, urlencoded, formdata or binary.');
  }
}

export function parseAuth(value: unknown, fallback: AuthSpec = { type: 'inherit' }): AuthSpec {
  if (value === undefined || value === null) return fallback;
  if (typeof value !== 'object') invalid('auth must be an object with a type.');
  const a = value as Record<string, unknown>;
  switch (a.type) {
    case 'inherit':
      return { type: 'inherit' };
    case 'noauth':
      return { type: 'noauth' };
    case 'bearer':
      return { type: 'bearer', token: text(a.token ?? '', 'auth.token', MAX_VALUE) };
    case 'basic':
      return { type: 'basic', username: text(a.username ?? '', 'auth.username', MAX_KEY), password: text(a.password ?? '', 'auth.password', MAX_VALUE) };
    case 'apikey': {
      if (a.in !== 'header' && a.in !== 'query') invalid('auth.in must be "header" or "query".');
      return { type: 'apikey', key: text(a.key ?? '', 'auth.key', MAX_KEY), value: text(a.value ?? '', 'auth.value', MAX_VALUE), in: a.in };
    }
    default:
      return invalid('auth.type must be inherit, noauth, bearer, basic or apikey.');
  }
}

/** The request as a route or a saved row gives it. Refuses anything that is not the documented shape. */
export function parseRequestSpec(value: unknown): RequestSpec {
  if (!value || typeof value !== 'object') invalid('request must be an object.');
  const r = value as Record<string, unknown>;
  const method = String(r.method ?? 'GET').toUpperCase();
  if (!(METHODS as readonly string[]).includes(method)) invalid(`method ${method} is not one of ${METHODS.join(', ')}.`);
  const url = text(r.url ?? '', 'url', MAX_URL).trim();
  if (!url) invalid('url is required.');
  return {
    method: method as Method,
    url,
    query: parseKeyValues(r.query, 'query'),
    headers: parseKeyValues(r.headers, 'headers'),
    body: parseBody(r.body),
    auth: parseAuth(r.auth),
  };
}

/** The rows that are switched on and named. */
export function enabledRows<T extends KeyValue>(rows: readonly T[]): T[] {
  return rows.filter((row) => row.enabled !== false && row.key !== '');
}
