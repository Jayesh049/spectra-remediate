/**
 * Redaction (Phase 2).
 *
 * The traffic engine sees everything a request carries, and stores almost none of it. Header
 * values survive only from a short allow-list of names that never hold a credential; everything
 * else keeps its name and loses its value. Cookies keep their names. A bearer token is read once
 * to learn its shape (JWT or opaque, algorithm, claim names, expiry) and then dropped. Anything
 * that must be joinable later (a session, a principal, a client address) is hashed with a
 * per-process salt, so two requests can be seen to belong together without either being readable.
 */
import { createHash, createHmac } from 'node:crypto';
import type { AuthenticationContext, Parameter, SessionContext } from '../security-core/models';

/** Header names whose values are kept. Nothing on this list can carry a credential. */
export const SAFE_HEADERS: ReadonlySet<string> = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'cache-control',
  'content-encoding',
  'content-length',
  'content-type',
  'host',
  'origin',
  'pragma',
  'user-agent',
  'x-requested-with',
  'x-forwarded-proto',
  'access-control-allow-origin',
  'access-control-allow-credentials',
  'access-control-allow-methods',
  'access-control-allow-headers',
  'access-control-expose-headers',
  'access-control-max-age',
  'content-security-policy',
  'content-security-policy-report-only',
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'permissions-policy',
  'referrer-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'x-xss-protection',
  'x-powered-by',
  'server',
  'vary',
  'allow',
  'location',
  'www-authenticate',
  'date',
  'etag',
  'last-modified',
  'expires',
  'transfer-encoding',
  'connection',
]);

/** Headers that carry credentials. Their presence is a fact; their value never is. */
export const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-csrf-token',
  'x-xsrf-token',
  'api-key',
]);

/** Cookie names that usually hold the session, for the session context. */
const SESSION_COOKIE = /^(?:\.AspNetCore\.(?:Session|Identity\.Application|Cookies|Antiforgery\.\w+)|ASP\.NET_SessionId|\.ASPXAUTH|__RequestVerificationToken|JSESSIONID|PHPSESSID|connect\.sid|sid|session|sessionid|session_id|auth|auth_token|access_token|id_token|refresh_token|token)$/i;

/** Custom request headers are inputs too; standard ones the browser sets are not. */
const STANDARD_REQUEST_HEADER = /^(?:accept|accept-encoding|accept-language|cache-control|connection|content-length|content-type|host|origin|pragma|referer|user-agent|upgrade-insecure-requests|sec-fetch-\w+|sec-ch-ua\w*|te|trailer|transfer-encoding|upgrade|via|x-forwarded-\w+|x-real-ip|dnt|if-\w+|range|expect|keep-alive|cookie|authorization|proxy-authorization)$/i;

/**
 * One salt for the whole deployment so proxy and .NET Observer hashes match across restarts.
 * Prefer SPECTRA_HASH_SALT; JWT_SECRET is allowed only outside production. Never invent a
 * per-process random salt (that broke cross-restart correlation).
 */
function resolveHashSalt(): string {
  const dedicated = process.env.SPECTRA_HASH_SALT?.trim();
  if (dedicated) return dedicated;
  const jwt = process.env.JWT_SECRET?.trim();
  if (jwt) return jwt;
  if (process.env.NODE_ENV === 'production') {
    throw new Error('SPECTRA_HASH_SALT (or JWT_SECRET) must be set in production so actor hashes stay stable');
  }
  // Dev/test only: fixed string so restarts still correlate; never randomBytes.
  return 'spectra-dev-hash-salt';
}

const SALT = resolveHashSalt();

export function sha256(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

/** A keyed HMAC hash aligned with Spectra.Observer.Redactor.Hash (32 lowercase hex chars). */
export function hashValue(value: string): string {
  return createHmac('sha256', SALT).update(value).digest('hex').slice(0, 32);
}

/** Header names lower-cased; values kept only when the name is on the allow-list. */
export function redactHeaders(headers: Record<string, string | string[] | undefined>): Record<string, string | null> {
  const out: Record<string, string | null> = {};
  for (const [name, value] of Object.entries(headers)) {
    const key = name.toLowerCase();
    if (value === undefined) continue;
    const text = Array.isArray(value) ? value.join(', ') : String(value);
    if (key === 'location' || key === 'referer' || key === 'origin') {
      out[key] = key === 'origin' ? text : stripQuery(text);
      continue;
    }
    out[key] = SAFE_HEADERS.has(key) ? text.slice(0, 512) : null;
  }
  return out;
}

function stripQuery(url: string): string {
  const q = url.indexOf('?');
  return q === -1 ? url : `${url.slice(0, q)}?<redacted>`;
}

export function cookieNames(cookieHeader: string | string[] | undefined): string[] {
  if (!cookieHeader) return [];
  const text = Array.isArray(cookieHeader) ? cookieHeader.join('; ') : cookieHeader;
  const names: string[] = [];
  for (const part of text.split(';')) {
    const name = part.split('=')[0]?.trim();
    if (name && !names.includes(name)) names.push(name);
  }
  return names;
}

/** Names of cookies a response sets, from one or many Set-Cookie headers. */
export function setCookieNames(setCookie: string | string[] | undefined): string[] {
  if (!setCookie) return [];
  const list = Array.isArray(setCookie) ? setCookie : [setCookie];
  return list.map((c) => c.split(';')[0]?.split('=')[0]?.trim()).filter((n): n is string => Boolean(n));
}

/** Character classes and length: enough to reason about an input, never enough to reconstruct it. */
export function shapeOf(value: string): NonNullable<Parameter['shape']> {
  return {
    length: value.length,
    digits: /\d/.test(value),
    letters: /[A-Za-z]/.test(value),
    symbols: /[^A-Za-z0-9\s]/.test(value),
  };
}

export function valueKindOf(value: unknown): Parameter['valueKind'] {
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  switch (typeof value) {
    case 'string':
      return 'string';
    case 'number':
      return 'number';
    case 'boolean':
      return 'boolean';
    case 'object':
      return 'object';
    default:
      return 'unknown';
  }
}

/** Request headers that are inputs to the application: the custom ones. */
export function headerParameters(headers: Record<string, string | string[] | undefined>): Parameter[] {
  const params: Parameter[] = [];
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined || STANDARD_REQUEST_HEADER.test(name)) continue;
    if (CREDENTIAL_HEADERS.has(name.toLowerCase())) continue;
    const text = Array.isArray(value) ? value.join(', ') : String(value);
    params.push({ name: name.toLowerCase(), location: 'header', valueKind: 'string', shape: shapeOf(text) });
  }
  return params;
}

interface JwtShape {
  alg?: string;
  signed: boolean;
  expiresAt?: string;
  claimNames: string[];
  subjectHash?: string;
}

/** Read a JWT's header and claim names without keeping the token. Returns null if it is not a JWT. */
export function inspectJwt(token: string): JwtShape | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as { alg?: string };
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<string, unknown>;
    const alg = typeof header.alg === 'string' ? header.alg : undefined;
    const exp = typeof payload.exp === 'number' ? new Date(payload.exp * 1000).toISOString() : undefined;
    const sub = typeof payload.sub === 'string' ? hashValue(payload.sub) : undefined;
    return {
      alg,
      signed: Boolean(alg) && alg!.toLowerCase() !== 'none' && parts[2].length > 0,
      expiresAt: exp,
      claimNames: Object.keys(payload).sort(),
      subjectHash: sub,
    };
  } catch {
    return null;
  }
}

/** Who the request claims to be, from its headers, with every credential dropped on the floor. */
export function authenticationFrom(headers: Record<string, string | string[] | undefined>): AuthenticationContext {
  const authorization = headerValue(headers, 'authorization');
  const cookies = cookieNames(headers.cookie);

  if (authorization) {
    const [schemeRaw, ...rest] = authorization.trim().split(/\s+/);
    const scheme = schemeRaw.toLowerCase();
    const credential = rest.join(' ');
    if (scheme === 'bearer') {
      const jwt = inspectJwt(credential);
      if (jwt) {
        return {
          scheme: 'bearer',
          authenticated: 'unknown',
          tokenType: 'jwt',
          principalHash: jwt.subjectHash,
          claimNames: jwt.claimNames,
          jwt: { alg: jwt.alg, signed: jwt.signed, expiresAt: jwt.expiresAt },
        };
      }
      return { scheme: 'bearer', authenticated: 'unknown', tokenType: 'opaque', principalHash: credential ? hashValue(credential) : undefined };
    }
    if (scheme === 'basic') {
      let principalHash: string | undefined;
      try {
        const user = Buffer.from(credential, 'base64').toString('utf8').split(':')[0];
        principalHash = user ? hashValue(user) : undefined;
      } catch {
        principalHash = undefined;
      }
      return { scheme: 'basic', authenticated: 'unknown', tokenType: 'none', principalHash };
    }
    if (scheme === 'negotiate' || scheme === 'ntlm') return { scheme: 'negotiate', authenticated: 'unknown', tokenType: 'opaque' };
    return { scheme: 'unknown', authenticated: 'unknown', tokenType: 'opaque' };
  }

  for (const name of ['x-api-key', 'api-key', 'x-auth-token', 'x-access-token']) {
    const value = headerValue(headers, name);
    if (value) return { scheme: 'api-key', authenticated: 'unknown', tokenType: 'opaque', principalHash: hashValue(value) };
  }

  if (cookies.some((c) => SESSION_COOKIE.test(c))) return { scheme: 'cookie', authenticated: 'unknown', tokenType: 'none' };
  return { scheme: 'none', authenticated: false, tokenType: 'none' };
}

/** The session, as a hash of the session cookie's value and the names of every cookie. */
export function sessionFrom(headers: Record<string, string | string[] | undefined>, setCookie?: string | string[]): SessionContext {
  const names = cookieNames(headers.cookie);
  const raw = headers.cookie ? (Array.isArray(headers.cookie) ? headers.cookie.join('; ') : headers.cookie) : '';
  let sessionHash: string | undefined;
  for (const part of raw.split(';')) {
    const [name, ...valueParts] = part.split('=');
    if (name && SESSION_COOKIE.test(name.trim()) && valueParts.length) {
      sessionHash = hashValue(valueParts.join('=').trim());
      break;
    }
  }
  const created = setCookieNames(setCookie).some((n) => SESSION_COOKIE.test(n));
  return { sessionHash, cookieNames: names, isNew: created ? true : undefined };
}

export function headerValue(headers: Record<string, string | string[] | undefined>, name: string): string | undefined {
  const direct = headers[name] ?? headers[name.toLowerCase()];
  if (direct !== undefined) return Array.isArray(direct) ? direct[0] : direct;
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name.toLowerCase() && value !== undefined) return Array.isArray(value) ? value[0] : value;
  }
  return undefined;
}

/** Anything that may be stored as free text goes through this: it refuses obvious credentials. */
export function assertNoCredential(text: string, where: string): void {
  if (/\b(?:Bearer|Basic)\s+[A-Za-z0-9\-_.=+/]{16,}/i.test(text) || /\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\./.test(text)) {
    throw new Error(`${where} contains a credential and cannot be stored`);
  }
}
