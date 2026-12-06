/**
 * Mock OIDC IdP stub for local Phase 7 tests.
 * Issues fake id_token claims only — not a real OpenID Provider.
 */
import { createHash, randomBytes } from 'node:crypto';

export const MOCK_ISSUER = process.env.OIDC_ISSUER || 'https://mock-oidc.spectra.local';
export const MOCK_AUDIENCE = process.env.OIDC_CLIENT_ID || 'spectra-remediate-mock';

export type MockIdTokenClaims = {
  sub: string;
  email: string;
  nonce: string;
  iss: string;
  aud: string;
  exp: number;
};

type PendingAuth = {
  nonce: string;
  domain: string;
  expiresAt: number;
};

type PendingCode = {
  claims: MockIdTokenClaims;
  expiresAt: number;
};

const pendingByState = new Map<string, PendingAuth>();
const codes = new Map<string, PendingCode>();

function b64url(buf: Buffer | string): string {
  const b = typeof buf === 'string' ? Buffer.from(buf, 'utf8') : buf;
  return b.toString('base64url');
}

function fromB64url(s: string): string {
  return Buffer.from(s, 'base64url').toString('utf8');
}

/** Start a mock authorize: returns state+nonce and a fake authorize URL. */
export function beginMockAuthorize(domain: string): {
  state: string;
  nonce: string;
  authorizeUrl: string;
  redirectUri: string;
} {
  const state = randomBytes(16).toString('hex');
  const nonce = randomBytes(16).toString('hex');
  const redirectUri = process.env.OIDC_REDIRECT_URI || 'http://127.0.0.1:3000/login/sso/callback';
  pendingByState.set(state, {
    nonce,
    domain: domain.toLowerCase(),
    expiresAt: Date.now() + 10 * 60_000,
  });
  const authorizeUrl =
    `${MOCK_ISSUER}/authorize?` +
    new URLSearchParams({
      response_type: 'code',
      client_id: MOCK_AUDIENCE,
      redirect_uri: redirectUri,
      scope: 'openid email',
      state,
      nonce,
      domain: domain.toLowerCase(),
    }).toString();
  return { state, nonce, authorizeUrl, redirectUri };
}

export function peekPendingState(state: string): PendingAuth | null {
  const row = pendingByState.get(state);
  if (!row) return null;
  if (row.expiresAt <= Date.now()) {
    pendingByState.delete(state);
    return null;
  }
  return row;
}

export function consumePendingState(state: string): PendingAuth | null {
  const row = peekPendingState(state);
  if (!row) return null;
  pendingByState.delete(state);
  return row;
}

/** Issue a compact mock id_token (unsigned JWT shape: header.payload.sig). */
export function issueMockIdToken(input: {
  email: string;
  nonce: string;
  sub?: string;
  ttlSec?: number;
  /** Override for negative tests (T-P7-SSO-04); parseMockIdToken still enforces expected iss/aud. */
  iss?: string;
  aud?: string;
}): string {
  const email = input.email.trim().toLowerCase();
  const exp = Math.floor(Date.now() / 1000) + (input.ttlSec ?? 300);
  const claims: MockIdTokenClaims = {
    sub: input.sub ?? createHash('sha256').update(email).digest('hex').slice(0, 24),
    email,
    nonce: input.nonce,
    iss: input.iss ?? MOCK_ISSUER,
    aud: input.aud ?? MOCK_AUDIENCE,
    exp,
  };
  const header = b64url(JSON.stringify({ alg: 'none', typ: 'JWT' }));
  const payload = b64url(JSON.stringify(claims));
  const sig = b64url('mock');
  return `${header}.${payload}.${sig}`;
}

/** Parse and lightly validate a mock id_token. */
export function parseMockIdToken(token: string): MockIdTokenClaims {
  const parts = token.split('.');
  if (parts.length < 2) throw new Error('invalid_id_token');
  let claims: MockIdTokenClaims;
  try {
    claims = JSON.parse(fromB64url(parts[1])) as MockIdTokenClaims;
  } catch {
    throw new Error('invalid_id_token');
  }
  if (!claims?.email || !claims?.nonce || !claims?.sub || !claims?.iss || !claims?.aud) {
    throw new Error('invalid_id_token_claims');
  }
  if (claims.iss !== MOCK_ISSUER) throw new Error('invalid_issuer');
  if (claims.aud !== MOCK_AUDIENCE) throw new Error('invalid_audience');
  if (typeof claims.exp !== 'number' || claims.exp * 1000 <= Date.now()) {
    throw new Error('id_token_expired');
  }
  return {
    sub: String(claims.sub),
    email: String(claims.email).trim().toLowerCase(),
    nonce: String(claims.nonce),
    iss: String(claims.iss),
    aud: String(claims.aud),
    exp: claims.exp,
  };
}

/** Mint an auth code that exchanges for the same claims (mock token endpoint). */
export function issueMockAuthCode(input: {
  email: string;
  nonce: string;
  sub?: string;
  ttlSec?: number;
}): string {
  const idToken = issueMockIdToken(input);
  const claims = parseMockIdToken(idToken);
  const code = `mock_${randomBytes(20).toString('hex')}`;
  codes.set(code, { claims, expiresAt: Date.now() + 5 * 60_000 });
  return code;
}

export function exchangeMockCode(code: string): MockIdTokenClaims {
  const row = codes.get(code);
  if (!row) throw new Error('invalid_code');
  codes.delete(code);
  if (row.expiresAt <= Date.now()) throw new Error('code_expired');
  if (row.claims.exp * 1000 <= Date.now()) throw new Error('id_token_expired');
  return row.claims;
}

/** Test helper: clear in-memory mock IdP state. */
export function resetMockOidc(): void {
  pendingByState.clear();
  codes.clear();
}
