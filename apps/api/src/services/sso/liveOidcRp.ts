/**
 * Live OIDC RP scaffolding for partner soak.
 * Opt-in only: SPECTRA_OIDC_LIVE_RP=1 + OIDC_* env.
 * SPECTRA_OIDC_LIVE_RP_STUB=1 builds authorize URL without network discovery (CI).
 * SPECTRA_OIDC_LIVE_CODE_FIXTURE=1 exchanges a local fixture code (CI callback wiring).
 * Never flips phase badges — live IdP soak transcript remains ops-owned follow-up evidence.
 */
import { randomBytes } from 'node:crypto';
import type { MockIdTokenClaims } from './mockOidc';

export type LiveAuthorizeStart = {
  state: string;
  nonce: string;
  authorizeUrl: string;
  redirectUri: string;
  live: true;
  stub: boolean;
};

export type LiveExchangeResult = {
  claims: MockIdTokenClaims;
  mode: 'live' | 'live-fixture';
};

type PendingLive = {
  nonce: string;
  domain: string;
  expiresAt: number;
};

const pendingByState = new Map<string, PendingLive>();

export function liveRpOptIn(): boolean {
  return (process.env.SPECTRA_OIDC_LIVE_RP || '').trim() === '1';
}

export function oidcEnvPresent(): boolean {
  return Boolean(
    process.env.OIDC_ISSUER && process.env.OIDC_CLIENT_ID && process.env.OIDC_CLIENT_SECRET,
  );
}

/** True when opt-in + env present (library may still fail discovery at start time). */
export function liveRpConfigured(): boolean {
  return liveRpOptIn() && oidcEnvPresent();
}

export function liveRpStubMode(): boolean {
  return (process.env.SPECTRA_OIDC_LIVE_RP_STUB || '').trim() === '1';
}

/** CI-only: treat authorization code as a mock id_token after live start. */
export function liveCodeFixtureMode(): boolean {
  return (process.env.SPECTRA_OIDC_LIVE_CODE_FIXTURE || '').trim() === '1';
}

export async function openidClientAvailable(): Promise<boolean> {
  try {
    await import('openid-client');
    return true;
  } catch {
    return false;
  }
}

/** Config honesty: liveRp true only when opt-in + env + (stub or library). */
export async function resolveLiveRpFlag(): Promise<boolean> {
  if (!liveRpConfigured()) return false;
  if (liveRpStubMode()) return true;
  return openidClientAvailable();
}

function redirectUri(): string {
  return process.env.OIDC_REDIRECT_URI || 'http://127.0.0.1:3000/login/sso/callback';
}

function rememberPending(domain: string): { state: string; nonce: string } {
  const state = randomBytes(16).toString('hex');
  const nonce = randomBytes(16).toString('hex');
  pendingByState.set(state, {
    nonce,
    domain: domain.toLowerCase(),
    expiresAt: Date.now() + 10 * 60_000,
  });
  return { state, nonce };
}

export function peekLivePendingState(state: string): PendingLive | null {
  const row = pendingByState.get(state);
  if (!row) return null;
  if (row.expiresAt <= Date.now()) {
    pendingByState.delete(state);
    return null;
  }
  return row;
}

export function consumeLivePendingState(state: string): PendingLive | null {
  const row = peekLivePendingState(state);
  if (!row) return null;
  pendingByState.delete(state);
  return row;
}

export function resetLiveOidcRp(): void {
  pendingByState.clear();
}

/** Build authorize URL for a real (or stub) OIDC authorization endpoint. */
export async function beginLiveAuthorize(domain: string): Promise<LiveAuthorizeStart> {
  if (!liveRpConfigured()) {
    throw new Error('live_rp_not_configured');
  }
  const issuer = String(process.env.OIDC_ISSUER);
  const clientId = String(process.env.OIDC_CLIENT_ID);
  const { state, nonce } = rememberPending(domain);
  const redirect = redirectUri();

  if (liveRpStubMode()) {
    const authorizeUrl =
      `${issuer.replace(/\/$/, '')}/authorize?` +
      new URLSearchParams({
        response_type: 'code',
        client_id: clientId,
        redirect_uri: redirect,
        scope: 'openid email',
        state,
        nonce,
        domain: domain.toLowerCase(),
      }).toString();
    return { state, nonce, authorizeUrl, redirectUri: redirect, live: true, stub: true };
  }

  const oidc = await import('openid-client');
  const config = await oidc.discovery(new URL(issuer), clientId, {
    client_secret: process.env.OIDC_CLIENT_SECRET,
    redirect_uris: [redirect],
    response_types: ['code'],
  });
  const authorizeUrl = oidc.buildAuthorizationUrl(config, {
    redirect_uri: redirect,
    scope: 'openid email',
    state,
    nonce,
  }).href;

  return { state, nonce, authorizeUrl, redirectUri: redirect, live: true, stub: false };
}

/**
 * Exchange authorization code after a live start.
 * Stub-only authorize URLs cannot exchange (honest refuse).
 * Fixture mode accepts a mock id_token as `code` for CI callback wiring.
 */
export async function exchangeLiveAuthorizationCode(input: {
  code: string;
  state: string;
}): Promise<LiveExchangeResult> {
  const peeked = peekLivePendingState(input.state);
  if (!peeked) {
    throw new Error('live_state_unknown');
  }

  // Stub authorize URLs have no token endpoint — refuse before consuming state.
  if (liveRpStubMode() && !liveCodeFixtureMode()) {
    throw new Error('live_stub_no_exchange');
  }

  const pending = consumeLivePendingState(input.state);
  if (!pending) {
    throw new Error('live_state_unknown');
  }

  if (liveCodeFixtureMode()) {
    const { parseMockIdToken } = await import('./mockOidc');
    const claims = parseMockIdToken(input.code.trim());
    if (claims.nonce !== pending.nonce) {
      throw new Error('live_fixture_nonce_mismatch');
    }
    return { claims, mode: 'live-fixture' };
  }

  if (!liveRpConfigured()) {
    throw new Error('live_rp_not_configured');
  }

  const issuer = String(process.env.OIDC_ISSUER);
  const clientId = String(process.env.OIDC_CLIENT_ID);
  const redirect = redirectUri();
  const oidc = await import('openid-client');
  const config = await oidc.discovery(new URL(issuer), clientId, {
    client_secret: process.env.OIDC_CLIENT_SECRET,
    redirect_uris: [redirect],
    response_types: ['code'],
  });

  const callbackUrl = new URL(redirect);
  callbackUrl.searchParams.set('code', input.code.trim());
  callbackUrl.searchParams.set('state', input.state);

  const tokens = await oidc.authorizationCodeGrant(config, callbackUrl, {
    expectedState: input.state,
    expectedNonce: pending.nonce,
  });
  const raw = tokens.claims();
  if (!raw) {
    throw new Error('live_claims_missing');
  }
  const email =
    typeof raw.email === 'string'
      ? raw.email
      : typeof raw.preferred_username === 'string'
        ? raw.preferred_username
        : '';
  if (!email || !email.includes('@')) {
    throw new Error('live_claims_missing_email');
  }
  const claims: MockIdTokenClaims = {
    sub: String(raw.sub ?? email),
    email: email.toLowerCase(),
    nonce: pending.nonce,
    iss: String(raw.iss ?? issuer),
    aud: String(Array.isArray(raw.aud) ? raw.aud[0] : raw.aud ?? clientId),
    exp: typeof raw.exp === 'number' ? raw.exp : Math.floor(Date.now() / 1000) + 300,
  };
  return { claims, mode: 'live' };
}
