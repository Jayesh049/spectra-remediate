/**
 * OIDC callback (Phase 7 mock path): nonce replay refuse, domain→tenant resolve, session+sid JWT.
 */
import { withAdmin, withTenant, withoutTenant } from '../../db/client';
import { isRole, type Role } from '../../plugins/roles';
import { createSession } from '../enterprise/store';
import { writeAudit } from '../audit';
import {
  exchangeMockCode,
  parseMockIdToken,
  peekPendingState,
  type MockIdTokenClaims,
} from './mockOidc';
import { rememberNonce } from './replayCache';

export class SsoCallbackError extends Error {
  constructor(
    message: string,
    readonly statusCode: number,
    readonly code: string,
  ) {
    super(message);
    this.name = 'SsoCallbackError';
  }
}

export type SsoCallbackResult = {
  id: string;
  tenantId: string;
  email: string;
  name: string;
  role: Role;
  sid: string;
  /** mock | live | live-fixture — never implies partnerExitClaim / Built. */
  authMode: 'mock-oidc' | 'live-oidc' | 'live-oidc-fixture';
};

function emailDomain(email: string): string {
  const at = email.lastIndexOf('@');
  if (at < 0) throw new SsoCallbackError('Invalid email in id_token', 400, 'invalid_email');
  return email.slice(at + 1).toLowerCase();
}

/** Resolve tenant from a verified domain matching the email's domain (admin — pre-tenant). */
export async function resolveTenantByEmailDomain(email: string): Promise<{
  tenantId: string;
  domain: string;
  enforceSso: boolean;
}> {
  const domain = emailDomain(email);
  const row = await withAdmin(async (client) => {
    const res = await client.query<{ tenant_id: string; domain: string; enforce_sso: boolean }>(
      `SELECT tenant_id, domain, enforce_sso
         FROM spectra.verified_domains
        WHERE lower(domain) = lower($1)
          AND verified_at IS NOT NULL
        ORDER BY created_at NULLS LAST
        LIMIT 1`,
      [domain],
    );
    return res.rows[0] ?? null;
  });
  if (!row) {
    throw new SsoCallbackError('No verified SSO domain for this email', 403, 'domain_not_verified');
  }
  return { tenantId: row.tenant_id, domain: row.domain, enforceSso: row.enforce_sso };
}

/** True when password login must be refused for this email/tenant. */
export async function passwordLoginBlockedBySso(
  tenantId: string,
  email: string,
): Promise<boolean> {
  const domain = emailDomain(email);
  const row = await withAdmin(async (client) => {
    const res = await client.query<{ id: string }>(
      `SELECT id FROM spectra.verified_domains
        WHERE tenant_id = $1
          AND lower(domain) = lower($2)
          AND verified_at IS NOT NULL
          AND enforce_sso = true
        LIMIT 1`,
      [tenantId, domain],
    );
    return res.rows[0] ?? null;
  });
  return Boolean(row);
}

function resolveMockClaims(input: {
  idToken?: string;
  code?: string;
}): MockIdTokenClaims {
  if (input.idToken?.trim()) return parseMockIdToken(input.idToken.trim());
  if (input.code?.trim()) return exchangeMockCode(input.code.trim());
  throw new SsoCallbackError('idToken or code required', 400, 'missing_token');
}

/**
 * Complete OIDC callback (mock or live RP): verify nonce (replay refuse), resolve tenant, create session.
 * Live code exchange requires a prior live start (`peekLivePendingState`); never sets Built.
 */
export async function completeOidcCallback(input: {
  idToken?: string;
  code?: string;
  state?: string;
  nonce?: string;
}): Promise<SsoCallbackResult> {
  let claims: MockIdTokenClaims;
  let authMode: SsoCallbackResult['authMode'] = 'mock-oidc';

  const state = (input.state ?? '').trim();
  const code = (input.code ?? '').trim();
  const { peekLivePendingState, exchangeLiveAuthorizationCode } = await import('./liveOidcRp');

  try {
    if (code && state && peekLivePendingState(state)) {
      try {
        const live = await exchangeLiveAuthorizationCode({ code, state });
        claims = live.claims;
        authMode = live.mode === 'live-fixture' ? 'live-oidc-fixture' : 'live-oidc';
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg === 'live_stub_no_exchange') {
          throw new SsoCallbackError(
            'Live RP stub cannot exchange codes — use a real IdP or SPECTRA_OIDC_LIVE_CODE_FIXTURE=1',
            501,
            'live_stub_no_exchange',
          );
        }
        if (msg === 'live_state_unknown') {
          throw new SsoCallbackError('Unknown or expired live SSO state', 401, 'live_state_unknown');
        }
        if (msg === 'live_fixture_nonce_mismatch') {
          throw new SsoCallbackError('Live fixture nonce mismatch', 401, 'nonce_mismatch');
        }
        throw new SsoCallbackError(msg, 401, 'live_exchange_failed');
      }
    } else {
      claims = resolveMockClaims(input);
    }
  } catch (err) {
    if (err instanceof SsoCallbackError) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    throw new SsoCallbackError(msg, 401, 'invalid_assertion');
  }

  const requestNonce = (input.nonce ?? '').trim();
  if (requestNonce && requestNonce !== claims.nonce) {
    throw new SsoCallbackError('Nonce mismatch', 401, 'nonce_mismatch');
  }
  const nonce = claims.nonce;

  if (state && authMode === 'mock-oidc') {
    const pending = peekPendingState(state);
    if (pending && pending.nonce !== nonce) {
      throw new SsoCallbackError('State/nonce mismatch', 401, 'state_mismatch');
    }
  }

  const resolved = await resolveTenantByEmailDomain(claims.email);

  const expiresAtIso = new Date(claims.exp * 1000).toISOString();
  // Replay cache is TEN-09-safe (resolved_tenant, no tenant_id / no RLS).
  const fresh = await withoutTenant(null, async () =>
    rememberNonce(resolved.tenantId, nonce, expiresAtIso),
  );
  if (!fresh) {
    throw new SsoCallbackError('SSO assertion replay refused', 409, 'sso_replay');
  }

  const user = await withoutTenant(null, async () => {
    const { q1 } = await import('../../db/client');
    return q1<{ id: string; tenant_id: string; email: string; name: string; role: string }>(
      'SELECT id, tenant_id, email, name, role FROM lookup_login($1, $2)',
      [claims.email, null],
    );
  });

  if (!user || user.tenant_id !== resolved.tenantId || !isRole(user.role)) {
    throw new SsoCallbackError('No user for SSO email in resolved tenant', 403, 'user_not_found');
  }

  const session = await withTenant(user.tenant_id, user.id, async () =>
    createSession({ tenantId: user.tenant_id, userId: user.id, ttlHours: 12 }),
  );

  await withTenant(user.tenant_id, user.id, async () => {
    await writeAudit({
      tenantId: user.tenant_id,
      actorUserId: user.id,
      action: 'auth.sso_login',
      resourceType: 'user',
      resourceId: user.id,
      metadata: { sid: session.sid, domain: resolved.domain, sub: claims.sub, authMode },
    });
  });

  return {
    id: user.id,
    tenantId: user.tenant_id,
    email: user.email,
    name: user.name,
    role: user.role,
    sid: session.sid,
    authMode,
  };
}
