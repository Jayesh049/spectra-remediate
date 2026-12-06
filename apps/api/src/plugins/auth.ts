/**
 * Signing in, and the two kinds of credential the API accepts (Phase 0, WP-0.6).
 *
 * People sign in with an email and a password and carry a short-lived JWT. Machines carry an API
 * token that belongs to one tenant. Either way the tenant comes from the credential, never from the
 * request body, and the per-request transaction is opened from it.
 */
import crypto from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import bcrypt from 'bcryptjs';
import { nanoid } from 'nanoid';
import { exec, q, q1, withAdmin, withTenant, withoutTenant } from '../db/client';
import { writeAudit } from '../services/audit';
import { capabilitiesOf, isRole, type Role } from './roles';

export type AuthUser = {
  id: string;
  tenantId: string;
  email: string;
  name: string;
  role: Role;
  /** Present when the caller used an API token rather than signing in. */
  tokenId?: string;
  /** Session id bound into the JWT (Phase 7); required for password/SSO login so SCIM revoke works. */
  sid?: string;
};

declare module '@fastify/jwt' {
  interface FastifyJWT {
    payload: AuthUser;
    user: AuthUser;
  }
}

const TOKEN_PREFIX = 'aise_';

function hashToken(secret: string): string {
  return crypto.createHash('sha256').update(secret).digest('hex');
}

/** Resolve an API token to a caller, or null when it is unknown, revoked or expired. */
async function userFromApiToken(secret: string): Promise<AuthUser | null> {
  const row = await withoutTenant(null, async () =>
    q1<{ id: string; tenant_id: string; name: string; role: string; expires_at: string | null }>(
      'SELECT id, tenant_id, name, role, expires_at FROM lookup_api_token($1)',
      [hashToken(secret)]
    )
  );
  if (!row) return null;
  if (row.expires_at && new Date(row.expires_at).getTime() <= Date.now()) return null;
  if (!isRole(row.role)) return null;

  // A token whose tenant was deleted has gone with it, so it never reaches this line. Recording
  // that the token was used happens inside that tenant scope.
  await withTenant(row.tenant_id, null, async () => {
    await exec('UPDATE api_tokens SET last_used_at = $1 WHERE id = $2', [new Date().toISOString(), row.id]);
  });

  return {
    id: `token:${row.id}`,
    tenantId: row.tenant_id,
    email: '',
    name: row.name,
    role: row.role,
    tokenId: row.id,
  };
}

function slugifyOrg(name: string): string {
  return name
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

export async function registerAuth(app: FastifyInstance) {
  app.post('/auth/login', { config: { noTenantScope: true } }, async (req, reply) => {
    const body = req.body as { email?: string; password?: string; tenantSlug?: string };
    if (!body.email || !body.password) {
      return reply.code(400).send({ error: 'email and password required' });
    }
    const email = body.email.trim().toLowerCase();

    const user = await withoutTenant(null, async () =>
      q1<{ id: string; tenant_id: string; email: string; password_hash: string | null; name: string; role: string }>(
        'SELECT id, tenant_id, email, password_hash, name, role FROM lookup_login($1, $2)',
        [email, body.tenantSlug ?? null]
      )
    );

    if (!user?.password_hash || !bcrypt.compareSync(body.password, user.password_hash) || !isRole(user.role)) {
      return reply.code(401).send({ error: 'Invalid credentials' });
    }

    // Phase 7: verified domain with enforce_sso blocks local password login.
    {
      const { passwordLoginBlockedBySso } = await import('../services/sso/oidcCallback');
      if (await passwordLoginBlockedBySso(user.tenant_id, email)) {
        return reply.code(403).send({ error: 'SSO required for this domain', code: 'sso_required' });
      }
    }

    const session = await withTenant(user.tenant_id, user.id, async () => {
      const { createSession } = await import('../services/enterprise/store');
      return createSession({ tenantId: user.tenant_id, userId: user.id, ttlHours: 12 });
    });

    const payload: AuthUser = {
      id: user.id,
      tenantId: user.tenant_id,
      email: user.email,
      name: user.name,
      role: user.role,
      sid: session.sid,
    };
    const token = app.jwt.sign(payload, { expiresIn: '12h' });

    await withTenant(user.tenant_id, user.id, async () => {
      await writeAudit({
        tenantId: user.tenant_id,
        actorUserId: user.id,
        action: 'auth.login',
        resourceType: 'user',
        resourceId: user.id,
        metadata: { sid: session.sid },
      });
    });

    return { token, user: payload, authMode: process.env.AUTH_MODE || 'local' };
  });

  /** Public self-serve signup: creates a tenant + owner, then returns a JWT (same shape as login). */
  app.post('/auth/signup', { config: { noTenantScope: true } }, async (req, reply) => {
    const body = req.body as {
      organization?: string;
      name?: string;
      email?: string;
      password?: string;
      slug?: string;
    };
    const organization = (body.organization ?? '').trim();
    const ownerName = (body.name ?? '').trim();
    const email = (body.email ?? '').trim().toLowerCase();
    const password = body.password ?? '';
    const slug = ((body.slug ?? '').trim() || slugifyOrg(organization)).toLowerCase();

    if (!organization || !ownerName || !email || !password) {
      return reply.code(400).send({ error: 'organization, name, email and password are required' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return reply.code(400).send({ error: 'Enter a valid email address' });
    }
    if (password.length < 8) {
      return reply.code(400).send({ error: 'Password must be at least 8 characters' });
    }
    if (!/^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$/.test(slug)) {
      return reply.code(400).send({ error: 'Organization slug must be lowercase letters, numbers, and hyphens' });
    }

    // RLS hides tenant/user rows without a tenant scope — check uniqueness as admin.
    const taken = await withAdmin(async (client) => {
      const bySlug = await client.query('SELECT id FROM spectra.tenants WHERE slug = $1', [slug]);
      if (bySlug.rowCount) return 'slug' as const;
      const byEmail = await client.query(
        'SELECT id FROM spectra.users WHERE lower(email) = lower($1) LIMIT 1',
        [email]
      );
      if (byEmail.rowCount) return 'email' as const;
      return null;
    });
    if (taken === 'slug') {
      return reply.code(409).send({ error: 'That organization slug is already taken — pick another name' });
    }
    if (taken === 'email') {
      return reply.code(409).send({ error: 'An account with this email already exists — sign in instead' });
    }

    let created: { tenantId: string; userId: string };
    try {
      created = await registerTenant({
        name: organization,
        slug,
        ownerEmail: email,
        ownerPassword: password,
        ownerName,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/unique|duplicate/i.test(msg)) {
        return reply.code(409).send({ error: 'That organization or email is already registered' });
      }
      throw err;
    }

    const session = await withTenant(created.tenantId, created.userId, async () => {
      const { createSession } = await import('../services/enterprise/store');
      return createSession({ tenantId: created.tenantId, userId: created.userId, ttlHours: 12 });
    });

    const payload: AuthUser = {
      id: created.userId,
      tenantId: created.tenantId,
      email,
      name: ownerName,
      role: 'owner',
      sid: session.sid,
    };
    const token = app.jwt.sign(payload, { expiresIn: '12h' });

    await withTenant(created.tenantId, created.userId, async () => {
      await writeAudit({
        tenantId: created.tenantId,
        actorUserId: created.userId,
        action: 'auth.signup',
        resourceType: 'tenant',
        resourceId: created.tenantId,
        metadata: { slug, email, sid: session.sid },
      });
    });

    return reply.code(201).send({ token, user: payload, authMode: process.env.AUTH_MODE || 'local' });
  });

  /**
   * SSO readiness honesty: OIDC_* env ≠ live RP.
   * Live RP requires SPECTRA_OIDC_LIVE_RP=1 (+ optional STUB for CI). Env alone never flips Built.
   */
  app.get('/auth/sso/config', { config: { noTenantScope: true } }, async () => {
    const {
      oidcEnvPresent,
      liveRpConfigured,
      resolveLiveRpFlag,
      liveRpStubMode,
    } = await import('../services/sso/liveOidcRp');
    const envPresent = oidcEnvPresent();
    const liveRp = await resolveLiveRpFlag();
    const mockOidc = !liveRp;
    return {
      mode: process.env.AUTH_MODE || 'local',
      /** Legacy: true when OIDC_* env is present — does **not** mean live RP. Prefer oidcEnvPresent + liveRp. */
      oidcReady: envPresent,
      oidcEnvPresent: envPresent,
      liveRpConfigured: liveRpConfigured(),
      liveRp,
      liveRpStub: liveRp && liveRpStubMode(),
      mockOidc,      samlReady: false,
      oidc: envPresent
        ? {
            issuer: process.env.OIDC_ISSUER,
            clientId: process.env.OIDC_CLIENT_ID,
            redirectUri: process.env.OIDC_REDIRECT_URI,
          }
        : null,
      startPath: '/auth/sso/start',
      note: liveRp
        ? liveRpStubMode()
          ? 'Live RP stub URL builder on (SPECTRA_OIDC_LIVE_RP_STUB=1) — eng stub only, not a production soak.'
          : 'Live OIDC RP authorize path enabled (SPECTRA_OIDC_LIVE_RP=1). Phase 7 Built via scorecard.'
        : envPresent
          ? 'OIDC_* env present, but live RP off until SPECTRA_OIDC_LIVE_RP=1 — still mock / out of eng.'
          : 'Mock OIDC: Sign in with SSO on /login (POST /auth/sso/mock-complete) or start+callback. Set OIDC_* + SPECTRA_OIDC_LIVE_RP=1 for live RP.',
    };
  });

  /** Begin mock or live SSO: returns authorize URL with state+nonce. */
  app.get('/auth/sso/start', { config: { noTenantScope: true } }, async (req, reply) => {
    const domain = String((req.query as { domain?: string }).domain ?? '')
      .trim()
      .toLowerCase();
    if (!domain) return reply.code(400).send({ error: 'domain query required' });

    const { resolveLiveRpFlag, beginLiveAuthorize } = await import('../services/sso/liveOidcRp');
    if (await resolveLiveRpFlag()) {
      try {
        const started = await beginLiveAuthorize(domain);
        return {
          domain,
          state: started.state,
          nonce: started.nonce,
          authorizeUrl: started.authorizeUrl,
          redirectUri: started.redirectUri,
          mock: false,
          live: true,
          stub: started.stub,          hint: started.stub
            ? 'Live RP stub authorize URL (no IdP discovery). Eng stub only.'
            : 'Complete login at the IdP, then POST /auth/sso/callback with code/idToken + state + nonce.',
        };
      } catch (err) {
        return reply.code(503).send({
          error: err instanceof Error ? err.message : 'live_rp_failed',
          code: 'live_rp_unreachable',        });
      }
    }

    const { beginMockAuthorize } = await import('../services/sso/mockOidc');
    const started = beginMockAuthorize(domain);
    return {
      domain,
      state: started.state,
      nonce: started.nonce,
      authorizeUrl: started.authorizeUrl,
      redirectUri: started.redirectUri,
      mock: true,
      live: false,      hint: 'For local tests: issue a mock id_token (services/sso/mockOidc) then POST /auth/sso/callback with { idToken, state, nonce }.',
    };
  });

  /**
   * Console mock IdP one-shot: start + mint id_token + callback.
   * Only when live RP is off — never invents partner soak / Built.
   */
  app.post('/auth/sso/mock-complete', { config: { noTenantScope: true } }, async (req, reply) => {
    const { resolveLiveRpFlag } = await import('../services/sso/liveOidcRp');
    if (await resolveLiveRpFlag()) {
      return reply.code(409).send({
        error: 'Live RP is enabled — use /auth/sso/start and the IdP, not mock-complete',
        code: 'live_rp_required',      });
    }
    const body = (req.body ?? {}) as { email?: string };
    const email = String(body.email ?? '')
      .trim()
      .toLowerCase();
    if (!email || !email.includes('@')) {
      return reply.code(400).send({ error: 'email required', code: 'invalid_email' });
    }
    const domain = email.split('@')[1];
    const { beginMockAuthorize, issueMockIdToken } = await import('../services/sso/mockOidc');
    const { completeOidcCallback, SsoCallbackError } = await import('../services/sso/oidcCallback');
    try {
      const started = beginMockAuthorize(domain);
      const idToken = issueMockIdToken({ email, nonce: started.nonce });
      const user = await completeOidcCallback({
        idToken,
        state: started.state,
        nonce: started.nonce,
      });
      const payload: AuthUser = {
        id: user.id,
        tenantId: user.tenantId,
        email: user.email,
        name: user.name,
        role: user.role,
        sid: user.sid,
      };
      const token = app.jwt.sign(payload, { expiresIn: '12h' });
      return {
        token,
        user: payload,
        authMode: 'mock-oidc',
        mock: true,      };
    } catch (err) {
      if (err instanceof SsoCallbackError) {
        return reply.code(err.statusCode).send({ error: err.message, code: err.code });
      }
      throw err;
    }
  });

  /** Mock OIDC callback: nonce replay refuse via sso_replay_cache; JWT embeds sid. */
  app.post('/auth/sso/callback', { config: { noTenantScope: true } }, async (req, reply) => {
    const body = (req.body ?? {}) as {
      idToken?: string;
      code?: string;
      state?: string;
      nonce?: string;
    };
    const { completeOidcCallback, SsoCallbackError } = await import('../services/sso/oidcCallback');
    try {
      const user = await completeOidcCallback(body);
      const payload: AuthUser = {
        id: user.id,
        tenantId: user.tenantId,
        email: user.email,
        name: user.name,
        role: user.role,
        sid: user.sid,
      };
      const token = app.jwt.sign(payload, { expiresIn: '12h' });
      return {
        token,
        user: payload,
        authMode: user.authMode,      };
    } catch (err) {
      if (err instanceof SsoCallbackError) {
        return reply.code(err.statusCode).send({ error: err.message, code: err.code });
      }
      throw err;
    }
  });

  /** Step-up password check for block-tier SEAL — stamps sessions.reauth_at on the bound sid. */
  app.post('/auth/reauth', { preHandler: [app.authenticate] }, async (req, reply) => {
    const body = (req.body ?? {}) as { password?: string };
    if (!body.password) return reply.code(400).send({ error: 'password required' });
    if (!req.user.sid || req.user.tokenId) {
      return reply.code(400).send({ error: 'Session step-up requires a password login JWT with sid' });
    }
    const row = await q1<{ password_hash: string | null }>(
      `SELECT password_hash FROM users WHERE tenant_id = $1 AND id = $2`,
      [req.user.tenantId, req.user.id],
    );
    if (!row?.password_hash || !bcrypt.compareSync(body.password, row.password_hash)) {
      return reply.code(401).send({ error: 'Invalid password' });
    }
    const { recordSessionReauth } = await import('../services/enterprise/sessionPolicy');
    const reauthAt = await recordSessionReauth(req.user.tenantId, req.user.sid);
    return { ok: true, reauthAt };
  });

  app.get('/auth/me', { preHandler: [app.authenticate] }, async (req) => {
    const tenant = await q1<{ id: string; name: string; slug: string }>(
      'SELECT id, name, slug FROM tenants WHERE id = $1',
      [req.user.tenantId]
    );
    return {
      user: req.user,
      capabilities: capabilitiesOf(req.user.role),
      tenant: tenant ?? { id: req.user.tenantId, name: 'Tenant', slug: '' },
      sso: {
        mode: process.env.AUTH_MODE || 'local',
        oidcConfigured: Boolean(process.env.OIDC_ISSUER),
      },
    };
  });

  // API tokens. The secret is shown once, on creation; only its hash is stored.
  app.post(
    '/auth/tokens',
    { preHandler: [app.authenticate, app.authorize('token.manage')] },
    async (req, reply) => {
      const body = (req.body ?? {}) as { name?: string; role?: string; expiresAt?: string };
      const name = (body.name ?? '').trim();
      if (!name) return reply.code(400).send({ error: 'name required' });
      const role = body.role ?? 'viewer';
      if (!isRole(role)) return reply.code(400).send({ error: 'unknown role' });
      if (role === 'owner') return reply.code(400).send({ error: 'tokens cannot hold the owner role' });

      const secret = `${TOKEN_PREFIX}${crypto.randomBytes(24).toString('hex')}`;
      const id = nanoid();
      const now = new Date().toISOString();
      await exec(
        `INSERT INTO api_tokens (id, tenant_id, name, token_hash, prefix, role, created_by, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [
          id,
          req.user.tenantId,
          name,
          hashToken(secret),
          secret.slice(0, 12),
          role,
          req.user.id,
          now,
          body.expiresAt ?? null,
        ]
      );
      await writeAudit({
        actorUserId: req.user.id,
        action: 'token.created',
        resourceType: 'api_token',
        resourceId: id,
        metadata: { name, role },
      });
      return reply.code(201).send({ id, name, role, token: secret, createdAt: now, expiresAt: body.expiresAt ?? null });
    }
  );

  app.get('/auth/tokens', { preHandler: [app.authenticate, app.authorize('token.manage')] }, async (req) => {
    const rows = await q<{
      id: string;
      name: string;
      prefix: string;
      role: string;
      created_at: string;
      expires_at: string | null;
      last_used_at: string | null;
      revoked_at: string | null;
    }>(
      `SELECT id, name, prefix, role, created_at, expires_at, last_used_at, revoked_at
         FROM api_tokens WHERE tenant_id = $1 ORDER BY created_at DESC`,
      [req.user.tenantId]
    );
    return {
      tokens: rows.map((r) => ({
        id: r.id,
        name: r.name,
        prefix: r.prefix,
        role: r.role,
        createdAt: r.created_at,
        expiresAt: r.expires_at,
        lastUsedAt: r.last_used_at,
        revokedAt: r.revoked_at,
      })),
    };
  });

  app.delete(
    '/auth/tokens/:id',
    { preHandler: [app.authenticate, app.authorize('token.manage')] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const changed = await exec('UPDATE api_tokens SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL', [
        new Date().toISOString(),
        id,
      ]);
      if (!changed) return reply.code(404).send({ error: 'Not found' });
      await writeAudit({
        actorUserId: req.user.id,
        action: 'token.revoked',
        resourceType: 'api_token',
        resourceId: id,
      });
      return { ok: true };
    }
  );
}

export function decorateAuth(app: FastifyInstance) {
  app.decorate('authenticate', async (req: FastifyRequest, reply: FastifyReply) => {
    const header = req.headers.authorization ?? '';
    const bearer = header.startsWith('Bearer ') ? header.slice(7).trim() : '';

    if (bearer.startsWith(TOKEN_PREFIX)) {
      const user = await userFromApiToken(bearer);
      if (!user) return reply.code(401).send({ error: 'Unauthorized' });
      (req as { user: AuthUser }).user = user;
      return refuseIfRegionMismatch(user.tenantId, reply);
    }

    try {
      await req.jwtVerify();
    } catch {
      return reply.code(401).send({ error: 'Unauthorized' });
    }

    // Phase 7: JWTs must bind an active session (T-P7-SCIM-04). API tokens skip above.
    // Sid-less JWTs are refused unless SPECTRA_ALLOW_LEGACY_JWT=1 (migration escape hatch).
    const user = (req as { user: AuthUser }).user;
    const allowLegacyJwt =
      process.env.SPECTRA_ALLOW_LEGACY_JWT === '1' ||
      process.env.SPECTRA_ALLOW_LEGACY_JWT === 'true';
    if (!user?.sid) {
      if (!allowLegacyJwt) {
        return reply.code(401).send({ error: 'Unauthorized', code: 'session_required' });
      }
      return refuseIfRegionMismatch(user.tenantId, reply);
    }
    const active = await withoutTenant(null, async () =>
      q1<{ id: string }>('SELECT id FROM lookup_active_session($1)', [user.sid]),
    );
    if (!active) {
      return reply.code(401).send({ error: 'Unauthorized' });
    }
    const { isSessionPolicyValid, touchSessionActivity } = await import('../services/enterprise/sessionPolicy');
    const policyOk = await withTenant(user.tenantId, null, () => isSessionPolicyValid(user.tenantId, user.sid!));
    if (!policyOk) {
      return reply.code(401).send({ error: 'Unauthorized' });
    }
    await withoutTenant(null, async () => {
      await touchSessionActivity(user.sid!);
    });
    return refuseIfRegionMismatch(user.tenantId, reply);
  });
}

/** T-P7-RES-01: refuse when SPECTRA_DEPLOY_REGION ≠ tenants.region (421). */
async function refuseIfRegionMismatch(tenantId: string, reply: FastifyReply): Promise<void | FastifyReply> {
  const { assessResidency, deployRegionFromEnv } = await import('../services/enterprise/residency');
  const deploy = deployRegionFromEnv();
  if (!deploy) return;
  // tenants is RLS-scoped — read region inside the tenant transaction.
  const row = await withTenant(tenantId, null, async () =>
    q1<{ region: string | null }>('SELECT region FROM tenants WHERE id = $1', [tenantId]),
  );
  const decision = assessResidency({ deployRegion: deploy, tenantRegion: row?.region });
  if (!decision.ok) {
    return reply.code(421).send({
      error: 'Tenant region does not match this deployment',
      code: 'region_mismatch',
      deploy: decision.deploy,
      tenant: decision.tenant,
    });
  }
}

declare module 'fastify' {
  interface FastifyInstance {
    authenticate: (req: FastifyRequest, reply: FastifyReply) => Promise<void>;
  }
}

/** Create a tenant and its first owner. Crosses tenants by definition, so it runs as the owning role. */
export async function registerTenant(opts: {
  name: string;
  slug: string;
  ownerEmail: string;
  ownerPassword: string;
  ownerName: string;
}): Promise<{ tenantId: string; userId: string }> {
  const now = new Date().toISOString();
  const tenantId = nanoid();
  const userId = nanoid();
  const hash = bcrypt.hashSync(opts.ownerPassword, 10);

  await withAdmin(async (client) => {
    await client.query('INSERT INTO spectra.tenants (id, name, slug, created_at) VALUES ($1, $2, $3, $4)', [
      tenantId,
      opts.name,
      opts.slug,
      now,
    ]);
    await client.query(
      `INSERT INTO spectra.users (id, tenant_id, email, password_hash, name, role, created_at)
       VALUES ($1, $2, $3, $4, $5, 'owner', $6)`,
      [userId, tenantId, opts.ownerEmail, hash, opts.ownerName, now]
    );
  });

  return { tenantId, userId };
}
