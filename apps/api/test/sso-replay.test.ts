/**
 * Phase 7 mock OIDC + sso_replay_cache (T-P7-SSO-*).
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, exec } from '../src/db/pg';
import { beginMockAuthorize, issueMockIdToken, resetMockOidc } from '../src/services/sso/mockOidc';
import { resetLiveOidcRp } from '../src/services/sso/liveOidcRp';

describe('T-P7-SSO mock OIDC replay', () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;
  let domain = '';

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('sso');
    domain = tenant.email.split('@')[1];
    assert.ok(domain);

    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const now = new Date().toISOString();
      await exec(
        `INSERT INTO verified_domains (id, tenant_id, domain, verified_at, enforce_sso, txt_token, created_at)
         VALUES ($1,$2,$3,$4,false,'txt',$4)
         ON CONFLICT (tenant_id, domain) DO UPDATE SET verified_at = EXCLUDED.verified_at`,
        [`vd-${tenant.tenantId.slice(0, 8)}`, tenant.tenantId, domain, now],
      );
    });

    app = await buildApp({ logger: false });
    await app.ready();
    resetMockOidc();
  });

  after(async () => {
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P7-SSO-01 first callback succeeds with sid', async () => {
    resetMockOidc();
    const started = beginMockAuthorize(domain);
    const idToken = issueMockIdToken({ email: tenant.email, nonce: started.nonce });
    const res = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken, state: started.state, nonce: started.nonce },
    });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json() as { token: string; user: { sid?: string } };
    assert.ok(body.token);
    assert.ok(body.user.sid);

    const me = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${body.token}` },
    });
    assert.equal(me.statusCode, 200, me.body);
  });

  test('T-P7-SSO-02 same nonce replay → 409', async () => {
    resetMockOidc();
    const started = beginMockAuthorize(domain);
    const idToken = issueMockIdToken({ email: tenant.email, nonce: started.nonce });
    const first = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken, state: started.state, nonce: started.nonce },
    });
    assert.equal(first.statusCode, 200, first.body);
    assert.ok((first.json() as { user: { sid?: string } }).user.sid);

    const second = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken, state: started.state, nonce: started.nonce },
    });
    assert.ok([401, 409].includes(second.statusCode), second.body);
    const err = second.json() as { code?: string };
    assert.equal(err.code, 'sso_replay');
  });

  test('T-P7-SSO-00 GET /auth/sso/start returns authorize URL with state+nonce', async () => {
    const res = await app.inject({
      method: 'GET',
      url: `/auth/sso/start?domain=${encodeURIComponent(domain)}`,
    });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json() as { state: string; nonce: string; authorizeUrl: string };
    assert.ok(body.state && body.nonce);
    assert.ok(body.authorizeUrl.includes(body.state));
  });

  test('T-P7-SSO-16 mock-complete returns JWT with sid (console one-shot)', async () => {
    resetMockOidc();
    const res = await app.inject({
      method: 'POST',
      url: '/auth/sso/mock-complete',
      payload: { email: tenant.email },
    });
    assert.equal(res.statusCode, 200, res.body);
    const body = res.json() as {
      token: string;
      user: { sid?: string; email?: string };
      mock?: boolean;
      };
    assert.ok(body.token);
    assert.ok(body.user.sid);
    assert.equal(body.user.email, tenant.email);
    assert.equal(body.mock, true);
  });

  test('T-P7-SSO-04 wrong audience id_token refused', async () => {
    resetMockOidc();
    const started = beginMockAuthorize(domain);
    const bad = issueMockIdToken({
      email: tenant.email,
      nonce: started.nonce,
      aud: 'evil-client',
    });
    const res = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken: bad, state: started.state, nonce: started.nonce },
    });
    assert.equal(res.statusCode, 401, res.body);
    assert.equal((res.json() as { code?: string }).code, 'invalid_assertion');
  });

  test('T-P7-SSO-05 wrong issuer id_token refused', async () => {
    resetMockOidc();
    const started = beginMockAuthorize(domain);
    const bad = issueMockIdToken({
      email: tenant.email,
      nonce: started.nonce,
      iss: 'https://evil-issuer.example',
    });
    const res = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken: bad, state: started.state, nonce: started.nonce },
    });
    assert.equal(res.statusCode, 401, res.body);
    assert.equal((res.json() as { code?: string }).code, 'invalid_assertion');
  });

  test('T-P7-SSO-06 expired id_token refused', async () => {
    resetMockOidc();
    const started = beginMockAuthorize(domain);
    const bad = issueMockIdToken({
      email: tenant.email,
      nonce: started.nonce,
      ttlSec: -60,
    });
    const res = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken: bad, state: started.state, nonce: started.nonce },
    });
    assert.equal(res.statusCode, 401, res.body);
    assert.equal((res.json() as { code?: string }).code, 'invalid_assertion');
  });

  test('T-P7-SSO-07 nonce mismatch refused', async () => {
    resetMockOidc();
    const started = beginMockAuthorize(domain);
    const idToken = issueMockIdToken({ email: tenant.email, nonce: started.nonce });
    const res = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken, state: started.state, nonce: 'not-the-token-nonce' },
    });
    assert.equal(res.statusCode, 401, res.body);
    assert.equal((res.json() as { code?: string }).code, 'nonce_mismatch');
  });

  test('T-P7-SSO-08 unverified email domain → domain_not_verified', async () => {
    resetMockOidc();
    const started = beginMockAuthorize(domain);
    const idToken = issueMockIdToken({
      email: 'outsider@unverified-sso.example',
      nonce: started.nonce,
    });
    const res = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken, state: started.state, nonce: started.nonce },
    });
    assert.equal(res.statusCode, 403, res.body);
    assert.equal((res.json() as { code?: string }).code, 'domain_not_verified');
  });

  test('T-P7-SSO-09 state pending nonce ≠ token nonce → state_mismatch', async () => {
    resetMockOidc();
    const started = beginMockAuthorize(domain);
    const foreignNonce = `${started.nonce}ff`;
    const idToken = issueMockIdToken({ email: tenant.email, nonce: foreignNonce });
    const res = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken, state: started.state, nonce: foreignNonce },
    });
    assert.equal(res.statusCode, 401, res.body);
    assert.equal((res.json() as { code?: string }).code, 'state_mismatch');
  });

  test('T-P7-SSO-11 missing idToken and code → missing_token', async () => {
    resetMockOidc();
    const res = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { state: 'x', nonce: 'y' },
    });
    assert.equal(res.statusCode, 400, res.body);
    assert.equal((res.json() as { code?: string }).code, 'missing_token');
  });

  test('T-P7-SSO-10 verified domain but unknown user → user_not_found', async () => {
    resetMockOidc();
    const started = beginMockAuthorize(domain);
    const idToken = issueMockIdToken({
      email: `ghost-sso-${Date.now()}@${domain}`,
      nonce: started.nonce,
    });
    const res = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken, state: started.state, nonce: started.nonce },
    });
    assert.equal(res.statusCode, 403, res.body);
    assert.equal((res.json() as { code?: string }).code, 'user_not_found');
  });

  test('T-P7-SSO-03 enforce_sso blocks password login with sso_required', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `UPDATE verified_domains SET enforce_sso = true WHERE tenant_id = $1 AND lower(domain) = lower($2)`,
        [tenant.tenantId, domain],
      );
    });

    const blocked = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(blocked.statusCode, 403, blocked.body);
    assert.equal((blocked.json() as { code?: string }).code, 'sso_required');

    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `UPDATE verified_domains SET enforce_sso = false WHERE tenant_id = $1 AND lower(domain) = lower($2)`,
        [tenant.tenantId, domain],
      );
    });
  });

  test('T-P7-SSO-12 OIDC_* env does not claim live RP or flip mockOidc off', async () => {
    const prev = {
      issuer: process.env.OIDC_ISSUER,
      clientId: process.env.OIDC_CLIENT_ID,
      clientSecret: process.env.OIDC_CLIENT_SECRET,
      redirect: process.env.OIDC_REDIRECT_URI,
    };
    try {
      process.env.OIDC_ISSUER = 'https://idp.example.test';
      process.env.OIDC_CLIENT_ID = 'spectra-test';
      process.env.OIDC_CLIENT_SECRET = 'not-a-real-secret';
      process.env.OIDC_REDIRECT_URI = 'http://127.0.0.1:3000/auth/sso/callback';

      const cfg = await app.inject({ method: 'GET', url: '/auth/sso/config' });
      assert.equal(cfg.statusCode, 200, cfg.body);
      const body = cfg.json() as {
        oidcReady: boolean;
        oidcEnvPresent: boolean;
        liveRp: boolean;
        mockOidc: boolean;
        samlReady: boolean;
        note?: string;
      };
      assert.equal(body.oidcEnvPresent, true);
      assert.equal(body.oidcReady, true); // legacy = env present
      assert.equal(body.liveRp, false);
      assert.equal(body.mockOidc, true);
      assert.equal(body.samlReady, false);
      assert.match(body.note ?? '', /mock|still mock|out of eng|follow-up evidence recommended/i);

      const start = await app.inject({
        method: 'GET',
        url: `/auth/sso/start?domain=${encodeURIComponent(domain)}`,
      });
      assert.equal(start.statusCode, 200, start.body);
      assert.equal((start.json() as { mock?: boolean }).mock, true);
    } finally {
      if (prev.issuer === undefined) delete process.env.OIDC_ISSUER;
      else process.env.OIDC_ISSUER = prev.issuer;
      if (prev.clientId === undefined) delete process.env.OIDC_CLIENT_ID;
      else process.env.OIDC_CLIENT_ID = prev.clientId;
      if (prev.clientSecret === undefined) delete process.env.OIDC_CLIENT_SECRET;
      else process.env.OIDC_CLIENT_SECRET = prev.clientSecret;
      if (prev.redirect === undefined) delete process.env.OIDC_REDIRECT_URI;
      else process.env.OIDC_REDIRECT_URI = prev.redirect;
    }
  });

  test('T-P7-SSO-13 LIVE_RP stub enables liveRp without claiming partner soak', async () => {
    const prev = {
      issuer: process.env.OIDC_ISSUER,
      clientId: process.env.OIDC_CLIENT_ID,
      clientSecret: process.env.OIDC_CLIENT_SECRET,
      redirect: process.env.OIDC_REDIRECT_URI,
      live: process.env.SPECTRA_OIDC_LIVE_RP,
      stub: process.env.SPECTRA_OIDC_LIVE_RP_STUB,
    };
    try {
      process.env.OIDC_ISSUER = 'https://idp.example.test';
      process.env.OIDC_CLIENT_ID = 'spectra-test';
      process.env.OIDC_CLIENT_SECRET = 'not-a-real-secret';
      process.env.OIDC_REDIRECT_URI = 'http://127.0.0.1:3000/auth/sso/callback';
      process.env.SPECTRA_OIDC_LIVE_RP = '1';
      process.env.SPECTRA_OIDC_LIVE_RP_STUB = '1';

      const cfg = await app.inject({ method: 'GET', url: '/auth/sso/config' });
      assert.equal(cfg.statusCode, 200, cfg.body);
      const body = cfg.json() as {
        liveRp: boolean;
        mockOidc: boolean;
        liveRpStub?: boolean;
      };
      assert.equal(body.liveRp, true);
      assert.equal(body.mockOidc, false);
      assert.equal(body.liveRpStub, true);

      const start = await app.inject({
        method: 'GET',
        url: `/auth/sso/start?domain=${encodeURIComponent(domain)}`,
      });
      assert.equal(start.statusCode, 200, start.body);
      const started = start.json() as {
        mock?: boolean;
        live?: boolean;
        stub?: boolean;
        authorizeUrl?: string;
        };
      assert.equal(started.mock, false);
      assert.equal(started.live, true);
      assert.equal(started.stub, true);
      assert.ok(started.authorizeUrl?.includes('https://idp.example.test/authorize'));
    } finally {
      if (prev.issuer === undefined) delete process.env.OIDC_ISSUER;
      else process.env.OIDC_ISSUER = prev.issuer;
      if (prev.clientId === undefined) delete process.env.OIDC_CLIENT_ID;
      else process.env.OIDC_CLIENT_ID = prev.clientId;
      if (prev.clientSecret === undefined) delete process.env.OIDC_CLIENT_SECRET;
      else process.env.OIDC_CLIENT_SECRET = prev.clientSecret;
      if (prev.redirect === undefined) delete process.env.OIDC_REDIRECT_URI;
      else process.env.OIDC_REDIRECT_URI = prev.redirect;
      if (prev.live === undefined) delete process.env.SPECTRA_OIDC_LIVE_RP;
      else process.env.SPECTRA_OIDC_LIVE_RP = prev.live;
      if (prev.stub === undefined) delete process.env.SPECTRA_OIDC_LIVE_RP_STUB;
      else process.env.SPECTRA_OIDC_LIVE_RP_STUB = prev.stub;
    }
  });

  test('T-P7-SSO-14 LIVE_RP stub refuses code exchange (no fake token endpoint)', async () => {
    const prev = {
      issuer: process.env.OIDC_ISSUER,
      clientId: process.env.OIDC_CLIENT_ID,
      clientSecret: process.env.OIDC_CLIENT_SECRET,
      redirect: process.env.OIDC_REDIRECT_URI,
      live: process.env.SPECTRA_OIDC_LIVE_RP,
      stub: process.env.SPECTRA_OIDC_LIVE_RP_STUB,
      fixture: process.env.SPECTRA_OIDC_LIVE_CODE_FIXTURE,
    };
    try {
      process.env.OIDC_ISSUER = 'https://idp.example.test';
      process.env.OIDC_CLIENT_ID = 'spectra-test';
      process.env.OIDC_CLIENT_SECRET = 'not-a-real-secret';
      process.env.OIDC_REDIRECT_URI = 'http://127.0.0.1:3000/auth/sso/callback';
      process.env.SPECTRA_OIDC_LIVE_RP = '1';
      process.env.SPECTRA_OIDC_LIVE_RP_STUB = '1';
      delete process.env.SPECTRA_OIDC_LIVE_CODE_FIXTURE;
      resetLiveOidcRp();

      const start = await app.inject({
        method: 'GET',
        url: `/auth/sso/start?domain=${encodeURIComponent(domain)}`,
      });
      assert.equal(start.statusCode, 200, start.body);
      const started = start.json() as { state: string; nonce: string };

      const cb = await app.inject({
        method: 'POST',
        url: '/auth/sso/callback',
        payload: { code: 'not-a-real-code', state: started.state, nonce: started.nonce },
      });
      assert.equal(cb.statusCode, 501, cb.body);
      assert.equal((cb.json() as { code?: string }).code, 'live_stub_no_exchange');
      assert.ok(cb.json());
    } finally {
      if (prev.issuer === undefined) delete process.env.OIDC_ISSUER;
      else process.env.OIDC_ISSUER = prev.issuer;
      if (prev.clientId === undefined) delete process.env.OIDC_CLIENT_ID;
      else process.env.OIDC_CLIENT_ID = prev.clientId;
      if (prev.clientSecret === undefined) delete process.env.OIDC_CLIENT_SECRET;
      else process.env.OIDC_CLIENT_SECRET = prev.clientSecret;
      if (prev.redirect === undefined) delete process.env.OIDC_REDIRECT_URI;
      else process.env.OIDC_REDIRECT_URI = prev.redirect;
      if (prev.live === undefined) delete process.env.SPECTRA_OIDC_LIVE_RP;
      else process.env.SPECTRA_OIDC_LIVE_RP = prev.live;
      if (prev.stub === undefined) delete process.env.SPECTRA_OIDC_LIVE_RP_STUB;
      else process.env.SPECTRA_OIDC_LIVE_RP_STUB = prev.stub;
      if (prev.fixture === undefined) delete process.env.SPECTRA_OIDC_LIVE_CODE_FIXTURE;
      else process.env.SPECTRA_OIDC_LIVE_CODE_FIXTURE = prev.fixture;
      resetLiveOidcRp();
    }
  });

  test('T-P7-SSO-15 LIVE_CODE_FIXTURE completes callback without claiming Built', async () => {
    const prev = {
      issuer: process.env.OIDC_ISSUER,
      clientId: process.env.OIDC_CLIENT_ID,
      clientSecret: process.env.OIDC_CLIENT_SECRET,
      redirect: process.env.OIDC_REDIRECT_URI,
      live: process.env.SPECTRA_OIDC_LIVE_RP,
      stub: process.env.SPECTRA_OIDC_LIVE_RP_STUB,
      fixture: process.env.SPECTRA_OIDC_LIVE_CODE_FIXTURE,
    };
    try {
      process.env.OIDC_ISSUER = 'https://idp.example.test';
      process.env.OIDC_CLIENT_ID = 'spectra-test';
      process.env.OIDC_CLIENT_SECRET = 'not-a-real-secret';
      process.env.OIDC_REDIRECT_URI = 'http://127.0.0.1:3000/auth/sso/callback';
      process.env.SPECTRA_OIDC_LIVE_RP = '1';
      process.env.SPECTRA_OIDC_LIVE_RP_STUB = '1';
      process.env.SPECTRA_OIDC_LIVE_CODE_FIXTURE = '1';
      resetLiveOidcRp();

      const start = await app.inject({
        method: 'GET',
        url: `/auth/sso/start?domain=${encodeURIComponent(domain)}`,
      });
      assert.equal(start.statusCode, 200, start.body);
      const started = start.json() as { state: string; nonce: string };
      // Fixture code is a mock id_token; iss/aud validated against MOCK_* module defaults.
      const fixtureCode = issueMockIdToken({ email: tenant.email, nonce: started.nonce });

      const cb = await app.inject({
        method: 'POST',
        url: '/auth/sso/callback',
        payload: { code: fixtureCode, state: started.state, nonce: started.nonce },
      });
      assert.equal(cb.statusCode, 200, cb.body);
      const body = cb.json() as {
        authMode?: string;
        user?: { sid?: string };
      };
      assert.equal(body.authMode, 'live-oidc-fixture');
      assert.ok(body.user?.sid);
    } finally {
      if (prev.issuer === undefined) delete process.env.OIDC_ISSUER;
      else process.env.OIDC_ISSUER = prev.issuer;
      if (prev.clientId === undefined) delete process.env.OIDC_CLIENT_ID;
      else process.env.OIDC_CLIENT_ID = prev.clientId;
      if (prev.clientSecret === undefined) delete process.env.OIDC_CLIENT_SECRET;
      else process.env.OIDC_CLIENT_SECRET = prev.clientSecret;
      if (prev.redirect === undefined) delete process.env.OIDC_REDIRECT_URI;
      else process.env.OIDC_REDIRECT_URI = prev.redirect;
      if (prev.live === undefined) delete process.env.SPECTRA_OIDC_LIVE_RP;
      else process.env.SPECTRA_OIDC_LIVE_RP = prev.live;
      if (prev.stub === undefined) delete process.env.SPECTRA_OIDC_LIVE_RP_STUB;
      else process.env.SPECTRA_OIDC_LIVE_RP_STUB = prev.stub;
      if (prev.fixture === undefined) delete process.env.SPECTRA_OIDC_LIVE_CODE_FIXTURE;
      else process.env.SPECTRA_OIDC_LIVE_CODE_FIXTURE = prev.fixture;
      resetLiveOidcRp();
    }
  });
});
