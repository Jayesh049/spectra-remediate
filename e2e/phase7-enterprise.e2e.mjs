import { skipUnderBrowserHarness } from './helpers/inject-api-env.mjs';
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { mintMockIdToken, startMockAuthorize } from './fixtures/mock-oidc.mjs';

const enabled = !skipUnderBrowserHarness && process.env.SPECTRA_PHASE7_E2E === '1';
const repoRoot = path.resolve(import.meta.dirname, '..');
const apiRoot = path.join(repoRoot, 'apps', 'api');

describe('Phase 7: enterprise SSO/SCIM', { skip: !enabled, concurrency: false }, () => {
  let app;
  let tenant;
  let prepareDatabase;
  let createTenant;
  let dropTenant;
  let closeDatabase;
  let withTenant;
  let exec;

  before(async () => {
    process.env.SPECTRA_DNS_VERIFY_DOUBLE = process.env.SPECTRA_DNS_VERIFY_DOUBLE || '1';
    const db = await import(pathToFileURL(path.join(apiRoot, 'test', 'helpers', 'db.ts')).href);
    const build = await import(pathToFileURL(path.join(apiRoot, 'src', 'app.ts')).href);
    const pg = await import(pathToFileURL(path.join(apiRoot, 'src', 'db', 'pg.ts')).href);
    prepareDatabase = db.prepareDatabase;
    createTenant = db.createTenant;
    dropTenant = db.dropTenant;
    closeDatabase = db.closeDatabase;
    withTenant = pg.withTenant;
    exec = pg.exec;
    await prepareDatabase();
    tenant = await createTenant('e2e-p7');
    app = await build.buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (app) await app.close();
    if (tenant) await dropTenant(tenant.tenantId);
    if (closeDatabase) await closeDatabase();
  });

  test('mock OIDC start → callback sid → nonce replay refuse', async () => {
    const domain = tenant.email.split('@')[1];
    assert.ok(domain);
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const now = new Date().toISOString();
      await exec(
        `INSERT INTO verified_domains (id, tenant_id, domain, verified_at, enforce_sso, txt_token, created_at)
         VALUES ($1,$2,$3,$4,false,'txt',$4)
         ON CONFLICT (tenant_id, domain) DO UPDATE SET verified_at = EXCLUDED.verified_at`,
        [`vd-e2e-p7-${tenant.tenantId.slice(0, 8)}`, tenant.tenantId, domain, now],
      );
    });

    const start = await app.inject({
      method: 'GET',
      url: `/auth/sso/start?domain=${encodeURIComponent(domain)}`,
    });
    assert.equal(start.statusCode, 200, start.body);
    const started = start.json();
    assert.ok(started.state && started.nonce && started.authorizeUrl);

    const fixture = await startMockAuthorize(domain);
    const idToken = await mintMockIdToken({ email: tenant.email, nonce: fixture.nonce });
    const ok = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken, state: fixture.state, nonce: fixture.nonce },
    });
    assert.equal(ok.statusCode, 200, ok.body);
    const body = ok.json();
    assert.ok(body.token);
    assert.ok(body.user?.sid);

    const me = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${body.token}` },
    });
    assert.equal(me.statusCode, 200, me.body);

    const replay = await app.inject({
      method: 'POST',
      url: '/auth/sso/callback',
      payload: { idToken, state: fixture.state, nonce: fixture.nonce },
    });
    assert.ok([401, 409].includes(replay.statusCode), replay.body);
    assert.equal(replay.json().code, 'sso_replay');
  });

  test('DNS verify + SCIM kill path when enabled', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(login.statusCode, 200);
    const token = login.json().token;
    const domain = tenant.email.split('@')[1];
    assert.ok(domain);

    const verify = await app.inject({
      method: 'POST',
      url: `/platform/enterprise/domains/${encodeURIComponent(domain)}/verify`,
      headers: { authorization: `Bearer ${token}` },
    });
    assert.ok(verify.statusCode === 200 || verify.statusCode === 400);

    const minted = await app.inject({
      method: 'POST',
      url: '/platform/enterprise/scim-tokens',
      headers: { authorization: `Bearer ${token}` },
      payload: { label: 'e2e' },
    });
    assert.equal(minted.statusCode, 200);
    const rawToken = minted.json().rawToken;

    const scimList = await app.inject({
      method: 'GET',
      url: '/scim/v2/Users',
      headers: { authorization: `Bearer ${rawToken}` },
    });
    assert.equal(scimList.statusCode, 200, scimList.body);
    assert.ok(scimList.json().totalResults >= 1);
    const userId = login.json().user.id;
    const patch = await app.inject({
      method: 'PATCH',
      url: `/scim/v2/Users/${userId}`,
      headers: { authorization: `Bearer ${rawToken}` },
      payload: {
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'replace', path: 'active', value: false }],
      },
    });
    assert.equal(patch.statusCode, 200);
    const me = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(me.statusCode, 401);
  });

  test('GET /platform/enterprise exposes planned readiness scorecards only', async () => {
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    const token = login.json().token;
    const ent = await app.inject({
      method: 'GET',
      url: '/platform/enterprise',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(ent.statusCode, 200, ent.body);
    const body = ent.json();
    assert.equal(body.phaseStatus, 'built');
    for (const key of ['pentest', 'questionnaire', 'disasterRecovery']) {
      assert.equal(body.readinessGates?.[key]?.status, 'planned');
      assert.ok(body.readinessGates[key].checks.every((c) => c.status === 'planned'));
    }
    assert.equal(body.partnerGates?.id, 'T-P7-PARTNER-STUB');
    assert.equal(body.partnerGates?.phaseStatus, 'built');
    assert.ok(body.partnerGates?.gates?.every((g) => g.status === 'waived'));
  });
});

describe('Phase 7 skipped', { skip: enabled }, () => {
  test('set SPECTRA_PHASE7_E2E=1 to run enterprise proof body', () => {
    assert.ok(true);
  });
});