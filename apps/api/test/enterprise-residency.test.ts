/**
 * T-P7-RES-01 — region mismatch refuse (SPECTRA_DEPLOY_REGION).
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildApp } from '../src/app';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, exec } from '../src/db/pg';
import { assessResidency, deployRegionFromEnv } from '../src/services/enterprise/residency';

describe('T-P7-RES residency', { concurrency: false }, () => {
  let app: Awaited<ReturnType<typeof buildApp>>;
  let tenant: TestTenant;
  const prev = process.env.SPECTRA_DEPLOY_REGION;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('res');
    app = await buildApp({ logger: false });
    await app.ready();
  });

  after(async () => {
    if (prev === undefined) delete process.env.SPECTRA_DEPLOY_REGION;
    else process.env.SPECTRA_DEPLOY_REGION = prev;
    await app.close();
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('assessResidency pure decisions', () => {
    assert.equal(assessResidency({ deployRegion: null, tenantRegion: 'eu' }).ok, true);
    assert.equal(assessResidency({ deployRegion: 'eu-west-1', tenantRegion: null }).ok, true);
    assert.equal(assessResidency({ deployRegion: 'eu-west-1', tenantRegion: 'eu-west-1' }).ok, true);
    const bad = assessResidency({ deployRegion: 'eu-west-1', tenantRegion: 'us-east-1' });
    assert.equal(bad.ok, false);
    if (!bad.ok) assert.equal(bad.code, 'region_mismatch');
    assert.equal(deployRegionFromEnv({ SPECTRA_DEPLOY_REGION: ' EU-WEST-1 ' }), 'eu-west-1');
  });

  test('T-P7-RES-01 mismatch → 421 on /auth/me', async () => {
    process.env.SPECTRA_DEPLOY_REGION = 'eu-west-1';
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(`UPDATE tenants SET region = $2 WHERE id = $1`, [tenant.tenantId, 'us-east-1']);
    });

    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(login.statusCode, 200, login.body);
    const token = (login.json() as { token: string }).token;

    const me = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(me.statusCode, 421, me.body);
    assert.equal((me.json() as { code?: string }).code, 'region_mismatch');

    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(`UPDATE tenants SET region = $2 WHERE id = $1`, [tenant.tenantId, 'eu-west-1']);
    });
    const ok = await app.inject({
      method: 'GET',
      url: '/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(ok.statusCode, 200, ok.body);

    delete process.env.SPECTRA_DEPLOY_REGION;
  });
});
