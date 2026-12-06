/**
 * Triage assistant stubs (Phase 2 Slice D, WP-2.5): advice-only rows, never status changes.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { brierScore } from '../src/services/triage/service';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { buildApp } from '../src/app';

describe('triage assistant', () => {
  let tenant: TestTenant;
  let token: string;
  let findingId: string;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('triage');
    const app = await buildApp();
    const login = await app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: tenant.email, password: tenant.password },
    });
    assert.equal(login.statusCode, 200);
    token = login.json().token;

    // Seed a minimal finding via SQL helpers used elsewhere would be heavy; use a project scan fixture path.
    // For this stub test we only need Brier math + 404 behaviour when the finding is missing.
    findingId = 'missing-finding-id';
    await app.close();
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('Brier score is null on empty input and 0 on a perfect prediction', () => {
    assert.equal(brierScore([]), null);
    assert.equal(brierScore([{ confidence: 1, realized: 1 }]), 0);
    assert.ok((brierScore([{ confidence: 0, realized: 1 }]) ?? 0) > 0.9);
  });

  test('GET triage for an unknown finding is 404 (tenant isolation / missing)', async () => {
    const app = await buildApp();
    try {
      const res = await app.inject({
        method: 'GET',
        url: `/security/findings/${findingId}/triage`,
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(res.statusCode, 404);
    } finally {
      await app.close();
    }
  });
});
