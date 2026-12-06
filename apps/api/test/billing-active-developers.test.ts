/**
 * T-P2-BIL-02 / BIL-03 — active developer meter + overage seats.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import {
  activeDeveloperWindowSince,
  countActiveDevelopers,
  meteredSeatsRequired,
} from '../src/services/billing/activeDevelopers';
import { writeAudit } from '../src/services/audit';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant } from '../src/db/pg';

describe('billing active developers (T-P2-BIL)', () => {
  let tenant: TestTenant;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('bilad');
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P2-BIL-02 counts distinct actors in 90d window', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await writeAudit({
        tenantId: tenant.tenantId,
        actorUserId: tenant.userId,
        action: 'scan.run',
        resourceType: 'project',
        resourceId: 'p1',
      });
      await writeAudit({
        tenantId: tenant.tenantId,
        actorUserId: tenant.userId,
        action: 'finding.read',
        resourceType: 'finding',
        resourceId: 'f1',
      });
      const n = await countActiveDevelopers(tenant.tenantId);
      assert.equal(n, 1);
    });
  });

  test('T-P2-BIL-02 activeDeveloperWindowSince is 90d before asOf (UTC)', () => {
    const asOf = Date.parse('2026-06-01T12:00:00.000Z');
    assert.equal(activeDeveloperWindowSince(asOf), '2026-03-03T12:00:00.000Z');
    assert.equal(
      activeDeveloperWindowSince(asOf, 30),
      new Date(asOf - 30 * 86_400_000).toISOString(),
    );
  });

  test('T-P2-BIL-03 metered seats = max(0, active - included)', () => {
    assert.equal(meteredSeatsRequired(12, 10), 2);
    assert.equal(meteredSeatsRequired(5, 10), 0);
  });
});
