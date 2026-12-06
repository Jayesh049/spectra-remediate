/**
 * WP-2.8 / WP-2.9: entitlements + SLA alert sweep.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { randomBytes, randomUUID } from 'node:crypto';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, exec, q } from '../src/db/pg';
import { ensureBillingAccount, setBillingPlan } from '../src/services/billing/accounts';
import { assertEntitlement } from '../src/services/billing/entitlements';
import { upsertSlaPolicy } from '../src/services/ownership/store';
import { runSlaSweep } from '../src/services/ownership/slaSweep';

describe('entitlements + SLA sweep (WP-2.8/2.9)', () => {
  let tenant: TestTenant;

  before(async () => {
    await prepareDatabase();
    tenant = await createTenant('ent-sla');
  });

  after(async () => {
    await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P2-BIL-01 free plan blocks fix_pr; team allows', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await ensureBillingAccount({ tenantId: tenant.tenantId });
      await setBillingPlan(tenant.tenantId, 'free');

      const denied = await assertEntitlement(tenant.tenantId, 'fix_pr');
      assert.equal(denied.ok, false);
      if (!denied.ok) {
        assert.equal(denied.code, 'entitlement');
        assert.equal(denied.plan, 'free');
        assert.equal(denied.feature, 'fix_pr');
      }

      assert.equal((await assertEntitlement(tenant.tenantId, 'jira')).ok, false);
      assert.equal((await assertEntitlement(tenant.tenantId, 'slack')).ok, false);

      await setBillingPlan(tenant.tenantId, 'team');
      const allowed = await assertEntitlement(tenant.tenantId, 'fix_pr');
      assert.equal(allowed.ok, true);
      if (allowed.ok) assert.equal(allowed.plan, 'team');
      assert.equal((await assertEntitlement(tenant.tenantId, 'jira')).ok, true);

      await setBillingPlan(tenant.tenantId, 'free');
    });
  });

  test('T-P2-OWN-01 sla sweep inserts delivery for past-due act finding', async () => {
    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const projectId = `p-sla-${randomBytes(4).toString('hex')}`;
      const findingId = `f-sla-${randomUUID()}`;
      const scanId = `s-sla-${randomUUID()}`;
      const now = new Date().toISOString();
      const oldBucketSince = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString();

      await exec(
        `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, original_artifact_key, created_at, updated_at)
         VALUES ($1, $2, 'sla sweep', 'upload', 'folder_bundle', 'node', 'react', $3, $4, $4)`,
        [projectId, tenant.tenantId, `${tenant.tenantId}/${projectId}/original.zip`, now],
      );
      await exec(
        `INSERT INTO scans (id, tenant_id, project_id, commit_sha, trigger, status, is_default_branch, created_at, finished_at)
         VALUES ($1, $2, $3, '0000000', 'manual', 'completed', 0, $4, $4)`,
        [scanId, tenant.tenantId, projectId, now],
      );
      await exec(
        `INSERT INTO scan_findings
           (id, tenant_id, project_id, fingerprint, kind, rule_id, title, message, remediation,
            severity, confidence, status, first_seen_scan, last_seen_scan, first_seen_at, last_seen_at)
         VALUES
           ($1, $2, $3, $4, 'sast', 't.sla', 'SLA overdue', '', '',
            'high', 'high', 'open', $5, $5, $6, $6)`,
        [findingId, tenant.tenantId, projectId, `fp-${findingId}`, scanId, now],
      );
      await exec(
        `INSERT INTO finding_risk
           (tenant_id, finding_id, bucket, bucket_rank, score, inputs, reasons, notes,
            bucket_since, engine_version, feeds, computed_at)
         VALUES
           ($1, $2, 'act', 0, 90, '{}'::jsonb, '[]'::jsonb, '[]'::jsonb,
            $3, 'test', '{}'::jsonb, $4)`,
        [tenant.tenantId, findingId, oldBucketSince, now],
      );

      await upsertSlaPolicy({ tenantId: tenant.tenantId, actDays: 7, attendDays: 30 });

      const first = await runSlaSweep(tenant.tenantId);
      assert.ok(first.checked >= 1);
      assert.ok(first.inserted >= 1);
      assert.ok(first.thresholds.some((t) => t.findingId === findingId && t.threshold === 'act'));

      const rows = await q<{ finding_id: string; threshold: string }>(
        `SELECT finding_id, threshold FROM sla_alert_deliveries
          WHERE tenant_id = $1 AND finding_id = $2`,
        [tenant.tenantId, findingId],
      );
      assert.equal(rows.length, 1);
      assert.equal(rows[0].threshold, 'act');

      const second = await runSlaSweep(tenant.tenantId);
      assert.equal(second.inserted, 0);
      const again = await q(
        `SELECT id FROM sla_alert_deliveries WHERE tenant_id = $1 AND finding_id = $2`,
        [tenant.tenantId, findingId],
      );
      assert.equal(again.length, 1);
    });
  });
});
