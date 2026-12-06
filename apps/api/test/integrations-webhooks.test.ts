/**
 * Stripe / Jira / Slack raw-body webhooks (T-P2-INT-01/02 style) — HMAC + TEN-09 resolved_tenant.
 */
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { randomBytes } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import { withTenant, withoutTenant, withAdmin, exec, q1 } from '../src/db/pg';
import { signHmacSha256 } from '../src/services/webhooks/hmac';

const SECRET = 'webhook-fixture-hmac-not-for-production';
const RUN = randomBytes(4).toString('hex');

describe('integrations raw webhooks (Stripe/Jira/Slack)', () => {
  let app: FastifyInstance;
  let tenant: TestTenant;
  let jiraToken = '';
  let slackToken = '';

  before(async () => {
    process.env.SPECTRA_WEBHOOK_FAKE = '0';
    process.env.STRIPE_WEBHOOK_SECRET = SECRET;
    process.env.JIRA_WEBHOOK_SECRET = SECRET;
    process.env.SLACK_WEBHOOK_SECRET = SECRET;
    await prepareDatabase();
    const { buildApp } = await import('../src/app');
    app = await buildApp({ logger: false });
    tenant = await createTenant('intwh');

    await withTenant(tenant.tenantId, tenant.userId, async () => {
      await exec(
        `UPDATE billing_accounts SET stripe_customer_id = $2, updated_at = $3 WHERE tenant_id = $1`,
        [tenant.tenantId, `cus_${RUN}`, new Date().toISOString()],
      );
      // ensureBilling may not have run — insert if needed
      const bill = await q1(`SELECT id FROM billing_accounts WHERE tenant_id = $1`, [tenant.tenantId]);
      if (!bill) {
        await exec(
          `INSERT INTO billing_accounts (id, tenant_id, plan, provider, currency, platform_min_minor, unit_seat_minor, stripe_customer_id, updated_at)
           VALUES ($1, $2, 'team', 'stripe', 'usd', 0, 0, $3, $4)`,
          [`bill_${RUN}`, tenant.tenantId, `cus_${RUN}`, new Date().toISOString()],
        );
      }

      jiraToken = `wh_jira_${RUN}`;
      slackToken = `wh_slack_${RUN}`;
      const now = new Date().toISOString();
      const cfg = Buffer.from(JSON.stringify({ webhookSecret: SECRET, fake: true })).toString('base64');
      await exec(
        `INSERT INTO tenant_integrations (id, tenant_id, provider, config_enc, webhook_token, created_at)
         VALUES ($1, $2, 'jira', $3, $4, $5)
         ON CONFLICT (tenant_id, provider) DO UPDATE SET webhook_token = EXCLUDED.webhook_token, config_enc = EXCLUDED.config_enc`,
        [`ji_${RUN}`, tenant.tenantId, cfg, jiraToken, now],
      );
      await exec(
        `INSERT INTO tenant_integrations (id, tenant_id, provider, config_enc, webhook_token, created_at)
         VALUES ($1, $2, 'slack', $3, $4, $5)
         ON CONFLICT (tenant_id, provider) DO UPDATE SET webhook_token = EXCLUDED.webhook_token, config_enc = EXCLUDED.config_enc`,
        [`sl_${RUN}`, tenant.tenantId, cfg, slackToken, now],
      );
    });
  });

  after(async () => {
    await app?.close();
    // aise_app has INSERT/UPDATE on stripe_webhook_events, not DELETE (TEN-09 pre-tenant table).
    await withAdmin(async (client) => {
      await client.query(`DELETE FROM spectra.stripe_webhook_events WHERE event_id LIKE $1`, [`evt_${RUN}%`]);
    });
    if (tenant) await dropTenant(tenant.tenantId);
    await closeDatabase();
  });

  test('T-P2-INT-01 Stripe: rejects bad signature', async () => {
    const raw = JSON.stringify({ id: `evt_${RUN}_bad`, type: 'customer.updated', customer: `cus_${RUN}` });
    const res = await app.inject({
      method: 'POST',
      url: '/webhooks/stripe',
      headers: { 'content-type': 'application/json', 'stripe-signature': 'sha256=deadbeef' },
      payload: raw,
    });
    assert.equal(res.statusCode, 401);
  });

  test('T-P2-INT-02 Stripe: HMAC + resolved_tenant idempotent insert', async () => {
    const eventId = `evt_${RUN}_ok`;
    const raw = JSON.stringify({ id: eventId, type: 'invoice.paid', customer: `cus_${RUN}` });
    const sig = signHmacSha256(raw, SECRET);
    const first = await app.inject({
      method: 'POST',
      url: '/webhooks/stripe',
      headers: { 'content-type': 'application/json', 'stripe-signature': sig },
      payload: raw,
    });
    assert.equal(first.statusCode, 200);
    const body = first.json();
    assert.equal(body.ok, true);
    assert.equal(body.resolved_tenant, tenant.tenantId);

    const row = await withoutTenant(null, () =>
      q1<{ event_id: string; resolved_tenant: string | null }>(
        `SELECT event_id, resolved_tenant FROM stripe_webhook_events WHERE event_id = $1`,
        [eventId],
      ),
    );
    assert.ok(row);
    assert.equal(row.resolved_tenant, tenant.tenantId);

    const second = await app.inject({
      method: 'POST',
      url: '/webhooks/stripe',
      headers: { 'content-type': 'application/json', 'stripe-signature': sig },
      payload: raw,
    });
    assert.equal(second.statusCode, 200);
    assert.match(String(second.json().note ?? ''), /already/i);
  });

  test('T-P2-INT Stripe: SPECTRA_WEBHOOK_FAKE=1 accepts fake signature', async () => {
    process.env.SPECTRA_WEBHOOK_FAKE = '1';
    try {
      const eventId = `evt_${RUN}_fake`;
      const raw = JSON.stringify({ id: eventId, type: 'ping', customer: `cus_${RUN}` });
      const res = await app.inject({
        method: 'POST',
        url: '/webhooks/stripe',
        headers: { 'content-type': 'application/json', 'stripe-signature': 'fake' },
        payload: raw,
      });
      assert.equal(res.statusCode, 200);
      assert.equal(res.json().fake, true);
    } finally {
      process.env.SPECTRA_WEBHOOK_FAKE = '0';
    }
  });

  test('T-P2-INT Jira: rejects bad HMAC signature', async () => {
    const raw = JSON.stringify({ finding_id: 'x', issue_key: 'SEC-1' });
    const res = await app.inject({
      method: 'POST',
      url: `/webhooks/jira/${jiraToken}`,
      headers: { 'content-type': 'application/json', 'x-spectra-signature': 'sha256=deadbeef' },
      payload: raw,
    });
    assert.equal(res.statusCode, 401);
  });

  test('T-P2-INT Jira: writes issue link under tenant', async () => {
    const findingId = `f-jira-${RUN}`;
    const raw = JSON.stringify({
      finding_id: findingId,
      issue_key: `SEC-${RUN}`,
      issue_url: 'https://jira.example/browse/SEC',
      status: 'Done',
    });
    const res = await app.inject({
      method: 'POST',
      url: `/webhooks/jira/${jiraToken}`,
      headers: {
        'content-type': 'application/json',
        'x-spectra-signature': signHmacSha256(raw, SECRET),
      },
      payload: raw,
    });
    assert.equal(res.statusCode, 200);
    assert.equal(res.json().handled, 'jira_issue_link');

    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const link = await q1(
        `SELECT issue_key FROM jira_issue_links WHERE tenant_id = $1 AND finding_id = $2`,
        [tenant.tenantId, findingId],
      );
      assert.ok(link);
      assert.equal(String((link as { issue_key: string }).issue_key), `SEC-${RUN}`);
    });
  });

  test('T-P2-INT Slack: records delivery', async () => {
    const findingId = `f-slack-${RUN}`;
    const raw = JSON.stringify({ finding_id: findingId, channel: '#sec' });
    const res = await app.inject({
      method: 'POST',
      url: `/webhooks/slack/${slackToken}`,
      headers: {
        'content-type': 'application/json',
        'x-spectra-signature': signHmacSha256(raw, SECRET),
      },
      payload: raw,
    });
    assert.equal(res.statusCode, 200);
    assert.equal(res.json().handled, 'slack_delivery');

    await withTenant(tenant.tenantId, tenant.userId, async () => {
      const row = await q1(
        `SELECT channel FROM slack_notification_deliveries WHERE tenant_id = $1 AND finding_id = $2`,
        [tenant.tenantId, findingId],
      );
      assert.ok(row);
    });
  });
});
