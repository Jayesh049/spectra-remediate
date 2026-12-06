/**
 * Webhook routes requiring raw unparsed request bytes for HMAC verification.
 *
 * Registered as an encapsulated Fastify plugin so the Buffer JSON content-type parser applies ONLY
 * to webhook endpoints and leaves every other API route using Fastify's standard JSON parser.
 *
 * Providers: GitHub (existing), Stripe / Jira / Slack (Slice D WP-2.8/2.9 honest doubles).
 * Pre-tenant lookups use resolved_tenant / SECURITY DEFINER helpers (TEN-09) — never a tenant_id
 * column on stripe_webhook_events.
 */
import { randomUUID } from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { nanoid } from 'nanoid';
import { exec, q1, withTenant, withoutTenant } from '../db/client';
import { writeAudit } from '../services/audit';
import { claimDelivery, interpret, lookupInstallation, verifySignature } from '../services/github/webhook';
import { resolveAppCredentials } from '../services/github/appConfig';
import { recordPullRequestState } from '../services/remediation/pullRequests';
import { asRawBuffer, verifyHmacSha256 } from '../services/webhooks/hmac';

function parseJsonBody(raw: Buffer): { ok: true; body: Record<string, unknown> } | { ok: false } {
  try {
    const text = raw.toString('utf8');
    const parsed = text ? JSON.parse(text) : {};
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return { ok: false };
    return { ok: true, body: parsed as Record<string, unknown> };
  } catch {
    return { ok: false };
  }
}

export async function registerRawWebhookRoutes(app: FastifyInstance) {
  app.addContentTypeParser('application/json', { parseAs: 'buffer' }, (_req, body, done) => {
    done(null, body);
  });

  /**
   * The GitHub webhook. No session, no tenant: the signature over raw request bytes is what makes
   * this trustworthy, and the installation says which tenant the event belongs to.
   */
  app.post('/webhooks/github', { config: { noTenantScope: true } }, async (req, reply) => {
    const secret = process.env.GITHUB_WEBHOOK_SECRET || (await resolveAppCredentials())?.webhookSecret || '';
    const signature = req.headers['x-hub-signature-256'] as string | undefined;
    const event = (req.headers['x-github-event'] as string | undefined) ?? '';
    const deliveryId = (req.headers['x-github-delivery'] as string | undefined) ?? '';
    const raw = asRawBuffer(req.body);

    const verified = verifySignature(raw, signature, secret);
    if (!verified.ok) return reply.code(401).send({ error: 'Unauthorized', detail: verified.reason });

    const parsed = parseJsonBody(raw);
    if (!parsed.ok) return reply.code(400).send({ error: 'Invalid JSON payload' });
    const parsedBody = parsed.body;

    const fresh = await claimDelivery(deliveryId, event);
    if (!fresh) return reply.code(200).send({ ok: true, note: 'this delivery was already handled' });

    const intent = interpret(event, parsedBody);
    if (intent.kind === 'ignore') return { ok: true, note: intent.reason };

    const installation = await lookupInstallation(intent.installationId);
    if (!installation) return reply.code(202).send({ ok: true, note: 'this installation is not connected to a tenant yet' });
    if (installation.suspendedAt) return reply.code(202).send({ ok: true, note: 'this installation is suspended' });

    // From here on there is a tenant, so everything happens in its own transaction.
    return withTenant(installation.tenantId, null, async () => {
      if (intent.kind === 'installation') {
        await writeAudit({
          tenantId: installation.tenantId,
          actorType: 'integration',
          action: `github.${intent.action}`,
          resourceType: 'github_installation',
          resourceId: intent.installationId,
          metadata: { repositories: intent.repositories, account: intent.accountLogin },
        });
        return { ok: true, handled: `installation ${intent.action}` };
      }

      if (intent.kind === 'pr_closed') {
        const recorded = await recordPullRequestState(
          installation.tenantId,
          intent.repoFullName,
          intent.number,
          { state: intent.merged ? 'merged' : 'closed', headSha: intent.headSha, mergedAt: intent.mergedAt, closedAt: intent.closedAt },
          { integration: true }
        );
        return recorded ? { ok: true, handled: `fix pull request ${recorded.state}` } : { ok: true, note: 'not a SPECTRA fix pull request' };
      }

      const project = await q1<{ id: string; name: string; default_branch: string | null }>(
        'SELECT id, name, default_branch FROM projects WHERE tenant_id = $1 AND github_repo_full_name = $2',
        [installation.tenantId, intent.repoFullName]
      );
      if (!project) return { ok: true, note: 'that repository is not connected to a project yet' };

      // The scan itself runs in the worker: the webhook only records the intention, inside the same
      // transaction, so a queued job and its scan row can never disagree.
      const payload = JSON.stringify({
        projectId: project.id,
        repoFullName: intent.repoFullName,
        commitSha: intent.commitSha,
        ref: intent.ref,
        trigger: intent.trigger,
        prNumber: intent.prNumber,
        isDefaultBranch: intent.isDefaultBranch,
        installationId: intent.installationId,
      });
      const now = new Date().toISOString();
      await exec(
        `INSERT INTO jobs (id, tenant_id, type, payload_json, status, created_at, updated_at)
         VALUES ($1, $2, 'scan', $3, 'queued', $4, $4)`,
        [nanoid(), installation.tenantId, payload, now]
      );

      await writeAudit({
        tenantId: installation.tenantId,
        actorType: 'integration',
        action: 'scan.queued',
        resourceType: 'project',
        resourceId: project.id,
        metadata: { commit: intent.commitSha, trigger: intent.trigger, prNumber: intent.prNumber },
      });

      return { ok: true, queued: true, projectId: project.id, commit: intent.commitSha };
    });
  });

  /**
   * Stripe billing webhook. TEN-09: stripe_webhook_events uses resolved_tenant (no tenant_id column).
   * Idempotent on event_id. SPECTRA_WEBHOOK_FAKE=1 accepts signature "fake".
   */
  app.post('/webhooks/stripe', { config: { noTenantScope: true } }, async (req, reply) => {
    const raw = asRawBuffer(req.body);
    const signature =
      (req.headers['stripe-signature'] as string | undefined) ??
      (req.headers['x-spectra-signature'] as string | undefined);
    const secret = process.env.STRIPE_WEBHOOK_SECRET ?? '';
    const verified = verifyHmacSha256(raw, signature, secret, { allowFake: true });
    if (!verified.ok) return reply.code(401).send({ error: 'Unauthorized', detail: verified.reason });

    const parsed = parseJsonBody(raw);
    if (!parsed.ok) return reply.code(400).send({ error: 'Invalid JSON payload' });
    const body = parsed.body;
    const eventId = String(body.id ?? body.event_id ?? '');
    const payloadType = String(body.type ?? body.payload_type ?? 'unknown');
    if (!eventId) return reply.code(400).send({ error: 'event id required' });

    const dataObject =
      body.data && typeof body.data === 'object' && !Array.isArray(body.data)
        ? (body.data as { object?: Record<string, unknown> }).object
        : undefined;
    const customerId =
      (typeof body.customer === 'string' && body.customer) ||
      (dataObject && typeof dataObject.customer === 'string' && dataObject.customer) ||
      (typeof body.stripe_customer_id === 'string' && body.stripe_customer_id) ||
      null;

    const resolvedTenant = await withoutTenant(null, async () => {
      if (!customerId) return null;
      const row = await q1<{ lookup_tenant_by_stripe_customer: string | null }>(
        'SELECT lookup_tenant_by_stripe_customer($1) AS lookup_tenant_by_stripe_customer',
        [customerId],
      );
      return row?.lookup_tenant_by_stripe_customer ?? null;
    });

    const now = new Date().toISOString();
    const inserted = await withoutTenant(null, async () =>
      exec(
        `INSERT INTO stripe_webhook_events (event_id, resolved_tenant, payload_type, received_at, processed_at)
         VALUES ($1, $2, $3, $4, NULL)
         ON CONFLICT (event_id) DO NOTHING`,
        [eventId, resolvedTenant, payloadType, now],
      ),
    );

    if (inserted !== 1) {
      return reply.code(200).send({ ok: true, note: 'event already recorded', eventId });
    }

    if (resolvedTenant) {
      await withTenant(resolvedTenant, null, async () => {
        await writeAudit({
          tenantId: resolvedTenant,
          actorType: 'integration',
          action: 'stripe.webhook',
          resourceType: 'stripe_event',
          resourceId: eventId,
          metadata: { payloadType, customerId, fake: Boolean(verified.fake) },
        });
      });
    }

    await withoutTenant(null, async () =>
      exec(`UPDATE stripe_webhook_events SET processed_at = $2 WHERE event_id = $1`, [
        eventId,
        new Date().toISOString(),
      ]),
    );

    return {
      ok: true,
      eventId,
      resolved_tenant: resolvedTenant,
      replayed: false,
      fake: Boolean(verified.fake),
    };
  });

  /**
   * Jira / Slack inbound webhooks keyed by tenant_integrations.webhook_token (pre-tenant lookup).
   * HMAC over raw bytes; SPECTRA_WEBHOOK_FAKE=1 accepts "fake".
   */
  async function handleIntegrationWebhook(
    provider: 'jira' | 'slack',
    req: FastifyRequest,
    reply: FastifyReply,
  ) {
    const { token } = req.params as { token: string };
    const raw = asRawBuffer(req.body);
    const signature =
      (req.headers['x-spectra-signature'] as string | undefined) ??
      (req.headers['x-hub-signature-256'] as string | undefined) ??
      (req.headers['x-slack-signature'] as string | undefined);

    const integration = await withoutTenant(null, async () =>
      q1<{ id: string; tenant_id: string; provider: string; config_enc: string }>(
        'SELECT id, tenant_id, provider, config_enc FROM lookup_integration_by_webhook_token($1)',
        [token],
      ),
    );
    if (!integration || integration.provider !== provider) {
      return reply.code(404).send({ error: 'Unknown webhook token' });
    }

    let secret = process.env[`${provider.toUpperCase()}_WEBHOOK_SECRET`] ?? '';
    try {
      const cfg = JSON.parse(Buffer.from(integration.config_enc, 'base64').toString('utf8')) as {
        webhookSecret?: string;
      };
      if (cfg.webhookSecret) secret = cfg.webhookSecret;
    } catch {
      // opaque stub config
    }

    const verified = verifyHmacSha256(raw, signature, secret, { allowFake: true });
    if (!verified.ok) return reply.code(401).send({ error: 'Unauthorized', detail: verified.reason });

    const parsed = parseJsonBody(raw);
    if (!parsed.ok) return reply.code(400).send({ error: 'Invalid JSON payload' });
    const body = parsed.body;
    const findingId = String(body.finding_id ?? body.findingId ?? '');
    const now = new Date().toISOString();

    return withTenant(integration.tenant_id, null, async () => {
      if (provider === 'jira') {
        const issueKey = String(body.issue_key ?? body.issueKey ?? body.key ?? '');
        const issueUrl = body.issue_url ?? body.issueUrl ?? null;
        const status = String(body.status ?? body.webhookEvent ?? '').toLowerCase();

        if (findingId && issueKey) {
          await exec(
            `INSERT INTO jira_issue_links (id, tenant_id, finding_id, issue_key, issue_url, label, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (tenant_id, finding_id) DO UPDATE
               SET issue_key = EXCLUDED.issue_key, issue_url = EXCLUDED.issue_url, label = EXCLUDED.label`,
            [
              randomUUID(),
              integration.tenant_id,
              findingId,
              issueKey,
              issueUrl == null ? null : String(issueUrl),
              'jira',
              now,
            ],
          );
          // Done → fixed_pending_verification only (never auto-fixed).
          if (status.includes('done') || status === 'jira:issue_updated') {
            await exec(
              `UPDATE scan_findings SET status = 'fixed_pending_verification'
                WHERE tenant_id = $1 AND id = $2 AND status IN ('open','confirmed')`,
              [integration.tenant_id, findingId],
            );
          }
          await writeAudit({
            tenantId: integration.tenant_id,
            actorType: 'integration',
            action: 'jira.webhook',
            resourceType: 'jira_issue_link',
            resourceId: issueKey,
            metadata: { findingId, status, fake: Boolean(verified.fake) },
          });
          return { ok: true, handled: 'jira_issue_link', findingId, issueKey };
        }

        await writeAudit({
          tenantId: integration.tenant_id,
          actorType: 'integration',
          action: 'jira.webhook.ack',
          resourceType: 'tenant_integration',
          resourceId: integration.id,
          metadata: { note: 'acknowledged without finding/issue keys', fake: Boolean(verified.fake) },
        });
        return { ok: true, note: 'acknowledged', fake: Boolean(verified.fake) };
      }

      // slack
      const channel = String(body.channel ?? body.channel_id ?? 'unknown');
      if (findingId) {
        await exec(
          `INSERT INTO slack_notification_deliveries (id, tenant_id, finding_id, channel, delivered_at)
           VALUES ($1, $2, $3, $4, $5)`,
          [randomUUID(), integration.tenant_id, findingId, channel, now],
        );
        await writeAudit({
          tenantId: integration.tenant_id,
          actorType: 'integration',
          action: 'slack.webhook',
          resourceType: 'slack_delivery',
          resourceId: findingId,
          metadata: { channel, fake: Boolean(verified.fake) },
        });
        return { ok: true, handled: 'slack_delivery', findingId, channel };
      }

      await writeAudit({
        tenantId: integration.tenant_id,
        actorType: 'integration',
        action: 'slack.webhook.ack',
        resourceType: 'tenant_integration',
        resourceId: integration.id,
        metadata: { note: 'acknowledged without finding_id', fake: Boolean(verified.fake) },
      });
      return { ok: true, note: 'acknowledged', fake: Boolean(verified.fake) };
    });
  }

  app.post('/webhooks/jira/:token', { config: { noTenantScope: true } }, async (req, reply) =>
    handleIntegrationWebhook('jira', req, reply),
  );

  app.post('/webhooks/slack/:token', { config: { noTenantScope: true } }, async (req, reply) =>
    handleIntegrationWebhook('slack', req, reply),
  );
}
