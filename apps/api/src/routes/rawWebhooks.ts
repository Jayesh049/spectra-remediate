/**
 * Webhook routes requiring raw unparsed request bytes for HMAC verification.
 *
 * Registered as an encapsulated Fastify plugin so the Buffer JSON content-type parser applies ONLY
 * to webhook endpoints and leaves every other API route using Fastify's standard JSON parser.
 */
import type { FastifyInstance } from 'fastify';
import { nanoid } from 'nanoid';
import { exec, q1, withTenant } from '../db/client';
import { writeAudit } from '../services/audit';
import { claimDelivery, interpret, lookupInstallation, verifySignature } from '../services/github/webhook';
import { resolveAppCredentials } from '../services/github/appConfig';
import { recordPullRequestState } from '../services/remediation/pullRequests';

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
    const raw: Buffer | string = Buffer.isBuffer(req.body)
      ? req.body
      : typeof req.body === 'string'
        ? req.body
        : JSON.stringify(req.body ?? {});

    const verified = verifySignature(raw, signature, secret);
    if (!verified.ok) return reply.code(401).send({ error: 'Unauthorized', detail: verified.reason });

    let parsedBody: unknown;
    try {
      const text = Buffer.isBuffer(raw) ? raw.toString('utf8') : raw;
      parsedBody = text ? JSON.parse(text) : {};
    } catch {
      return reply.code(400).send({ error: 'Invalid JSON payload' });
    }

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
}
