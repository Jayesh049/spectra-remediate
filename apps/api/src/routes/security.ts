/**
 * The Phase 1 surface: scans, findings and the GitHub webhook.
 *
 * Every route below runs inside the per-request tenant transaction, so an identifier from another
 * tenant finds nothing rather than someone else's data. The webhook is the exception, and says so:
 * it arrives before any tenant is known, is verified by its signature, and opens its own scope.
 */
import type { FastifyInstance } from 'fastify';
import { withSavepoint, withTenant } from '../db/client';
import { writeAudit } from '../services/audit';
import { analyseFiles } from '../services/scan/pipeline';
import { scanUploadedProject } from '../services/scan/projectScan';
import { buildPullRequestFeedback } from '../services/github/checks';
import {
  changeFindingStatus,
  getFinding,
  getScan,
  listFindings,
  listScans,
  StatusChangeError,
  baselineFingerprints,
  expireAcceptedRisks,
  type FindingStatus,
} from '../services/scan/store';
import { claimDelivery, interpret, lookupInstallation, verifySignature } from '../services/github/webhook';
import { buildCatalogue } from '../services/scan/catalogue';
import { findingDetail } from '../services/scan/findingDetail';
import { BUCKET_NAMES, type BucketName } from '../services/risk/engine';
import { algorithmEnabled } from '../services/algorithms/settings';
import { captureVerdict, REASON_CLASSES } from '../services/algorithms/verdicts/capture';
import { getRiskDetail } from '../services/risk/service';

const STATUSES: FindingStatus[] = ['open', 'confirmed', 'false_positive', 'accepted_risk', 'fixed'];

export async function registerSecurityRoutes(app: FastifyInstance) {
  const auth = { preHandler: [app.authenticate] };

  /** What the scanner checks for, and how that measures up against OWASP Top 10:2025 and the CWE Top 25. */
  app.get('/security/rules', auth, async () => buildCatalogue());

  app.get('/security/scans', auth, async (req) => {
    const query = req.query as { projectId?: string; limit?: string };
    if (!query.projectId) return { scans: [] };
    const scans = await listScans(req.user.tenantId, query.projectId, Number(query.limit) || 20);
    return { scans };
  });

  app.get('/security/scans/:id', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const scan = await getScan(req.user.tenantId, id);
    if (!scan) return reply.code(404).send({ error: 'Not found' });
    const findings = await listFindings(req.user.tenantId, { scanId: id, limit: 500 });
    return { scan, findings };
  });

  /** Scan the source already uploaded for a project. The console calls this; so does a test. */
  app.post(
    '/security/projects/:id/scan',
    { preHandler: [app.authenticate, app.authorize('scan.run')] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const body = (req.body ?? {}) as { commitSha?: string; isDefaultBranch?: boolean; withHistory?: boolean };

      const project = await import('../db/client').then(({ q1 }) =>
        q1<{ id: string; name: string }>('SELECT id, name FROM projects WHERE id = $1 AND tenant_id = $2', [
          id,
          req.user.tenantId,
        ])
      );
      if (!project) return reply.code(404).send({ error: 'Not found' });

      const summary = await scanUploadedProject({
        tenantId: req.user.tenantId,
        projectId: id,
        projectName: project.name,
        actorUserId: req.user.id,
        commitSha: body.commitSha,
        isDefaultBranch: body.isDefaultBranch,
        withHistory: body.withHistory,
      });
      if (!summary) {
        return reply.code(400).send({ error: 'There is no uploaded source to scan for this project.' });
      }

      return reply.code(201).send({
        scan: summary.scan,
        counts: summary.counts,
        findings: summary.findings.slice(0, 100),
        sbom: summary.sbom,
        coverage: summary.coverage,
      });
    }
  );

  app.get('/security/findings', auth, async (req, reply) => {
    const query = req.query as { projectId?: string; status?: string; severity?: string; kind?: string; limit?: string; bucket?: string; sort?: string };
    const bucket = query.bucket ? query.bucket.split(',').map((b) => b.trim()).filter(Boolean) : undefined;
    if (bucket && !bucket.every((b) => (BUCKET_NAMES as readonly string[]).includes(b))) {
      return reply.code(400).send({ error: `bucket must be a comma-separated list of ${BUCKET_NAMES.join(', ')}` });
    }
    if (query.sort && query.sort !== 'risk' && query.sort !== 'severity') {
      return reply.code(400).send({ error: 'sort must be risk or severity' });
    }
    const findings = await listFindings(req.user.tenantId, {
      projectId: query.projectId,
      status: query.status ? (query.status.split(',') as FindingStatus[]) : undefined,
      severity: query.severity ? query.severity.split(',') : undefined,
      kind: query.kind,
      limit: Number(query.limit) || 200,
      bucket: bucket as BucketName[] | undefined,
      sort: query.sort as 'risk' | 'severity' | undefined,
    });
    return { findings, counts: countBy(findings) };
  });

  /** Why a finding has the priority it has: the bucket, the score, every input and how the bucket changed. */
  app.get('/security/findings/:id/risk', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const finding = await getFinding(req.user.tenantId, id);
    if (!finding) return reply.code(404).send({ error: 'Not found' });
    const detail = await getRiskDetail(req.user.tenantId, id);
    return { ...detail, v1: finding.risk };
  });

  /** One finding with everything the page shows: verifications, proposals, the endpoint and its recent requests. */
  app.get('/security/findings/:id', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const finding = await getFinding(req.user.tenantId, id);
    if (!finding) return reply.code(404).send({ error: 'Not found' });
    const detail = await findingDetail(req.user.tenantId, finding);
    return { finding, ...detail };
  });

  app.patch(
    '/security/findings/:id/status',
    { preHandler: [app.authenticate, app.authorize('finding.write')] },
    async (req, reply) => {
      const { id } = req.params as { id: string };
      const body = (req.body ?? {}) as { status?: string; reason?: string; acceptedUntil?: string; reasonClass?: string; suggestionId?: string };

      if (!body.status || !STATUSES.includes(body.status as FindingStatus)) {
        return reply.code(400).send({ error: `status must be one of ${STATUSES.join(', ')}` });
      }
      if (body.reasonClass !== undefined && body.reasonClass !== '' && !(REASON_CLASSES as readonly string[]).includes(body.reasonClass)) {
        return reply.code(400).send({ error: `reasonClass must be one of ${REASON_CLASSES.join(', ')}` });
      }

      try {
        const finding = await changeFindingStatus({
          tenantId: req.user.tenantId,
          userId: req.user.id,
          findingId: id,
          status: body.status as FindingStatus,
          reason: body.reason,
          acceptedUntil: body.acceptedUntil,
        });

        // 04 VERDICT-MEMORY (P2, 22 October 2026): the decision is remembered on the finding's signature.
        // Behind its flag and a savepoint: a failure there is reported, and never undoes the decision.
        if (!algorithmEnabled('verdict-memory')) return { finding };
        const captured = await withSavepoint('verdict', () =>
          captureVerdict({
            tenantId: req.user.tenantId,
            projectId: finding.projectId,
            findingId: id,
            status: finding.status,
            reasonClass: body.reasonClass || null,
            reason: finding.statusReason,
            acceptedUntil: finding.acceptedUntil,
            userId: req.user.id,
            role: req.user.role,
            suggestionId: body.suggestionId || null,
          })
        );
        return { finding, verdict: captured.ok ? captured.value : { captured: false, error: captured.error.message } };
      } catch (error) {
        if (error instanceof StatusChangeError) return reply.code(error.status).send({ error: error.message });
        throw error;
      }
    }
  );

  /** Acceptances that have run out. A scheduler calls this; it is safe to call at any time. */
  app.post('/security/findings/expire-acceptances', { preHandler: [app.authenticate, app.authorize('finding.write')] }, async (req) => {
    const expired = await expireAcceptedRisks(req.user.tenantId);
    return { expired };
  });

  /** What a pull request would be told about this set of files, without touching GitHub. */
  app.post('/security/projects/:id/preview-pr', { preHandler: [app.authenticate, app.authorize('scan.run')] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { headSha?: string; files?: Record<string, string> };
    if (!body.files || typeof body.files !== 'object') {
      return reply.code(400).send({ error: 'files required: a map of path to contents' });
    }

    const { findings } = analyseFiles({
      tenantId: req.user.tenantId,
      projectId: id,
      commitSha: body.headSha ?? 'a'.repeat(40),
      trigger: 'pull_request',
      files: body.files,
    });
    const baseline = await baselineFingerprints(req.user.tenantId, id);

    return {
      feedback: buildPullRequestFeedback({
        headSha: body.headSha ?? 'a'.repeat(40),
        findings,
        baseline,
      }),
    };
  });

  /**
   * The GitHub webhook. No session, no tenant: the signature is what makes this trustworthy, and
   * the installation says which tenant the event belongs to.
   */
  app.post('/webhooks/github', { config: { noTenantScope: true } }, async (req, reply) => {
    const secret = process.env.GITHUB_WEBHOOK_SECRET ?? '';
    const signature = req.headers['x-hub-signature-256'] as string | undefined;
    const event = (req.headers['x-github-event'] as string | undefined) ?? '';
    const deliveryId = (req.headers['x-github-delivery'] as string | undefined) ?? '';
    const raw = typeof req.body === 'string' ? req.body : JSON.stringify(req.body ?? {});

    const verified = verifySignature(raw, signature, secret);
    if (!verified.ok) return reply.code(401).send({ error: 'Unauthorized', detail: verified.reason });

    const fresh = await claimDelivery(deliveryId, event);
    if (!fresh) return reply.code(200).send({ ok: true, note: 'this delivery was already handled' });

    const intent = interpret(event, typeof req.body === 'string' ? JSON.parse(req.body) : req.body);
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

      const { q1, exec } = await import('../db/client');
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
      const { nanoid } = await import('nanoid');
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

function countBy(findings: ReadonlyArray<{ severity: string; status: string; kind: string; riskV2?: { bucket: string } | null }>) {
  const bySeverity: Record<string, number> = {};
  const byStatus: Record<string, number> = {};
  const byKind: Record<string, number> = {};
  const byBucket: Record<string, number> = {};
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
    byStatus[f.status] = (byStatus[f.status] ?? 0) + 1;
    byKind[f.kind] = (byKind[f.kind] ?? 0) + 1;
    const bucket = f.riskV2?.bucket ?? 'unscored';
    byBucket[bucket] = (byBucket[bucket] ?? 0) + 1;
  }
  return { total: findings.length, bySeverity, byStatus, byKind, byBucket };
}
