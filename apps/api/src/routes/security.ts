/**
 * The Phase 1 surface: scans, findings and the GitHub webhook.
 *
 * Every route below runs inside the per-request tenant transaction, so an identifier from another
 * tenant finds nothing rather than someone else's data. The webhook is the exception, and says so:
 * it arrives before any tenant is known, is verified by its signature, and opens its own scope.
 */
import type { FastifyInstance, FastifyReply } from 'fastify';
import { q1, withSavepoint } from '../db/client';
import { analyseFiles } from '../services/scan/pipeline';
import { scanUploadedProject } from '../services/scan/projectScan';
import { buildPullRequestFeedback } from '../services/github/checks';
import {
  changeFindingStatus,
  getFinding,
  getScan,
  listDependencies,
  listFindings,
  listScans,
  StatusChangeError,
  baselineFingerprints,
  expireAcceptedRisks,
  type FindingStatus,
  type ScanRecord,
} from '../services/scan/store';
import { toCycloneDx, type SbomVulnerabilityInput } from '../services/scan/dependencies';
import { buildCatalogue } from '../services/scan/catalogue';
import { findingDetail } from '../services/scan/findingDetail';
import { BUCKET_NAMES, type BucketName } from '../services/risk/engine';
import { algorithmEnabled } from '../services/algorithms/settings';
import { captureVerdict, REASON_CLASSES } from '../services/algorithms/verdicts/capture';
import { getRiskDetail } from '../services/risk/service';
import { reachEnabled } from '../services/reach/assess';
import { findingReachability, projectSource } from '../services/reach/read';
import { latestTriage, recordTriageFeedback, runAdviceTriage } from '../services/triage/service';
import {
  enqueueFixAttempt,
  FixAttemptError,
  listFixAttempts,
} from '../services/fixes/fixAttempts';
import { EntitlementError, requireEntitlement } from '../services/billing/entitlements';

const STATUSES: FindingStatus[] = [
  'open',
  'confirmed',
  'false_positive',
  'accepted_risk',
  'fixed',
  'fixed_pending_verification',
];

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

  app.get('/security/scans/:id/sbom', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const scan = await getScan(req.user.tenantId, id);
    if (!scan) return reply.code(404).send({ error: 'Not found' });
    const project = await q1<{ name: string }>('SELECT name FROM projects WHERE id = $1 AND tenant_id = $2', [
      scan.projectId,
      req.user.tenantId,
    ]);
    return sendScanSbom(reply, req.user.tenantId, scan, project?.name ?? scan.projectId);
  });

  app.get('/security/projects/:id/sbom', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const project = await q1<{ id: string; name: string }>('SELECT id, name FROM projects WHERE id = $1 AND tenant_id = $2', [
      id,
      req.user.tenantId,
    ]);
    if (!project) return reply.code(404).send({ error: 'Not found' });
    const scans = await listScans(req.user.tenantId, project.id, 10);
    const latest = scans.find((s) => s.status === 'completed') ?? scans[0];
    if (!latest) return reply.code(404).send({ error: 'No scan found for this project yet.' });
    return sendScanSbom(reply, req.user.tenantId, latest, project.name);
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
    const query = req.query as { projectId?: string; status?: string; severity?: string; lifecycle?: string; kind?: string; limit?: string; bucket?: string; sort?: string };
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
      lifecycle: query.lifecycle ? query.lifecycle.split(',').map((s) => s.trim()).filter(Boolean) : undefined,
      kind: query.kind,
      limit: Number(query.limit) || 200,
      bucket: bucket as BucketName[] | undefined,
      sort: query.sort as 'risk' | 'severity' | undefined,
    });
    return { findings, counts: countBy(findings), reachEnabled: reachEnabled() };
  });

  /** Why a finding has the priority it has: the bucket, the score, every input and how the bucket changed. */
  app.get('/security/findings/:id/risk', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const finding = await getFinding(req.user.tenantId, id);
    if (!finding) return reply.code(404).send({ error: 'Not found' });
    const detail = await getRiskDetail(req.user.tenantId, id);
    return { ...detail, v1: finding.risk };
  });

  /** Advice-only triage suggestion (WP-2.5). Never changes finding status. */
  app.get('/security/findings/:id/triage', auth, async (req, reply) => {
    const finding = await getFinding(req.user.tenantId, (req.params as { id: string }).id);
    if (!finding) return reply.code(404).send({ error: 'Not found' });
    const suggestion = await latestTriage(finding.id);
    return { suggestion };
  });

  app.post('/security/findings/:id/triage', auth, async (req, reply) => {
    const finding = await getFinding(req.user.tenantId, (req.params as { id: string }).id);
    if (!finding) return reply.code(404).send({ error: 'Not found' });
    // WP-2.5: gated advice-only path; never changes finding status.
    const suggestion = await runAdviceTriage({
      tenantId: req.user.tenantId,
      projectId: finding.projectId,
      userId: req.user.id,
      finding,
    });
    return reply.code(201).send({ suggestion });
  });

  app.post('/security/findings/:id/triage/feedback', auth, async (req, reply) => {
    const finding = await getFinding(req.user.tenantId, (req.params as { id: string }).id);
    if (!finding) return reply.code(404).send({ error: 'Not found' });
    const body = (req.body ?? {}) as { suggestionId?: string; feedback?: string };
    if (!body.suggestionId || (body.feedback !== 'agree' && body.feedback !== 'disagree')) {
      return reply.code(400).send({ error: 'suggestionId and feedback (agree|disagree) are required' });
    }
    const latest = await latestTriage(finding.id);
    if (!latest || latest.id !== body.suggestionId) return reply.code(404).send({ error: 'Not found' });
    const suggestion = await recordTriageFeedback(body.suggestionId, body.feedback);
    return { suggestion };
  });

  /** Enqueue a worker-owned fix_attempt (WP-2.6/2.7). Does not open a PR. */
  app.post('/security/findings/:id/fix-attempts', auth, async (req, reply) => {
    const finding = await getFinding(req.user.tenantId, (req.params as { id: string }).id);
    if (!finding) return reply.code(404).send({ error: 'Not found' });
    const body = (req.body ?? {}) as { idempotencyKey?: string };
    try {
      await requireEntitlement(req.user.tenantId, 'fix_pr');
      const result = await enqueueFixAttempt({
        tenantId: req.user.tenantId,
        projectId: finding.projectId,
        findingId: finding.id,
        idempotencyKey: body.idempotencyKey,
      });
      return reply.code(result.replayed ? 200 : 201).send({
        attempt: result.attempt,
        jobId: result.jobId || null,
        replayed: result.replayed,
      });
    } catch (error) {
      if (error instanceof EntitlementError) {
        return reply.code(error.status).send({ error: error.message, code: error.code, plan: error.plan, feature: error.feature });
      }
      if (error instanceof FixAttemptError) {
        return reply.code(error.status).send({ error: error.message, code: error.code });
      }
      throw error;
    }
  });

  app.get('/security/findings/:id/fix-attempts', auth, async (req, reply) => {
    const finding = await getFinding(req.user.tenantId, (req.params as { id: string }).id);
    if (!finding) return reply.code(404).send({ error: 'Not found' });
    const attempts = await listFixAttempts(req.user.tenantId, finding.id);
    return { attempts };
  });

  app.get('/security/findings/:id/reachability', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const finding = await getFinding(req.user.tenantId, id);
    if (!finding) return reply.code(404).send({ error: 'Not found' });
    return findingReachability(req.user.tenantId, id);
  });

  /** One Python file of a project's scanned source, for a hop of a call path. Plain text, never rendered as HTML. */
  app.get('/security/projects/:id/source', auth, async (req, reply) => {
    const { id } = req.params as { id: string };
    const { path: relPath, line } = req.query as { path?: string; line?: string };
    const result = await projectSource(req.user.tenantId, id, relPath ?? '');
    if (!result.ok) return reply.code(result.status).send({ error: result.reason });
    const highlight = line !== undefined && /^\d+$/.test(line) ? Number(line) : null;
    return { path: relPath, text: result.text, bytes: result.bytes, line: highlight };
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

async function sendScanSbom(reply: FastifyReply, tenantId: string, scan: ScanRecord, projectName: string) {
  const [dependencies, depFindings] = await Promise.all([
    listDependencies(tenantId, scan.id),
    listFindings(tenantId, { scanId: scan.id, kind: 'dependency', limit: 1000 }),
  ]);

  const severities = new Set(['critical', 'high', 'medium', 'low', 'info']);
  const sbomStatuses = new Set<NonNullable<SbomVulnerabilityInput['status']>>([
    'open',
    'confirmed',
    'false_positive',
    'accepted_risk',
    'fixed',
  ]);
  const vulnerabilities: SbomVulnerabilityInput[] = depFindings.map((f) => {
    const extra = f.extra ?? {};
    const sev = severities.has(f.severity) ? (f.severity as SbomVulnerabilityInput['severity']) : 'unknown';
    // CycloneDX analysis omits verification-pending; treat as still open.
    const status = sbomStatuses.has(f.status as NonNullable<SbomVulnerabilityInput['status']>)
      ? (f.status as NonNullable<SbomVulnerabilityInput['status']>)
      : 'open';
    return {
      id: typeof extra.advisoryId === 'string' && extra.advisoryId ? extra.advisoryId : f.ruleId,
      aliases: Array.isArray(extra.aliases) ? extra.aliases.filter((x): x is string => typeof x === 'string') : [],
      severity: sev,
      cvss: typeof extra.cvss === 'number' ? extra.cvss : null,
      cwes: f.cwe,
      description: f.message,
      recommendation: f.remediation,
      packageName: typeof extra.package === 'string' ? extra.package : undefined,
      packageVersion: typeof extra.version === 'string' ? extra.version : undefined,
      ecosystem: typeof extra.ecosystem === 'string' ? extra.ecosystem : undefined,
      manifest: f.occurrence?.path,
      status,
    };
  });

  const bom = toCycloneDx(dependencies, {
    projectName,
    projectVersion: scan.commitSha.slice(0, 12),
    timestamp: scan.finishedAt ?? scan.createdAt,
    vulnerabilities,
  });

  const safeSlug = projectName.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'project';
  const shortSha = scan.commitSha.slice(0, 7);
  reply.header('Content-Type', 'application/vnd.cyclonedx+json; charset=utf-8');
  reply.header('Content-Disposition', `attachment; filename="${safeSlug}-${shortSha}-sbom.cdx.json"`);
  reply.header('X-Content-Type-Options', 'nosniff');
  return reply.send(JSON.stringify(bom, null, 2));
}
