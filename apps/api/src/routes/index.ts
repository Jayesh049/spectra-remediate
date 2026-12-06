import fs from 'fs';
import path from 'path';
import type { FastifyInstance, FastifyReply } from 'fastify';
import { ingestZipFile, removeTree, uploadStagingDir } from '../services/ingest';
import { UnsafeArchiveError } from '../services/scan/limits';
import { receiveUpload, uploadCapacity, UploadRefused } from '../services/uploadIntake';
import { exec, q, q1, getArtifactsDir } from '../db/client';
import { writeAudit, listAuditExport, searchAudit } from '../services/audit';
import { buildComplianceSummary } from '../services/complianceSummary';
import { detectStack, walkFiles } from '../services/stack';
import { runSastScan, runDastHints, toFindingRow } from '../services/scanner';
import { buildCodebaseReview } from '../services/review';
import { createAiTriagePhaseReviewer, runFindingTriage } from '../services/ai/triagePhase';
import { createFixBundle, createPrDescriptors, openFindingPullRequest } from '../services/remediate';
import { decideFinding, reopenFinding } from '../services/findingDecisions';
import { WorkflowError } from '../services/remediation/errors';
import { EntitlementError, requireEntitlement } from '../services/billing/entitlements';

/** A refusal with its own status and words; anything else is a plain 400 as before. */
function sendFindingError(reply: FastifyReply, e: unknown) {
  if (e instanceof EntitlementError) {
    return reply.code(e.status).send({ error: e.message, code: e.code, plan: e.plan, feature: e.feature });
  }
  if (e instanceof WorkflowError) return reply.code(e.status).send({ error: e.message, code: e.code });
  return reply.code(400).send({ error: e instanceof Error ? e.message : String(e) });
}
import { createVariantBundles, runLocalVariantVerify } from '../services/variantBundles';
import { runVerification } from '../services/verify';
import { DEFAULT_PHASE_REVIEWERS } from '../services/review/phases';
import {
  connectGithubRepo,
  getGithubOnboardingInfo,
  recordGithubInstallation,
} from '../services/github';
import { resolveAppCredentials } from '../services/github/appConfig';
import { serializeBundle, serializeFinding, serializeProject } from '../serializers';
import { rescoreProject } from '../services/risk/service';
import { deleteProject, freeProjectSpace, removalSummary, RemovalError } from '../services/projects/removal';
import { hostRunSetting, setHostRun } from '../services/projects/hostRun';
import { ProjectWorkspace } from '../services/remediation/workspace';
import { findIisTools, frameworkWebApp } from '../verification/iisExpressRunner';
import { registerScimRoutes } from './scim';

/** A removal refusal is an answer the console shows; anything else stays a server error. */
async function handleRemoval(reply: FastifyReply, fn: () => Promise<unknown>) {
  try {
    return await fn();
  } catch (error) {
    if (error instanceof RemovalError) return reply.code(error.status).send({ error: error.message, code: error.code });
    throw error;
  }
}

export async function registerRoutes(app: FastifyInstance) {
  app.get('/health', async () => ({ ok: true, service: 'aisecurity-api' }));

  app.get('/posture', { preHandler: [app.authenticate] }, async (req) => {
    const tenantId = req.user.tenantId;
    const tenant = await q1(`SELECT id, name, slug FROM tenants WHERE id = $1`, [tenantId]) as any;
    const findings = await q(`SELECT status, severity, type FROM findings WHERE tenant_id = $1`, [tenantId]) as any[];
    const projects = await q(`SELECT id, name, stack_backend, stack_frontend FROM projects WHERE tenant_id = $1`, [tenantId]) as any[];
    const openPerProject = await q<{ project_id: string; c: string }>(
      `SELECT project_id, COUNT(*)::int AS c FROM findings
        WHERE tenant_id = $1 AND status NOT IN ('verified_fixed','dismissed')
        GROUP BY project_id`,
      [tenantId]
    );
    const openByProject = new Map(openPerProject.map((r) => [r.project_id, Number(r.c)]));
    const open = findings.filter((f) => ['open', 'pr_opened', 'bundle_ready', 'verification_failed'].includes(f.status)).length;
    const verified = findings.filter((f) => f.status === 'verified_fixed').length;
    const critical = findings.filter((f) => f.severity === 'critical' && f.status !== 'verified_fixed' && f.status !== 'dismissed').length;
    const total = findings.length || 1;
    const postureScore = Math.round(100 * (1 - (open * 0.7 + critical * 0.3) / Math.max(total, 1)));
    const clamped = Math.max(0, Math.min(100, postureScore));

    return {
      tenant: tenant
        ? { id: tenant.id, name: tenant.name, slug: tenant.slug }
        : { id: tenantId, name: 'Tenant', slug: '' },
      postureScore: clamped,
      open,
      verified,
      critical,
      bySeverity: ['critical', 'high', 'medium', 'low'].map((s) => ({
        severity: s,
        count: findings.filter((f) => f.severity === s).length,
      })),
      byStatus: findings.reduce((acc: Record<string, number>, f) => {
        acc[f.status] = (acc[f.status] || 0) + 1;
        return acc;
      }, {}),
      projects: projects.map((p) => ({
        id: p.id,
        name: p.name,
        stack: { backend: p.stack_backend, frontend: p.stack_frontend },
        openFindings: openByProject.get(p.id) ?? 0,
      })),
    };
  });

  app.get('/projects', { preHandler: [app.authenticate] }, async (req) => {
    const rows = await q(`SELECT * FROM projects WHERE tenant_id = $1 ORDER BY created_at DESC`, [req.user.tenantId]);
    return { projects: rows.map(serializeProject) };
  });

  app.get('/projects/:id', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const row = await q1(`SELECT * FROM projects WHERE id = $1 AND tenant_id = $2`, [id, req.user.tenantId]);
    if (!row) return reply.code(404).send({ error: 'Not found' });
    return { project: serializeProject(row) };
  });

  // What clearing out this project would take with it. Reads only.
  app.get('/projects/:id/removal', { preHandler: [app.authenticate] }, async (req, reply) =>
    handleRemoval(reply, async () => ({ removal: await removalSummary(req.user.tenantId, (req.params as { id: string }).id) }))
  );

  // Remove the uploaded files, keep the findings and the history.
  app.post('/projects/:id/free-space', { preHandler: [app.authenticate, app.authorize('project.delete')] }, async (req, reply) =>
    handleRemoval(reply, async () => {
      const { id } = req.params as { id: string };
      const body = (req.body ?? {}) as { confirm?: unknown };
      const { summary, freedBytes } = await freeProjectSpace(req.user.tenantId, id, req.user.id, body.confirm);
      return { freed: { bytes: freedBytes, files: summary.files.count }, findingsKept: summary.records.findings };
    })
  );

  // Remove the project and everything that belongs to it. This cannot be undone.
  app.delete('/projects/:id', { preHandler: [app.authenticate, app.authorize('project.delete')] }, async (req, reply) =>
    handleRemoval(reply, async () => {
      const { id } = req.params as { id: string };
      const body = (req.body ?? {}) as { confirm?: unknown };
      return { deleted: await deleteProject(req.user.tenantId, id, req.user.id, body.confirm) };
    })
  );

  // Whether SPECTRA may run this project's Windows application here (IIS Express), and whether it can.
  app.get('/projects/:id/host-run', { preHandler: [app.authenticate] }, async (req, reply) =>
    handleRemoval(reply, async () => {
      const { id } = req.params as { id: string };
      await removalSummary(req.user.tenantId, id); // 404 for a project that is not this tenant's
      const files = new ProjectWorkspace(req.user.tenantId, id).hasSource() ? new ProjectWorkspace(req.user.tenantId, id).readSources() : {};
      const app = frameworkWebApp(files);
      const tools = app ? await findIisTools() : null;
      return {
        hostRun: {
          ...(await hostRunSetting(req.user.tenantId, id)),
          applies: Boolean(app),
          tools: tools ? { iisExpress: Boolean(tools.iisExpress), msbuild: Boolean(tools.msbuild), missing: tools.missing } : null,
        },
      };
    })
  );

  // Allow or stop it. Owners and admins only, and written to the audit log.
  app.put('/projects/:id/host-run', { preHandler: [app.authenticate, app.authorize('project.host_run')] }, async (req, reply) =>
    handleRemoval(reply, async () => {
      const { id } = req.params as { id: string };
      const body = (req.body ?? {}) as { allow?: unknown };
      if (typeof body.allow !== 'boolean') return reply.code(400).send({ error: 'Send { "allow": true } or { "allow": false }.', code: 'ALLOW_REQUIRED' });
      await removalSummary(req.user.tenantId, id);
      return { hostRun: await setHostRun(req.user.tenantId, id, req.user.id, body.allow) };
    })
  );

  app.get('/projects/:id/remediation-graph', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const project = await q1(`SELECT * FROM projects WHERE id = $1 AND tenant_id = $2`, [id, req.user.tenantId]);
    if (!project) return reply.code(404).send({ error: 'Not found' });

    const findings = await q(`SELECT * FROM findings WHERE project_id = $1 AND tenant_id = $2 ORDER BY created_at DESC`, [id, req.user.tenantId]) as any[];

    const bundles = await q(`SELECT * FROM fix_bundles WHERE project_id = $1 AND tenant_id = $2 ORDER BY created_at DESC`, [id, req.user.tenantId]) as any[];

    const diffsByFile: Record<
      string,
      { summary: string; unifiedDiff: string; findingIds: string[] }
    > = {};

    for (const b of bundles) {
      const changes = JSON.parse(b.files_changed_json || '[]') as Array<{
        path: string;
        summary: string;
        unifiedDiff: string;
        findingIds: string[];
      }>;
      for (const c of changes) {
        if (!diffsByFile[c.path]) {
          diffsByFile[c.path] = {
            summary: c.summary,
            unifiedDiff: c.unifiedDiff,
            findingIds: [...(c.findingIds || [])],
          };
        } else {
          const existing = diffsByFile[c.path];
          for (const fid of c.findingIds || []) {
            if (!existing.findingIds.includes(fid)) existing.findingIds.push(fid);
          }
          if (!existing.unifiedDiff && c.unifiedDiff) {
            existing.unifiedDiff = c.unifiedDiff;
            existing.summary = c.summary;
          }
        }
      }
    }

    const nodes: Array<{
      id: string;
      kind: 'finding' | 'file';
      label: string;
      status?: string;
      cweId?: string;
      type?: string;
      severity?: string;
    }> = [];
    const edges: Array<{ from: string; to: string }> = [];

    for (const f of findings) {
      const fid = `finding:${f.id}`;
      nodes.push({
        id: fid,
        kind: 'finding',
        label: `${f.type.toUpperCase()} (${f.cwe_id})`,
        status: f.status,
        cweId: f.cwe_id,
        type: f.type,
        severity: f.severity,
      });

      const linkedPaths = new Set<string>();
      for (const [pathKey, diff] of Object.entries(diffsByFile)) {
        if (diff.findingIds.includes(f.id)) linkedPaths.add(pathKey);
      }
      if (linkedPaths.size === 0 && f.file) linkedPaths.add(f.file);

      for (const pathKey of linkedPaths) {
        const fileNodeId = `file:${pathKey}`;
        if (!nodes.some((n) => n.id === fileNodeId)) {
          nodes.push({
            id: fileNodeId,
            kind: 'file',
            label: pathKey,
            status: ['verified_fixed', 'bundle_ready', 'pr_opened'].includes(f.status)
              ? 'fixed'
              : 'open',
          });
        }
        edges.push({ from: fid, to: fileNodeId });
      }
    }

    const hubs = findings.map((f) => {
      const fileChanges = Object.entries(diffsByFile)
        .filter(([, d]) => d.findingIds.includes(f.id))
        .map(([pathKey, d]) => ({
          path: pathKey,
          findingIds: d.findingIds,
          summary: d.summary,
          unifiedDiff: d.unifiedDiff,
        }));
      if (!fileChanges.length && f.file) {
        fileChanges.push({
          path: f.file,
          findingIds: [f.id],
          summary: 'Pending remediation',
          unifiedDiff: '',
        });
      }
      return {
        finding: serializeFinding(f),
        fileChanges,
      };
    });

    return {
      project: serializeProject(project),
      findings: findings.map(serializeFinding),
      nodes,
      edges,
      diffsByFile,
      hubs,
    };
  });

  /** How big an upload the server can take now (limit and disk). The console asks before sending. */
  app.get('/uploads/capacity', { preHandler: [app.authenticate] }, async () => uploadCapacity());

  // Creating a project needs project.write and running a scan needs scan.run, as on /security/projects/:id/scan (8 Oct 2026: a viewer could do both).
  app.post('/projects/upload', { preHandler: [app.authenticate, app.authorize('project.write')] }, async (req, reply) => {
    // Streamed to disk as it arrives (up to 10 GB), then unpacked by the hardened extractor. Shared
    // with the remediation workflow so both uploads behave identically.
    const staging = uploadStagingDir(req.user.tenantId);
    try {
      const upload = await receiveUpload(req, staging, { archiveField: () => true, folders: false });
      if (upload.kind !== 'zip') return reply.code(400).send({ error: 'ZIP file required' });
      const name = (upload.fields.name ?? '').trim().slice(0, 120) || upload.filename.replace(/\.zip$/i, '') || 'Uploaded project';
      const stagingUrl = upload.fields.stagingUrl?.trim() || null;
      const projectId = await ingestZipFile({ tenantId: req.user.tenantId, actorUserId: req.user.id, name, stagingUrl, zipPath: upload.zipPath });
      return { project: serializeProject(await q1(`SELECT * FROM projects WHERE id = $1`, [projectId])) };
    } catch (error) {
      if (error instanceof UploadRefused) return reply.code(error.status).send({ error: error.message, code: error.code });
      if (error instanceof UnsafeArchiveError) {
        const status = error.code === 'no_space' ? 507 : error.code === 'archive_too_large' ? 413 : 422;
        return reply.code(status).send({ error: `The ZIP was not accepted: ${error.message}.`, code: error.code.toUpperCase() });
      }
      throw error;
    } finally {
      removeTree(staging);
    }
  });

  app.post('/projects/:id/scan', { preHandler: [app.authenticate, app.authorize('scan.run')] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const project = await q1(`SELECT * FROM projects WHERE id = $1 AND tenant_id = $2`, [id, req.user.tenantId]) as any;
    if (!project) return reply.code(404).send({ error: 'Not found' });

    const extractDir = path.join(getArtifactsDir(), req.user.tenantId, id, 'src');
    if (!fs.existsSync(extractDir)) {
      return reply.code(400).send({ error: 'No source on disk. Upload a ZIP or sync from Git first.' });
    }

    const files = walkFiles(extractDir);
    const stack = detectStack(files);
    await exec(`UPDATE projects SET stack_backend = $1, stack_frontend = $2, updated_at = $3 WHERE id = $4`, [stack.backend, stack.frontend, new Date().toISOString(), id]);

    const sast = runSastScan(files, stack);
    const dast = runDastHints(sast, project.staging_url);
    const raw = [...sast, ...dast];

    const created = [];
    for (const r of raw) {
      const row = toFindingRow(r, {
        tenantId: req.user.tenantId,
        projectId: id,
        deliveryMode: project.delivery_mode,
        stack,
      });
      await exec(
        `INSERT INTO findings (
          id, tenant_id, project_id, delivery_mode, type, severity, cwe_id, title, description,
          file, line, endpoint, payload_used, stack_backend, stack_frontend, source, status,
          pr_url, bundle_id, evidence_urls, needs_extra_review, ai_meta_json, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24)`,
        [
          row.id, row.tenant_id, row.project_id, row.delivery_mode, row.type, row.severity, row.cwe_id,
          row.title, row.description, row.file, row.line, row.endpoint, row.payload_used, row.stack_backend,
          row.stack_frontend, row.source, row.status, row.pr_url, row.bundle_id, row.evidence_urls,
          row.needs_extra_review, row.ai_meta_json, row.created_at, row.updated_at,
        ]
      );
      created.push(row);
    }

    // Layer A1 — soft triage (heuristic always; LLM when flagged). Fail-closed on errors.
    try {
      const byId = await runFindingTriage(created, files, { tenantId: req.user.tenantId, projectId: id, userId: req.user.id });
      const now = new Date().toISOString();
      for (const row of created) {
        const meta = byId.get(row.id);
        if (!meta) continue;
        row.ai_meta_json = JSON.stringify(meta);
        await exec(
          `UPDATE findings SET ai_meta_json = $1,
             needs_extra_review = CASE WHEN $2 = 1 THEN 1 ELSE needs_extra_review END,
             updated_at = $3
            WHERE id = $4 AND tenant_id = $5`,
          [row.ai_meta_json, meta.likelyFalsePositive ? 1 : 0, now, row.id, req.user.tenantId]
        );
      }
      await writeAudit({
        tenantId: req.user.tenantId,
        actorUserId: req.user.id,
        action: 'ai.triage.completed',
        resourceType: 'project',
        resourceId: id,
        metadata: {
          count: created.length,
          provider: byId.values().next().value?.provider || 'none',
        },
      });
    } catch {
      /* scan results remain valid without AI */
    }

    await writeAudit({
      tenantId: req.user.tenantId,
      actorUserId: req.user.id,
      action: 'scan.completed',
      resourceType: 'project',
      resourceId: id,
      metadata: { count: created.length, stack },
    });

    return { findings: created.map(serializeFinding), stack };
  });

  /** Architecture + line-by-line review (does not alter scan/remediate flow) */
  app.get('/projects/:id/codebase-review', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const project = await q1(`SELECT * FROM projects WHERE id = $1 AND tenant_id = $2`, [id, req.user.tenantId]);
    if (!project) return reply.code(404).send({ error: 'Not found' });
    try {
      const findingRows = await q(`SELECT file, line, ai_meta_json FROM findings WHERE project_id = $1 AND tenant_id = $2 AND file IS NOT NULL`, [id, req.user.tenantId]) as Array<{ file: string; line: number | null; ai_meta_json: string }>;

      const metasByKey = new Map<string, import('@aisecurity/ai-triage').AiFindingMeta>();
      for (const f of findingRows) {
        try {
          const meta = JSON.parse(f.ai_meta_json || '{}');
          if (meta && typeof meta.confidence === 'number') {
            metasByKey.set(`${f.file}:${f.line || 1}`, meta);
          }
        } catch {
          /* ignore bad meta */
        }
      }

      const phaseReviewers = [...DEFAULT_PHASE_REVIEWERS, createAiTriagePhaseReviewer(metasByKey)];
      const review = buildCodebaseReview({
        tenantId: req.user.tenantId,
        projectId: id,
        phaseReviewers,
      });
      return { review };
    } catch (e: any) {
      return reply.code(400).send({ error: e.message || 'Review failed' });
    }
  });

  app.get('/findings', { preHandler: [app.authenticate] }, async (req) => {
    const filter = req.query as { projectId?: string; status?: string; severity?: string };
    let sql = `SELECT * FROM findings WHERE tenant_id = $1`;
    const params: any[] = [req.user.tenantId];
    if (filter.projectId) {
      params.push(filter.projectId);
      sql += ` AND project_id = $${params.length}`;
    }
    if (filter.status) {
      params.push(filter.status.split(',').map((s) => s.trim()).filter(Boolean));
      sql += ` AND status = ANY($${params.length}::text[])`;
    }
    if (filter.severity) {
      params.push(filter.severity.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));
      sql += ` AND severity = ANY($${params.length}::text[])`;
    }
    sql += ` ORDER BY created_at DESC`;
    const rows = await q(sql, params);
    return { findings: rows.map(serializeFinding) };
  });

  app.get('/findings/:id', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const row = await q1(`SELECT * FROM findings WHERE id = $1 AND tenant_id = $2`, [id, req.user.tenantId]);
    if (!row) return reply.code(404).send({ error: 'Not found' });
    return { finding: serializeFinding(row) };
  });

  app.post('/projects/:id/remediate/bundle', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body || {}) as { findingIds?: string[] };
    try {
      const result = await createFixBundle({
        tenantId: req.user.tenantId,
        projectId: id,
        findingIds: body.findingIds,
        actorUserId: req.user.id,
      });
      await writeAudit({
        tenantId: req.user.tenantId,
        actorUserId: req.user.id,
        action: 'bundle.created',
        resourceType: 'fix_bundle',
        resourceId: result.bundleId,
        metadata: { projectId: id, files: result.filesChanged.length },
      });
      const row = await q1(`SELECT * FROM fix_bundles WHERE id = $1`, [result.bundleId]);
      return { bundle: serializeBundle(row) };
    } catch (e: any) {
      return sendFindingError(reply, e);
    }
  });

  app.post('/projects/:id/remediate/variants', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body || {}) as { findingIds?: string[] };
    try {
      const result = await createVariantBundles({
        tenantId: req.user.tenantId,
        projectId: id,
        findingIds: body.findingIds,
      });
      await writeAudit({
        tenantId: req.user.tenantId,
        actorUserId: req.user.id,
        action: 'variants.created',
        resourceType: 'fix_bundle',
        resourceId: result.setId,
        metadata: { projectId: id, count: result.variants.length },
      });
      return result;
    } catch (e: any) {
      return reply.code(400).send({ error: e.message });
    }
  });

  app.get('/projects/:id/variants/:setId', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id, setId } = req.params as { id: string; setId: string };
    const manifestPath = path.join(
      getArtifactsDir(),
      req.user.tenantId,
      id,
      `variants-${setId}`,
      'manifest.json'
    );
    if (!fs.existsSync(manifestPath)) return reply.code(404).send({ error: 'Variant set not found' });
    return JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  });

  app.get('/variants/download', { preHandler: [app.authenticate] }, async (req, reply) => {
    const q = req.query as { key?: string };
    if (!q.key) return reply.code(400).send({ error: 'key required' });
    const key = q.key.replace(/\.\./g, '');
    if (!key.startsWith(req.user.tenantId)) return reply.code(403).send({ error: 'Forbidden' });
    const abs = path.join(getArtifactsDir(), key);
    if (!fs.existsSync(abs)) return reply.code(404).send({ error: 'Not found' });
    await writeAudit({
      tenantId: req.user.tenantId,
      actorUserId: req.user.id,
      action: 'variant.downloaded',
      resourceType: 'artifact',
      resourceId: key,
      metadata: {},
    });
    const filename = path.basename(abs);
    reply.header('Content-Disposition', `attachment; filename="${filename}"`);
    return reply.send(fs.createReadStream(abs));
  });

  app.post('/projects/:id/variants/:setId/verify-local', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id, setId } = req.params as { id: string; setId: string };
    const body = (req.body || {}) as { strategyId?: string; baseUrl?: string };
    if (!body.strategyId) return reply.code(400).send({ error: 'strategyId required' });
    try {
      const report = await runLocalVariantVerify({
        tenantId: req.user.tenantId,
        projectId: id,
        setId,
        strategyId: body.strategyId,
        baseUrl: body.baseUrl,
      });
      await writeAudit({
        tenantId: req.user.tenantId,
        actorUserId: req.user.id,
        action: 'variant.verify_local',
        resourceType: 'project',
        resourceId: id,
        metadata: { setId, strategyId: body.strategyId, newman: (report.newman as any)?.passed },
      });
      return { report };
    } catch (e: any) {
      return reply.code(400).send({ error: e.message });
    }
  });

  app.post('/projects/:id/remediate/prs', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body || {}) as { findingIds?: string[] };
    try {
      const prs = await createPrDescriptors({
        tenantId: req.user.tenantId,
        projectId: id,
        findingIds: body.findingIds,
      });
      return { prs };
    } catch (e: any) {
      return sendFindingError(reply, e);
    }
  });

  // One finding as a pull request: a real one for a project connected from GitHub, the descriptor otherwise.
  app.post('/findings/:id/pull-request', { preHandler: [app.authenticate, app.authorize('remediation.run')] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    try {
      await requireEntitlement(req.user.tenantId, 'fix_pr');
      const result = await openFindingPullRequest(req.user.tenantId, req.user.id, id);
      return reply.code(result.mode === 'pull_request' && !result.reused ? 201 : 200).send(result);
    } catch (e: any) {
      return sendFindingError(reply, e);
    }
  });

  app.post('/findings/:id/decision', { preHandler: [app.authenticate, app.authorize('finding.write')] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    try {
      const row = await decideFinding(req.user.tenantId, req.user.id, id, (req.body ?? {}) as { decision?: unknown; reason?: unknown });
      return { finding: serializeFinding(row) };
    } catch (e: any) {
      return sendFindingError(reply, e);
    }
  });

  app.post('/findings/:id/reopen', { preHandler: [app.authenticate, app.authorize('finding.write')] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    try {
      const row = await reopenFinding(req.user.tenantId, req.user.id, id, (req.body ?? {}) as { reason?: unknown });
      return { finding: serializeFinding(row) };
    } catch (e: any) {
      return sendFindingError(reply, e);
    }
  });

  app.get('/bundles', { preHandler: [app.authenticate] }, async (req) => {
    const filter = req.query as { projectId?: string };
    let sql = `SELECT * FROM fix_bundles WHERE tenant_id = $1`;
    const params: any[] = [req.user.tenantId];
    if (filter.projectId) {
      params.push(filter.projectId);
      sql += ` AND project_id = $${params.length}`;
    }
    sql += ` ORDER BY created_at DESC`;
    const rows = await q(sql, params);
    return { bundles: rows.map(serializeBundle) };
  });

  app.get('/bundles/:id', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const row = await q1(`SELECT * FROM fix_bundles WHERE id = $1 AND tenant_id = $2`, [id, req.user.tenantId]);
    if (!row) return reply.code(404).send({ error: 'Not found' });
    return { bundle: serializeBundle(row) };
  });

  app.get('/bundles/:id/download', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const part = (req.query as { part?: string }).part;
    const row = await q1(`SELECT * FROM fix_bundles WHERE id = $1 AND tenant_id = $2`, [id, req.user.tenantId]) as any;
    if (!row) return reply.code(404).send({ error: 'Not found' });
    if (new Date(row.expires_at).getTime() < Date.now()) {
      return reply.code(410).send({ error: 'Bundle expired' });
    }
    const key = part === 'changelog' ? row.changelog_key : row.fixed_artifact_key;
    const full = path.join(getArtifactsDir(), key);
    if (!fs.existsSync(full)) return reply.code(404).send({ error: 'Artifact missing' });

    await writeAudit({
      tenantId: req.user.tenantId,
      actorUserId: req.user.id,
      action: 'bundle.downloaded',
      resourceType: 'fix_bundle',
      resourceId: id,
      metadata: { part: part || 'fixed_zip' },
    });

    const filename = part === 'changelog' ? 'SECURITY_CHANGES.md' : 'remediated-project.zip';
    reply.header('Content-Disposition', `attachment; filename="${filename}"`);
    return reply.send(fs.createReadStream(full));
  });

  app.post('/verify', { preHandler: [app.authenticate] }, async (req, reply) => {
    const body = req.body as { projectId?: string; findingId?: string; previewUrl?: string };
    if (!body.projectId || !body.findingId || !body.previewUrl) {
      return reply.code(400).send({ error: 'projectId, findingId, previewUrl required' });
    }
    try {
      const result = await runVerification({
        tenantId: req.user.tenantId,
        projectId: body.projectId,
        findingId: body.findingId,
        previewUrl: body.previewUrl,
        actorUserId: req.user.id,
      });
      return result;
    } catch (e: any) {
      return reply.code(400).send({ error: e.message });
    }
  });

  /** Webhook Verification Contract (CI posts preview URL) */
  app.post('/webhooks/verification', async (req, reply) => {
    const body = req.body as {
      tenantId?: string;
      projectId?: string;
      findingId?: string;
      previewUrl?: string;
      secret?: string;
    };
    if (!body.tenantId || !body.projectId || !body.findingId || !body.previewUrl) {
      return reply.code(400).send({ error: 'tenantId, projectId, findingId, previewUrl required' });
    }
    // POC: optional shared secret
    if (process.env.VERIFY_WEBHOOK_SECRET && body.secret !== process.env.VERIFY_WEBHOOK_SECRET) {
      return reply.code(401).send({ error: 'Invalid webhook secret' });
    }
    try {
      return await runVerification({
        tenantId: body.tenantId,
        projectId: body.projectId,
        findingId: body.findingId,
        previewUrl: body.previewUrl,
      });
    } catch (e: any) {
      return reply.code(400).send({ error: e.message });
    }
  });

  app.get('/github/onboarding', { preHandler: [app.authenticate] }, async () => getGithubOnboardingInfo());

  app.post('/github/installations', { preHandler: [app.authenticate] }, async (req, reply) => {
    const body = req.body as { installationId?: string; accountLogin?: string };
    if (!body.installationId) return reply.code(400).send({ error: 'installationId required' });
    // An App that can check who installed it does: a typed installation id would skip that check.
    if ((await resolveAppCredentials())?.clientSecret) {
      return reply.code(409).send({ error: 'Use "Install GitHub App": this App checks who installed it, so installation ids are not entered by hand.' });
    }
    const owner = await q1<{ tenant_id: string }>('SELECT tenant_id FROM lookup_installation($1)', [body.installationId]);
    if (owner && owner.tenant_id !== req.user.tenantId) return reply.code(409).send({ error: 'This installation is connected to another workspace.' });
    return await recordGithubInstallation({
      tenantId: req.user.tenantId,
      installationId: body.installationId,
      accountLogin: body.accountLogin,
      actorUserId: req.user.id,
    });
  });

  app.post('/github/repos', { preHandler: [app.authenticate] }, async (req, reply) => {
    const body = req.body as {
      name?: string;
      repoFullName?: string;
      installationId?: string;
      stagingUrl?: string;
      defaultBranch?: string;
    };
    if (!body.repoFullName || !body.installationId) {
      return reply.code(400).send({ error: 'repoFullName and installationId required' });
    }
    if (!/^[\w.-]+\/[\w.-]+$/.test(body.repoFullName)) return reply.code(400).send({ error: 'repoFullName must look like owner/repo' });
    // The installation's token reads whatever it was given, so only the tenant that owns it may point a project at it.
    const installation = await q1('SELECT 1 FROM github_installations WHERE installation_id = $1 AND tenant_id = $2', [body.installationId, req.user.tenantId]);
    if (!installation) return reply.code(404).send({ error: 'This installation is not connected to your workspace. Install the GitHub App first.' });
    const result = await connectGithubRepo({
      tenantId: req.user.tenantId,
      name: body.name || body.repoFullName,
      repoFullName: body.repoFullName,
      installationId: body.installationId,
      defaultBranch: typeof body.defaultBranch === 'string' && /^[\w./-]{1,200}$/.test(body.defaultBranch) ? body.defaultBranch : null,
      stagingUrl: body.stagingUrl,
      actorUserId: req.user.id,
    });
    return { project: serializeProject(await q1(`SELECT * FROM projects WHERE id = $1`, [result.id])) };
  });

  /** Fetch a connected repository's newest commit (or the one given) into the project's source folder. */
  app.post('/github/projects/:id/sync', { preHandler: [app.authenticate, app.authorize('scan.run')] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = (req.body ?? {}) as { commitSha?: string };
    const project = await q1<{ github_repo_full_name: string | null; github_installation_id: string | null; default_branch: string | null }>(
      `SELECT github_repo_full_name, github_installation_id, default_branch FROM projects WHERE id = $1 AND tenant_id = $2`,
      [id, req.user.tenantId]
    );
    if (!project) return reply.code(404).send({ error: 'Not found' });
    if (!project.github_repo_full_name || !project.github_installation_id) {
      return reply.code(400).send({ error: 'This project is not connected to a GitHub repository.' });
    }
    const { fetchSnapshot, GithubFetchError } = await import('../services/github/fetch');
    try {
      const result = await fetchSnapshot({
        repoFullName: project.github_repo_full_name,
        installationId: project.github_installation_id,
        commitSha: body.commitSha ?? null,
        branch: project.default_branch,
        dest: path.join(getArtifactsDir(), req.user.tenantId, id, 'src'),
      });
      await exec('UPDATE projects SET github_synced_commit = $1, updated_at = $2 WHERE id = $3', [result.commitSha, new Date().toISOString(), id]);
      await writeAudit({
        tenantId: req.user.tenantId,
        actorUserId: req.user.id,
        action: 'project.github_synced',
        resourceType: 'project',
        resourceId: id,
        metadata: { repo: project.github_repo_full_name, commitSha: result.commitSha, files: result.files },
      });
      return result;
    } catch (error) {
      // No HTTP status means the request never reached GitHub: the App is not configured or an id is malformed.
      const status = error instanceof GithubFetchError && error.status === null ? 400 : 502;
      return reply.code(status).send({ error: error instanceof Error ? error.message : String(error) });
    }
  });

  app.patch('/projects/:id', { preHandler: [app.authenticate] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const body = req.body as { stagingUrl?: string; name?: string };
    const project = await q1(`SELECT * FROM projects WHERE id = $1 AND tenant_id = $2`, [id, req.user.tenantId]);
    if (!project) return reply.code(404).send({ error: 'Not found' });
    await exec(`UPDATE projects SET staging_url = COALESCE($1, staging_url), name = COALESCE($2, name), updated_at = $3 WHERE id = $4`, [body.stagingUrl ?? null, body.name ?? null, new Date().toISOString(), id]);
    await writeAudit({
      tenantId: req.user.tenantId,
      actorUserId: req.user.id,
      action: 'project.updated',
      resourceType: 'project',
      resourceId: id,
      metadata: body,
    });
    return { project: serializeProject(await q1(`SELECT * FROM projects WHERE id = $1`, [id])) };
  });

  /**
   * How important a project is to the business (Phase 2, WP-2.3): 1 low, 2 normal, 3 crown jewel.
   * It scales the risk score of every finding in the project and never changes a bucket. The project's
   * findings are re-scored in the same transaction, so a failure leaves both the setting and the
   * scores as they were (the error is thrown, never answered from inside the transaction).
   */
  app.put('/projects/:id/criticality', { preHandler: [app.authenticate, app.authorize('project.write')] }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const value = (req.body as { criticality?: unknown } | undefined)?.criticality;
    if (value !== 1 && value !== 2 && value !== 3) {
      return reply.code(400).send({ error: 'criticality must be 1 (low), 2 (normal) or 3 (crown jewel)' });
    }
    const project = await q1<{ criticality: number }>(`SELECT criticality FROM projects WHERE id = $1 AND tenant_id = $2`, [id, req.user.tenantId]);
    if (!project) return reply.code(404).send({ error: 'Not found' });

    const from = Number(project.criticality);
    let rescored = { findings: 0, bucketsChanged: 0 };
    if (from !== value) {
      await exec(`UPDATE projects SET criticality = $1, updated_at = $2 WHERE id = $3`, [value, new Date().toISOString(), id]);
      await writeAudit({
        tenantId: req.user.tenantId,
        actorUserId: req.user.id,
        action: 'project.criticality_changed',
        resourceType: 'project',
        resourceId: id,
        metadata: { from, to: value },
      });
      const result = await rescoreProject(req.user.tenantId, id, 'criticality', req.user.id);
      rescored = { findings: result.scored, bucketsChanged: result.changed };
    }
    return { project: serializeProject(await q1(`SELECT * FROM projects WHERE id = $1`, [id])), rescored };
  });

  // The audit log is for roles with audit.read (owner, admin, security analyst), as the roles matrix says.
  app.get('/audit', { preHandler: [app.authenticate, app.authorize('audit.read')] }, async (req, reply) => {
    const query = req.query as Record<string, string | undefined>;
    for (const key of ['from', 'to'] as const) {
      if (query[key] && Number.isNaN(Date.parse(query[key]!))) return reply.code(400).send({ error: `${key} must be a date` });
    }
    if (query.sort && query.sort !== 'asc' && query.sort !== 'desc') return reply.code(400).send({ error: 'sort must be asc or desc' });
    const number = (v: string | undefined) => (v !== undefined && /^\d+$/.test(v) ? Number(v) : undefined);
    return searchAudit(req.user.tenantId, {
      q: query.q?.slice(0, 200),
      action: query.action || undefined,
      resourceType: query.resourceType || undefined,
      actor: query.actor || undefined,
      from: query.from || undefined,
      to: query.to || undefined,
      sort: query.sort as 'asc' | 'desc' | undefined,
      limit: number(query.limit),
      offset: number(query.offset),
    });
  });

  app.get('/audit/export', { preHandler: [app.authenticate, app.authorize('audit.read')] }, async (req, reply) => {
    const query = req.query as { format?: string; afterId?: string; limit?: string };
    if (query.afterId !== undefined && !/^\d+$/.test(query.afterId)) {
      return reply.code(400).send({ error: 'afterId must be a positive integer audit id' });
    }
    const parsedLimit = query.limit !== undefined ? Number(query.limit) : 1000;
    const limit = Number.isFinite(parsedLimit) && parsedLimit > 0 ? Math.min(Math.floor(parsedLimit), 5000) : 1000;
    const events = await listAuditExport(req.user.tenantId, { afterId: query.afterId, limit });
    const nextCursor = events.length === limit ? events[events.length - 1].id : null;
    const format = query.format || 'json';
    if (format === 'csv') {
      const esc = (v: string | null) => {
        const s = v ?? '';
        return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
      };
      const header = 'id,createdAt,occurredAtUs,action,resourceType,resourceId,actorUserId,prevHash,rowHash\n';
      const rows = events
        .map(
          (e) =>
            [e.id, e.createdAt, e.occurredAtUs, e.action, e.resourceType, e.resourceId, e.actorUserId, e.prevHash, e.rowHash]
              .map(esc)
              .join(',')
        )
        .join('\n');
      reply.header('Content-Type', 'text/csv');
      reply.header('Content-Disposition', 'attachment; filename="audit-export.csv"');
      if (nextCursor) reply.header('X-Next-Cursor', nextCursor);
      return header + rows;
    }
    return { events, nextCursor };
  });

  app.get('/audit/compliance-summary', { preHandler: [app.authenticate, app.authorize('audit.read')] }, async (req) =>
    buildComplianceSummary(req.user.tenantId)
  );

  app.get('/members', { preHandler: [app.authenticate] }, async (req) => {
    const rows = await q(`SELECT id, email, name, role, created_at FROM users WHERE tenant_id = $1`, [req.user.tenantId]) as any[];
    return {
      members: rows.map((u) => ({
        id: u.id,
        email: u.email,
        name: u.name,
        role: u.role,
        createdAt: u.created_at,
      })),
    };
  });

  app.get('/shield/status', { preHandler: [app.authenticate] }, async () => ({
    enabled: false,
    pricing: 'free',
    deferred: true,
    story: 'When live traffic has thousands of safe IPs and one malicious IP, only that IP is blocked at the Cloudflare Worker edge — others pass (TC-SHIELD-001).',
    testCases: ['TC-SHIELD-001', 'TC-SHIELD-002', 'TC-SHIELD-003', 'TC-SHIELD-004'],
  }));

  await registerScimRoutes(app);
}
