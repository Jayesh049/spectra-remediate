import fs from 'fs';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import path from 'path';
import { ingestFolderStaged, ingestZipFile, removeTree, uploadStagingDir } from '../services/ingest';
import { UnsafeArchiveError } from '../services/scan/limits';
import { receiveUpload, UploadRefused } from '../services/uploadIntake';
import { analysisProgress, PROGRESS_ID, type AnalysisProgressRegistry, type AnalysisReporter } from '../services/remediation/analysisProgress';
import { WorkflowError } from '../services/remediation/errors';
import { fixJobs, JOB_ID } from '../services/remediation/fixJobs';
import { MAX_QUERY_LENGTH } from '../services/remediation/search/query';
import { RemediationWorkflow, type DownloadTarget } from '../services/remediation/workflow';
import { registerReportRoutes } from './reports';
import { readFixOptions } from '../services/remediation/fixOptions';
import { fixAllJobs } from '../services/remediation/fixAllJobs';
import type { Severity as FixAllSeverity } from '../services/remediation/fixAll';
import { openPullRequest, pullRequestForDelivery, pullRequestMetrics, refreshPullRequest } from '../services/remediation/pullRequests';
import { EntitlementError } from '../services/billing/entitlements';

const MAX_FEEDBACK_CHARS = 500;

type SessionParams = { id: string };
type FindingParams = { id: string; findingId: string };
type DeliveryParams = { deliveryId: string };
type ProgressParams = { progressId: string };

/**
 * Track this analysis when the caller asked for it. A malformed id is refused before any work, like
 * an upload whose declared size is already too large: the caller made a mistake it should hear about.
 */
function startProgress(registry: AnalysisProgressRegistry, tenantId: string, userId: string, raw: unknown): AnalysisReporter | undefined {
  if (raw === undefined || raw === '') return undefined;
  if (typeof raw !== 'string' || !PROGRESS_ID.test(raw)) {
    throw new WorkflowError(400, 'INVALID_PROGRESS_ID', 'The progress id must be 8 to 64 letters, digits, dashes or underscores.');
  }
  return registry.start(tenantId, userId, raw);
}

/** HTTP surface of the six-stage remediation workflow. Thin: validation and mapping only. */
export async function registerRemediationRoutes(
  app: FastifyInstance,
  workflow = new RemediationWorkflow(),
  progressRegistry: AnalysisProgressRegistry = analysisProgress
) {
  const auth = { preHandler: [app.authenticate] };

  app.get('/remediation/projects', auth, async (req) => ({ projects: await workflow.listProjects(req.user.tenantId) }));

  // Stage 1: analyze an uploaded ZIP, an uploaded folder, or an existing project. With
  // `?progressId=`, each step is reported to GET /remediation/progress/:progressId while it runs.
  app.post<{ Querystring: { progressId?: unknown } }>('/remediation/sessions', auth, (req, reply) =>
    handle(reply, async () => {
      const progress = startProgress(progressRegistry, req.user.tenantId, req.user.id, req.query?.progressId);
      try {
        let projectId: string;
        if (req.isMultipart()) {
          projectId = await ingestUpload(req, progress);
        } else {
          const body = (req.body ?? {}) as { projectId?: unknown };
          if (typeof body.projectId !== 'string' || !body.projectId) {
            throw new WorkflowError(400, 'PROJECT_REQUIRED', 'Upload a ZIP or a folder, or choose an existing project.');
          }
          projectId = body.projectId;
        }
        const session = await workflow.analyze(req.user.tenantId, req.user.id, projectId, progress);
        progress?.finish();
        return reply.code(201).send({ session });
      } catch (error) {
        // The console shows our own refusals as they are; anything else stays in the server log.
        progress?.fail(error instanceof WorkflowError ? error.message : 'The analysis stopped because of a server error.');
        throw error;
      }
    })
  );

  // How far an analysis has got. Read from memory, so it needs no database transaction: polling it
  // every second costs nothing against a remote database. Only the person who started it sees it.
  app.get<{ Params: ProgressParams }>(
    '/remediation/progress/:progressId',
    { preHandler: [app.authenticate], config: { noTenantScope: true } },
    async (req, reply) => {
      const id = req.params.progressId;
      const progress = PROGRESS_ID.test(id) ? progressRegistry.get(req.user.tenantId, req.user.id, id) : null;
      if (!progress) {
        return reply.code(404).send({ error: 'No analysis with this progress id is known for you.', code: 'PROGRESS_NOT_FOUND' });
      }
      return { progress };
    }
  );

  app.get<{ Params: SessionParams }>('/remediation/sessions/:id', auth, (req, reply) =>
    handle(reply, async () => ({ session: await workflow.view(req.user.tenantId, req.params.id) }))
  );

  // Search the analysed project for a vulnerability: by name, CWE, advisory, file:line, package or rule.
  app.get<{ Params: SessionParams; Querystring: { q?: unknown; limit?: unknown } }>('/remediation/sessions/:id/search', auth, (req, reply) =>
    handle(reply, async () => {
      const text = typeof req.query.q === 'string' ? req.query.q.trim() : '';
      if (!text) throw new WorkflowError(400, 'QUERY_REQUIRED', 'Type what you are looking for: a vulnerability, a CWE, a file or a package.');
      if (text.length > MAX_QUERY_LENGTH) throw new WorkflowError(400, 'QUERY_TOO_LONG', `Searches are limited to ${MAX_QUERY_LENGTH} characters.`);
      const limit = req.query.limit === undefined ? undefined : Number(req.query.limit);
      if (limit !== undefined && (!Number.isInteger(limit) || limit < 1 || limit > 100)) {
        throw new WorkflowError(400, 'INVALID_LIMIT', 'limit must be a whole number from 1 to 100.');
      }
      return { search: await workflow.search(req.user.tenantId, req.params.id, text, limit) };
    })
  );

  // Fix one vulnerability found by the search, and prove it. Answers at once with a job to follow:
  // building, testing and running an application takes minutes.
  // In-product fix+prove is on every plan; `fix_pr` is only for opening a GitHub pull request.
  app.post<{ Params: SessionParams; Body: { target?: unknown; confirm?: unknown } }>(
    '/remediation/sessions/:id/fix',
    { preHandler: [app.authenticate, app.authorize('remediation.run')] },
    (req, reply) =>
      handle(reply, async () => {
        const body = (req.body ?? {}) as { target?: { kind?: unknown; id?: unknown }; confirm?: unknown };
        if (body.confirm !== true) {
          throw new WorkflowError(400, 'CONFIRMATION_REQUIRED', 'Confirm that you want this vulnerability fixed.');
        }
        const kind = body.target?.kind;
        const id = body.target?.id;
        if ((kind !== 'remediation' && kind !== 'scan') || typeof id !== 'string' || !id) {
          throw new WorkflowError(400, 'TARGET_REQUIRED', 'Name which finding to fix: { kind: "remediation" | "scan", id }.');
        }
        const options = readFixOptions((req.body as { options?: unknown } | undefined)?.options);
        return { job: await workflow.startFix(req.user.tenantId, req.user.id, req.params.id, { kind, id }, options) };
      })
  );

  // Fix every finding of the chosen severities, then retest them together. Answers at once with a job.
  app.post<{ Params: SessionParams; Body: { severities?: unknown; confirm?: unknown; options?: unknown } }>(
    '/remediation/sessions/:id/fix-all',
    { preHandler: [app.authenticate, app.authorize('remediation.run')] },
    (req, reply) =>
      handle(reply, async () => {
        const body = (req.body ?? {}) as { severities?: unknown; confirm?: unknown; options?: unknown };
        if (body.confirm !== true) throw new WorkflowError(400, 'CONFIRMATION_REQUIRED', 'Confirm that every finding of these severities should be fixed.');
        const allowed = ['critical', 'high', 'medium', 'low', 'info'];
        const severities = Array.isArray(body.severities) ? [...new Set(body.severities)] : [];
        if (!severities.length || severities.some((s) => typeof s !== 'string' || !allowed.includes(s))) {
          throw new WorkflowError(400, 'SEVERITIES_REQUIRED', `Choose the severities to fix: any of ${allowed.join(', ')}.`);
        }
        const options = readFixOptions(body.options);
        return reply.code(202).send({ job: await workflow.startFixAll(req.user.tenantId, req.user.id, req.params.id, severities as FixAllSeverity[], options) });
      })
  );

  app.get<{ Params: { jobId: string } }>(
    '/remediation/fix-all/:jobId',
    { preHandler: [app.authenticate], config: { noTenantScope: true } },
    async (req, reply) => {
      const job = JOB_ID.test(req.params.jobId) ? fixAllJobs.get(req.user.tenantId, req.user.id, req.params.jobId) : null;
      if (!job) return reply.code(404).send({ error: 'No fix-all job with this id is known for you.', code: 'JOB_NOT_FOUND' });
      return { job };
    }
  );

  // The fixed files of a fix-all run, as a ZIP with SECURITY_CHANGES.md.
  app.get<{ Params: SessionParams & { setId: string } }>('/remediation/sessions/:id/fix-sets/:setId/archive', auth, (req, reply) =>
    handle(reply, async () => sendDownload(reply, await workflow.fixSetArchive(req.user.tenantId, req.params.id, req.params.setId)))
  );

  // How far a fix job has got, and its evidence when it is done. Read from memory, no database call.
  app.get<{ Params: { jobId: string } }>(
    '/remediation/fix-jobs/:jobId',
    { preHandler: [app.authenticate], config: { noTenantScope: true } },
    async (req, reply) => {
      const job = JOB_ID.test(req.params.jobId) ? fixJobs.get(req.user.tenantId, req.user.id, req.params.jobId) : null;
      if (!job) return reply.code(404).send({ error: 'No fix job with this id is known for you.', code: 'JOB_NOT_FOUND' });
      return { job };
    }
  );

  // One vulnerability catalogue entry in full (CWE-89 or 89).
  app.get<{ Params: { entryId: string } }>('/remediation/catalogue/:entryId', auth, (req, reply) =>
    handle(reply, async () => {
      const m = /^(?:CWE-)?(\d{1,5})$/i.exec(req.params.entryId);
      if (!m) throw new WorkflowError(400, 'INVALID_ENTRY_ID', 'Name a catalogue entry as CWE-<number>.');
      return { entry: await workflow.catalogueEntry(Number(m[1])) };
    })
  );

  app.post<{ Params: SessionParams }>('/remediation/sessions/:id/approve', auth, (req, reply) =>
    handle(reply, async () => ({ session: await workflow.approve(req.user.tenantId, req.user.id, req.params.id) }))
  );

  app.post<{ Params: SessionParams }>('/remediation/sessions/:id/fixes', auth, (req, reply) =>
    handle(reply, async () => workflow.generate(req.user.tenantId, req.user.id, req.params.id))
  );

  app.get<{ Params: SessionParams }>('/remediation/sessions/:id/changes', auth, (req, reply) =>
    handle(reply, async () => ({ changeSet: await workflow.changes(req.user.tenantId, req.params.id) }))
  );

  app.post<{ Params: FindingParams; Body: { feedback?: unknown } }>(
    '/remediation/sessions/:id/findings/:findingId/regenerate',
    auth,
    (req, reply) =>
      handle(reply, async () => {
        const raw = req.body?.feedback;
        if (raw !== undefined && raw !== null && typeof raw !== 'string') {
          throw new WorkflowError(400, 'INVALID_FEEDBACK', 'Feedback must be text.');
        }
        const feedback = typeof raw === 'string' ? raw.trim() : '';
        if (feedback.length > MAX_FEEDBACK_CHARS) {
          throw new WorkflowError(400, 'FEEDBACK_TOO_LONG', `Feedback is limited to ${MAX_FEEDBACK_CHARS} characters.`);
        }
        return await workflow.regenerate(req.user.tenantId, req.user.id, req.params.id, req.params.findingId, feedback || null);
      })
  );

  app.post<{ Params: SessionParams; Body: { confirm?: unknown } }>('/remediation/sessions/:id/deliver', auth, (req, reply) =>
    handle(reply, async () => workflow.deliver(req.user.tenantId, req.user.id, req.params.id, req.body?.confirm))
  );

  app.get<{ Params: DeliveryParams; Querystring: { path?: string } }>(
    '/remediation/deliveries/:deliveryId/file',
    auth,
    (req, reply) =>
      handle(reply, async () => {
        if (!req.query.path) throw new WorkflowError(400, 'PATH_REQUIRED', 'Choose which fixed file to download.');
        return sendDownload(reply, await workflow.deliveryFile(req.user.tenantId, req.user.id, req.params.deliveryId, req.query.path));
      })
  );

  app.get<{ Params: DeliveryParams }>('/remediation/deliveries/:deliveryId/archive', auth, (req, reply) =>
    handle(reply, async () => sendDownload(reply, await workflow.deliveryArtifact(req.user.tenantId, req.user.id, req.params.deliveryId, 'archive')))
  );

  app.get<{ Params: DeliveryParams }>('/remediation/deliveries/:deliveryId/changelog', auth, (req, reply) =>
    handle(reply, async () => sendDownload(reply, await workflow.deliveryArtifact(req.user.tenantId, req.user.id, req.params.deliveryId, 'changelog')))
  );

  // A delivery opened as a GitHub pull request on an aise/fix/ branch, and what happened to it there.
  const runFixes = { preHandler: [app.authenticate, app.authorize('remediation.run')] };
  app.post<{ Params: SessionParams; Body: { deliveryId?: unknown } }>('/remediation/sessions/:id/pull-request', runFixes, (req, reply) =>
    handle(reply, async () => {
      const deliveryId = typeof req.body?.deliveryId === 'string' && req.body.deliveryId ? req.body.deliveryId : null;
      const result = await openPullRequest(req.user.tenantId, req.user.id, req.params.id, deliveryId);
      return reply.code(result.reused ? 200 : 201).send(result);
    })
  );

  app.get<{ Params: DeliveryParams }>('/remediation/deliveries/:deliveryId/pull-request', auth, (req, reply) =>
    handle(reply, async () => ({ pullRequest: await pullRequestForDelivery(req.user.tenantId, req.params.deliveryId) }))
  );

  app.post<{ Params: { id: string } }>('/remediation/pull-requests/:id/refresh', runFixes, (req, reply) =>
    handle(reply, async () => ({ pullRequest: await refreshPullRequest(req.user.tenantId, req.user.id, req.params.id) }))
  );

  app.get<{ Querystring: { projectId?: unknown } }>('/remediation/metrics/pull-requests', auth, (req, reply) =>
    handle(reply, async () => pullRequestMetrics(req.user.tenantId, typeof req.query.projectId === 'string' && req.query.projectId ? req.query.projectId : null))
  );

  // Issues reported from outside the scan (an audit), with their evidence, found in this code.
  registerReportRoutes(app, workflow);
}

async function handle(reply: FastifyReply, fn: () => unknown | Promise<unknown>) {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof EntitlementError) {
      return reply.code(err.status).send({ error: err.message, code: err.code, plan: err.plan, feature: err.feature });
    }
    if (err instanceof WorkflowError) return reply.code(err.status).send({ error: err.message, code: err.code });
    throw err;
  }
}

function sendDownload(reply: FastifyReply, target: DownloadTarget) {
  const safeName = target.filename.replace(/[^\w.-]+/g, '_');
  reply.header('Content-Type', target.contentType);
  reply.header('Content-Disposition', `attachment; filename="${safeName}"`);
  reply.header('X-Content-Type-Options', 'nosniff');
  return reply.send(fs.createReadStream(target.absolutePath));
}

/**
 * Multipart intake: a single `archive` part is a ZIP; otherwise each `file` part is one file of a
 * folder, preceded by a `path` field with its relative path (multipart strips directories from
 * filenames, so the path travels separately). Streamed to disk, never held in memory: see
 * services/uploadIntake.ts for the limits and what a folder upload leaves out.
 */
async function ingestUpload(req: FastifyRequest, progress?: AnalysisReporter): Promise<string> {
  const common = { tenantId: req.user.tenantId, actorUserId: req.user.id };
  const staging = uploadStagingDir(common.tenantId);
  try {
    const upload = await receiveUpload(req, staging, { archiveField: 'archive', folders: true });
    // The bytes have arrived (the console shows that part from its own upload counter).
    progress?.step('unpack');
    const name = (upload.fields.name ?? '').trim().slice(0, 120);
    if (upload.kind === 'zip') {
      return await ingestZipFile({ ...common, name: name || upload.filename.replace(/\.zip$/i, '') || 'Uploaded project', zipPath: upload.zipPath });
    }
    if (upload.kind === 'folder') {
      const tops = fs.readdirSync(upload.dir);
      const commonRoot = tops.length === 1 && fs.statSync(path.join(upload.dir, tops[0])).isDirectory() ? tops[0] : '';
      return await ingestFolderStaged({ ...common, name: name || commonRoot || 'Uploaded folder', stagingDir: upload.dir, files: upload.files, bytes: upload.bytes, vendored: upload.vendored });
    }
    throw new WorkflowError(400, 'NO_FILES', 'Upload a ZIP or a folder, or choose an existing project.');
  } catch (error) {
    throw asWorkflowError(error);
  } finally {
    removeTree(staging);
  }
}

/** An upload refused by the intake or the extractor, as an answer the console can show. */
function asWorkflowError(error: unknown): unknown {
  if (error instanceof UploadRefused) return new WorkflowError(error.status, error.code, error.message);
  if (error instanceof UnsafeArchiveError) {
    const status = error.code === 'no_space' ? 507 : error.code === 'archive_too_large' ? 413 : 422;
    return new WorkflowError(status, error.code.toUpperCase(), `The ZIP was not accepted: ${error.message}.`);
  }
  return error;
}
