import fs from 'fs';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import path from 'path';
import { ingestFolderStaged, ingestZipFile, removeTree, uploadStagingDir } from '../services/ingest';
import { UnsafeArchiveError } from '../services/scan/limits';
import { receiveUpload, UploadRefused } from '../services/uploadIntake';
import { WorkflowError } from '../services/remediation/errors';
import { RemediationWorkflow, type DownloadTarget } from '../services/remediation/workflow';

const MAX_FEEDBACK_CHARS = 500;

type SessionParams = { id: string };
type FindingParams = { id: string; findingId: string };
type DeliveryParams = { deliveryId: string };

/** HTTP surface of the six-stage remediation workflow. Thin: validation and mapping only. */
export async function registerRemediationRoutes(app: FastifyInstance, workflow = new RemediationWorkflow()) {
  const auth = { preHandler: [app.authenticate] };

  app.get('/remediation/projects', auth, async (req) => ({ projects: await workflow.listProjects(req.user.tenantId) }));

  // Stage 1: analyze an uploaded ZIP, an uploaded folder, or an existing project.
  app.post('/remediation/sessions', auth, (req, reply) =>
    handle(reply, async () => {
      let projectId: string;
      if (req.isMultipart()) {
        projectId = await ingestUpload(req);
      } else {
        const body = (req.body ?? {}) as { projectId?: unknown };
        if (typeof body.projectId !== 'string' || !body.projectId) {
          throw new WorkflowError(400, 'PROJECT_REQUIRED', 'Upload a ZIP or a folder, or choose an existing project.');
        }
        projectId = body.projectId;
      }
      const session = await workflow.analyze(req.user.tenantId, req.user.id, projectId);
      return reply.code(201).send({ session });
    })
  );

  app.get<{ Params: SessionParams }>('/remediation/sessions/:id', auth, (req, reply) =>
    handle(reply, async () => ({ session: await workflow.view(req.user.tenantId, req.params.id) }))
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
}

async function handle(reply: FastifyReply, fn: () => unknown | Promise<unknown>) {
  try {
    return await fn();
  } catch (err) {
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
async function ingestUpload(req: FastifyRequest): Promise<string> {
  const common = { tenantId: req.user.tenantId, actorUserId: req.user.id };
  const staging = uploadStagingDir(common.tenantId);
  try {
    const upload = await receiveUpload(req, staging, { archiveField: 'archive', folders: true });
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
