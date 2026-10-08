/**
 * Reported issues: an audit's finding, with the tester's screenshots, request and description, found
 * in the code (5 Oct 2026). Reading needs a signed-in member; changing anything needs remediation.run.
 */
import fs from 'node:fs';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { withTenant } from '../db/pg';
import { WorkflowError } from '../services/remediation/errors';
import { retestJobs } from '../services/remediation/fixAllJobs';
import { JOB_ID } from '../services/remediation/fixJobs';
import { readFixOptions } from '../services/remediation/fixOptions';
import type { RemediationWorkflow } from '../services/remediation/workflow';
import { getOcrEngine, OcrUnavailable, readOcrText } from '../services/reports/ocr';
import {
  addAttachment,
  attachmentFile,
  createIssue,
  deleteIssue,
  getIssue,
  LIMITS,
  listAttachments,
  listIssues,
  recordLocated,
  recordOcr,
  ReportError,
  sniffImage,
  updateIssue,
  type IssueInput,
} from '../services/reports/store';

const ID = /^[A-Za-z0-9_-]{8,40}$/;
/** An enlarged copy of a screenshot, sent only to be read: three times a 10 MB screenshot's pixels. */
const RENDERING_BYTES = 25 * 1024 * 1024;

type IssueParams = { rid: string };
type AttachmentParams = { rid: string; aid: string };

async function answer(reply: FastifyReply, fn: () => unknown | Promise<unknown>) {
  try {
    return await fn();
  } catch (error) {
    if (error instanceof ReportError || error instanceof WorkflowError) return reply.code(error.status).send({ error: error.message, code: error.code });
    if (error instanceof OcrUnavailable) return reply.code(503).send({ error: error.message, code: 'OCR_UNAVAILABLE' });
    throw error;
  }
}

function checkId(...ids: string[]): void {
  if (ids.some((id) => !ID.test(id))) throw new ReportError(404, 'REPORT_NOT_FOUND', 'Reported issue not found.');
}

/** One file part, read up to the largest size any evidence may have; a larger one is refused whole. */
async function readPart(file: NodeJS.ReadableStream & { truncated?: boolean }, limit: number): Promise<Buffer | null> {
  const chunks: Buffer[] = [];
  let size = 0;
  let over = false;
  for await (const chunk of file) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > limit) over = true;
    else chunks.push(buf);
  }
  return over || file.truncated ? null : Buffer.concat(chunks);
}

export function registerReportRoutes(app: FastifyInstance, workflow: RemediationWorkflow): void {
  const read = { preHandler: [app.authenticate] };
  const write = { preHandler: [app.authenticate, app.authorize('remediation.run')] };

  app.post<{ Params: { id: string }; Body: IssueInput }>('/remediation/sessions/:id/reports', write, (req, reply) =>
    answer(reply, async () => reply.code(201).send({ report: await createIssue(req.user.tenantId, req.user.id, req.params.id, (req.body ?? {}) as IssueInput) }))
  );

  app.get<{ Params: { id: string } }>('/remediation/sessions/:id/reports', read, (req, reply) =>
    answer(reply, async () => ({ reports: await listIssues(req.user.tenantId, req.params.id) }))
  );

  app.get<{ Params: IssueParams }>('/remediation/reports/:rid', read, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.rid);
      const report = await getIssue(req.user.tenantId, req.params.rid);
      return { report, attachments: await listAttachments(req.user.tenantId, report.id) };
    })
  );

  app.patch<{ Params: IssueParams; Body: IssueInput }>('/remediation/reports/:rid', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.rid);
      return { report: await updateIssue(req.user.tenantId, req.params.rid, (req.body ?? {}) as IssueInput) };
    })
  );

  app.delete<{ Params: IssueParams; Body: { confirm?: unknown } }>('/remediation/reports/:rid', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.rid);
      if ((req.body as { confirm?: unknown } | undefined)?.confirm !== true) {
        throw new ReportError(400, 'CONFIRMATION_REQUIRED', 'Confirm that this reported issue and its evidence should be removed.');
      }
      await deleteIssue(req.user.tenantId, req.user.id, req.params.rid);
      return { deleted: req.params.rid };
    })
  );

  // Screenshots (PNG, JPEG, WebP) and request exports (raw HTTP, cURL, HAR, Postman collection).
  app.post<{ Params: IssueParams }>('/remediation/reports/:rid/attachments', write, (req: FastifyRequest<{ Params: IssueParams }>, reply) =>
    answer(reply, async () => {
      checkId(req.params.rid);
      if (!req.isMultipart()) throw new ReportError(415, 'MULTIPART_REQUIRED', 'Send the evidence as multipart form data, in a field named "file".');
      const added = [];
      for await (const part of req.parts()) {
        if (part.type !== 'file') continue;
        const data = await readPart(part.file, LIMITS.screenshotBytes);
        if (!data) throw new ReportError(413, 'FILE_TOO_LARGE', `${part.filename} is larger than ${LIMITS.screenshotBytes / 1024 / 1024} MB.`);
        added.push(await addAttachment(req.user.tenantId, req.user.id, req.params.rid, part.filename || 'evidence', data));
      }
      if (!added.length) throw new ReportError(400, 'FILE_REQUIRED', 'Choose a screenshot or a request export to attach.');
      return reply.code(201).send({ attachments: added, report: await getIssue(req.user.tenantId, req.params.rid) });
    })
  );

  app.get<{ Params: AttachmentParams }>('/remediation/reports/:rid/attachments/:aid', read, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.rid, req.params.aid);
      const { attachment, absolutePath } = await attachmentFile(req.user.tenantId, req.params.rid, req.params.aid);
      const image = attachment.kind === 'screenshot';
      reply.header('Content-Type', image ? attachment.mime : 'text/plain; charset=utf-8');
      reply.header('Content-Disposition', `${image ? 'inline' : 'attachment'}; filename="${attachment.fileName.replace(/[^\w.() -]+/g, '_')}"`);
      reply.header('X-Content-Type-Options', 'nosniff');
      reply.header('Content-Security-Policy', "default-src 'none'");
      reply.header('Cache-Control', 'private, no-store');
      return reply.send(fs.createReadStream(absolutePath));
    })
  );

  // Read the text in a screenshot on this computer. The OCR can take seconds, so it runs outside any
  // database transaction; the record is read before and written after, each in its own short one.
  //
  // The console may send an enlarged copy of a small screenshot in a "rendering" field: text a few
  // pixels high (a screenshot pasted out of a PDF report) is read far better at two or three times
  // the size. The copy is only read, never stored; the evidence kept is the original.
  app.post<{ Params: AttachmentParams }>(
    '/remediation/reports/:rid/attachments/:aid/ocr',
    { ...write, config: { noTenantScope: true } },
    (req, reply) =>
      answer(reply, async () => {
        checkId(req.params.rid, req.params.aid);
        const { tenantId, id: userId } = req.user;
        const { attachment, absolutePath } = await withTenant(tenantId, userId, () => attachmentFile(tenantId, req.params.rid, req.params.aid));
        if (attachment.kind !== 'screenshot') throw new ReportError(400, 'NOT_A_SCREENSHOT', 'Only a screenshot is read as text; a request export is read as it is.');
        let image: Buffer = fs.readFileSync(absolutePath);
        let enlarged = false;
        if (req.isMultipart()) {
          for await (const part of req.parts()) {
            if (part.type !== 'file') continue;
            const data = await readPart(part.file, RENDERING_BYTES);
            if (part.fieldname !== 'rendering') continue;
            if (!data || !sniffImage(data)) throw new ReportError(415, 'UNSUPPORTED_FILE', `The enlarged copy must be a PNG, JPEG or WebP image of at most ${RENDERING_BYTES / 1024 / 1024} MB.`);
            image = data;
            enlarged = true;
          }
        }
        let result;
        try {
          result = await getOcrEngine().read(image);
        } catch (error) {
          if (error instanceof OcrUnavailable) throw error;
          throw new ReportError(422, 'OCR_FAILED', error instanceof Error ? error.message : 'The screenshot could not be read.');
        }
        const reading = readOcrText(result.text);
        await withTenant(tenantId, userId, () => recordOcr(tenantId, attachment.id, reading.text, result.confidence));
        return { ocr: { ...reading, confidence: result.confidence, enlarged } };
      })
  );

  // Fix what this issue was found to be in the code, and retest it, with the tester's own request
  // replayed against the running copy. It needs "find in code" first, so the findings are known.
  app.post<{ Params: IssueParams; Body: { confirm?: unknown; options?: unknown } }>('/remediation/reports/:rid/fix', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.rid);
      const body = (req.body ?? {}) as { confirm?: unknown; options?: unknown };
      if (body.confirm !== true) throw new ReportError(400, 'CONFIRMATION_REQUIRED', 'Confirm that this issue should be fixed.');
      const issue = await getIssue(req.user.tenantId, req.params.rid);
      if (!issue.sessionId) throw new ReportError(409, 'NO_ANALYSIS', 'The analysis this issue was reported against is gone. Analyze the project again.');
      if (!issue.linkedFindings.length) throw new ReportError(409, 'NOT_LOCATED', 'Find this issue in the code first, so SPECTRA knows what to fix.');
      const options = readFixOptions(body.options);
      await recordLocated(req.user.tenantId, issue.id, 'fixing', issue.linkedFindings, issue.located);
      const job = await workflow.startFixAll(req.user.tenantId, req.user.id, issue.sessionId, ['critical', 'high', 'medium', 'low', 'info'], options, issue.linkedFindings);
      return reply.code(202).send({ job });
    })
  );

  // Run the application as uploaded and replay this issue's checks, without fixing anything: is the
  // problem there on this copy? It needs "find in code" first, so the checks are known.
  app.post<{ Params: IssueParams }>('/remediation/reports/:rid/retest', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.rid);
      const issue = await getIssue(req.user.tenantId, req.params.rid);
      const job = await workflow.startRetest(req.user.tenantId, req.user.id, issue);
      return reply.code(202).send({ job });
    })
  );

  app.get<{ Params: { jobId: string } }>('/remediation/retests/:jobId', { preHandler: [app.authenticate], config: { noTenantScope: true } }, async (req, reply) => {
    const job = JOB_ID.test(req.params.jobId) ? retestJobs.get(req.user.tenantId, req.user.id, req.params.jobId) : null;
    if (!job) return reply.code(404).send({ error: 'No retest with this id is known for you.', code: 'JOB_NOT_FOUND' });
    return { job };
  });

  app.post<{ Params: IssueParams }>('/remediation/reports/:rid/locate', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.rid);
      const issue = await getIssue(req.user.tenantId, req.params.rid);
      const located = await workflow.locateReport(req.user.tenantId, issue);
      const report = await recordLocated(req.user.tenantId, issue.id, located.status, located.findings.map((f) => f.ref.id), located);
      return { report, located };
    })
  );
}
