/**
 * Reported issues and their evidence (5 Oct 2026).
 *
 * An issue found by testing the running application (an audit's "Server Banner Grabbing", with the
 * Burp screenshot that shows it) is kept against the project it was found in. What is stored:
 *   - what the tester wrote: the name, the CWE list, the severity, the OWASP category, a description;
 *   - the request they sent, read from raw HTTP, cURL, HAR or a Postman collection, with every
 *     credential value taken out first (requestParse.ts);
 *   - the screenshots and exports as files, each one's type decided from its bytes.
 * Everything runs inside the caller's tenant transaction, so another tenant's issues do not exist here.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { nanoid } from 'nanoid';
import { exec, getArtifactsDir, q, q1 } from '../../db/client';
import { writeAudit } from '../audit';
import { removeTree } from '../ingest';
import { parseRequests, redactRequest, requestText, type ParsedRequest } from './requestParse';

export class ReportError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'ReportError';
  }
}

export const SOURCES = ['burp', 'postman', 'browser', 'other'] as const;
export type ReportSource = (typeof SOURCES)[number];
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
const STATUSES = ['open', 'located', 'not_in_code', 'fixing', 'fixed_retested', 'fixed_not_retested', 'fix_failed', 'not_reproduced'] as const;
export type ReportStatus = (typeof STATUSES)[number];

export const LIMITS = {
  title: 200,
  description: 20_000,
  url: 2_000,
  cwe: 10,
  screenshotBytes: 10 * 1024 * 1024,
  exportBytes: 2 * 1024 * 1024,
  attachments: 10,
} as const;

export interface ReportedIssue {
  id: string;
  projectId: string;
  sessionId: string | null;
  title: string;
  source: ReportSource;
  url: string | null;
  method: string | null;
  cwe: number[];
  severity: (typeof SEVERITIES)[number] | null;
  cvss: number | null;
  owaspCategory: string | null;
  description: string;
  /** Raw HTTP, credentials redacted. */
  request: string | null;
  status: ReportStatus;
  linkedFindings: string[];
  located: unknown;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface Attachment {
  id: string;
  issueId: string;
  kind: 'screenshot' | 'har' | 'postman' | 'request';
  fileName: string;
  mime: string;
  bytes: number;
  sha256: string;
  ocrText: string | null;
  ocrConfidence: number | null;
  ocrAt: string | null;
  createdAt: string;
}

// ---- what a person may send ------------------------------------------------------------------------------

export interface IssueInput {
  title?: unknown;
  source?: unknown;
  url?: unknown;
  method?: unknown;
  cwe?: unknown;
  severity?: unknown;
  cvss?: unknown;
  owaspCategory?: unknown;
  description?: unknown;
  request?: unknown;
  /** Which request to keep when the text holds several (a HAR file, a collection). */
  requestIndex?: unknown;
}

const text = (value: unknown, field: string, max: number, required = false): string | null => {
  if (value === undefined || value === null || value === '') {
    if (required) throw new ReportError(400, 'FIELD_REQUIRED', `${field} is required.`);
    return null;
  }
  if (typeof value !== 'string') throw new ReportError(400, 'INVALID_FIELD', `${field} must be text.`);
  const trimmed = value.trim();
  if (required && !trimmed) throw new ReportError(400, 'FIELD_REQUIRED', `${field} is required.`);
  if (trimmed.length > max) throw new ReportError(400, 'FIELD_TOO_LONG', `${field} is limited to ${max.toLocaleString('en-GB')} characters.`);
  return trimmed || null;
};

/** "CWE: 16, 200", "CWE-209", [16, 200] or "16 200": the ids, each checked. */
export function cweList(value: unknown): number[] {
  if (value === undefined || value === null || value === '') return [];
  const raw = Array.isArray(value) ? value.map(String) : typeof value === 'string' ? value.match(/\d{1,5}/g) ?? [] : null;
  if (!raw) throw new ReportError(400, 'INVALID_FIELD', 'cwe must be a list of CWE ids, such as "CWE: 16, 200".');
  const ids = [...new Set(raw.map((id) => Number(id)))];
  if (ids.some((id) => !Number.isInteger(id) || id < 1 || id > 99999)) throw new ReportError(400, 'INVALID_FIELD', 'Each CWE id is a whole number.');
  if (ids.length > LIMITS.cwe) throw new ReportError(400, 'INVALID_FIELD', `At most ${LIMITS.cwe} CWE ids.`);
  return ids;
}

/** The kept request, as raw HTTP with credentials taken out, plus its parts. */
export function keptRequest(value: unknown, index: unknown): { text: string; request: ParsedRequest } | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') throw new ReportError(400, 'INVALID_FIELD', 'request must be text.');
  const parsed = parseRequests(value);
  if ('error' in parsed) throw new ReportError(400, 'INVALID_REQUEST', parsed.error);
  const at = index === undefined || index === null ? 0 : Number(index);
  if (!Number.isInteger(at) || at < 0 || at >= parsed.requests.length) {
    throw new ReportError(400, 'INVALID_REQUEST', `requestIndex must be from 0 to ${parsed.requests.length - 1}: the text holds ${parsed.requests.length} requests.`);
  }
  const request = redactRequest(parsed.requests[at]);
  return { text: requestText(request), request };
}

function fields(input: IssueInput, partial: boolean) {
  const out: Record<string, unknown> = {};
  const has = (key: keyof IssueInput) => !partial || input[key] !== undefined;
  if (has('title')) out.title = text(input.title, 'title', LIMITS.title, true);
  if (has('source')) {
    if (!SOURCES.includes(input.source as ReportSource)) throw new ReportError(400, 'INVALID_FIELD', `source is one of ${SOURCES.join(', ')}.`);
    out.source = input.source;
  }
  if (has('url')) out.url = text(input.url, 'url', LIMITS.url);
  if (has('method')) {
    const method = text(input.method, 'method', 10)?.toUpperCase() ?? null;
    if (method && !/^[A-Z]{3,7}$/.test(method)) throw new ReportError(400, 'INVALID_FIELD', 'method is an HTTP method such as GET.');
    out.method = method;
  }
  if (has('cwe')) out.cwe = cweList(input.cwe);
  if (has('severity')) {
    const severity = text(input.severity, 'severity', 10)?.toLowerCase() ?? null;
    if (severity && !SEVERITIES.includes(severity as (typeof SEVERITIES)[number])) throw new ReportError(400, 'INVALID_FIELD', `severity is one of ${SEVERITIES.join(', ')}.`);
    out.severity = severity;
  }
  if (has('cvss')) {
    const cvss = input.cvss === undefined || input.cvss === null || input.cvss === '' ? null : Number(input.cvss);
    if (cvss !== null && (!Number.isFinite(cvss) || cvss < 0 || cvss > 10)) throw new ReportError(400, 'INVALID_FIELD', 'cvss is a score from 0 to 10.');
    out.cvss = cvss;
  }
  if (has('owaspCategory')) out.owasp_category = text(input.owaspCategory, 'owaspCategory', 200);
  if (has('description')) out.description = text(input.description, 'description', LIMITS.description) ?? '';
  if (has('request')) {
    const kept = keptRequest(input.request, input.requestIndex);
    out.request_text = kept?.text ?? null;
    // The request says the method and address when the person did not.
    if (kept && !partial && !out.method) out.method = kept.request.method;
    if (kept && !partial && !out.url && kept.request.url) out.url = kept.request.url;
  }
  return out;
}

// ---- reading and writing -----------------------------------------------------------------------------------

function mapIssue(row: any): ReportedIssue {
  return {
    id: row.id,
    projectId: row.project_id,
    sessionId: row.session_id,
    title: row.title,
    source: row.source,
    url: row.url,
    method: row.method,
    cwe: row.cwe ?? [],
    severity: row.severity,
    cvss: row.cvss === null ? null : Number(row.cvss),
    owaspCategory: row.owasp_category,
    description: row.description,
    request: row.request_text,
    status: row.status,
    linkedFindings: row.linked_findings ?? [],
    located: row.located,
    createdBy: row.created_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapAttachment(row: any): Attachment {
  return {
    id: row.id,
    issueId: row.issue_id,
    kind: row.kind,
    fileName: row.file_name,
    mime: row.mime,
    bytes: Number(row.bytes),
    sha256: row.sha256,
    ocrText: row.ocr_text,
    ocrConfidence: row.ocr_confidence === null ? null : Number(row.ocr_confidence),
    ocrAt: row.ocr_at,
    createdAt: row.created_at,
  };
}

/** The session's project, or 404. */
export async function sessionProject(tenantId: string, sessionId: string): Promise<string> {
  const row = await q1<{ project_id: string }>(`SELECT project_id FROM remediation_sessions WHERE id = $1 AND tenant_id = $2`, [sessionId, tenantId]);
  if (!row) throw new ReportError(404, 'SESSION_NOT_FOUND', 'Analysis session not found.');
  return row.project_id;
}

export async function createIssue(tenantId: string, actorUserId: string, sessionId: string, input: IssueInput): Promise<ReportedIssue> {
  const projectId = await sessionProject(tenantId, sessionId);
  const values = fields(input, false);
  const id = nanoid();
  const now = new Date().toISOString();
  const row = await q1(
    `INSERT INTO reported_issues (id, tenant_id, project_id, session_id, title, source, url, method, cwe, severity, cvss, owasp_category, description, request_text, created_by, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $16)
     RETURNING *`,
    [id, tenantId, projectId, sessionId, values.title, values.source, values.url ?? null, values.method ?? null, values.cwe ?? [], values.severity ?? null, values.cvss ?? null, values.owasp_category ?? null, values.description ?? '', values.request_text ?? null, actorUserId, now]
  );
  await writeAudit({ tenantId, actorUserId, action: 'report.created', resourceType: 'reported_issue', resourceId: id, metadata: { title: values.title, source: values.source, projectId } });
  return mapIssue(row);
}

export async function listIssues(tenantId: string, sessionId: string): Promise<ReportedIssue[]> {
  const projectId = await sessionProject(tenantId, sessionId);
  const rows = await q(`SELECT * FROM reported_issues WHERE tenant_id = $1 AND project_id = $2 ORDER BY created_at`, [tenantId, projectId]);
  return rows.map(mapIssue);
}

export async function getIssue(tenantId: string, issueId: string): Promise<ReportedIssue> {
  const row = await q1(`SELECT * FROM reported_issues WHERE id = $1 AND tenant_id = $2`, [issueId, tenantId]);
  if (!row) throw new ReportError(404, 'REPORT_NOT_FOUND', 'Reported issue not found.');
  return mapIssue(row);
}

export async function updateIssue(tenantId: string, issueId: string, input: IssueInput): Promise<ReportedIssue> {
  await getIssue(tenantId, issueId);
  const values = fields(input, true);
  const columns = Object.keys(values);
  if (!columns.length) throw new ReportError(400, 'NOTHING_TO_CHANGE', 'Send at least one field to change.');
  const sets = columns.map((c, i) => `${c} = $${i + 3}`);
  const row = await q1(
    `UPDATE reported_issues SET ${sets.join(', ')}, updated_at = $${columns.length + 3} WHERE id = $1 AND tenant_id = $2 RETURNING *`,
    [issueId, tenantId, ...columns.map((c) => values[c]), new Date().toISOString()]
  );
  return mapIssue(row);
}

/** Record what "find in code" said, and the status it leads to. */
export async function recordLocated(tenantId: string, issueId: string, status: ReportStatus, linked: string[], located: unknown): Promise<ReportedIssue> {
  const row = await q1(
    `UPDATE reported_issues SET status = $3, linked_findings = $4, located = $5::jsonb, updated_at = $6 WHERE id = $1 AND tenant_id = $2 RETURNING *`,
    [issueId, tenantId, status, linked, JSON.stringify(located), new Date().toISOString()]
  );
  if (!row) throw new ReportError(404, 'REPORT_NOT_FOUND', 'Reported issue not found.');
  return mapIssue(row);
}

function evidenceDir(tenantId: string, projectId: string, issueId: string): string {
  return path.join(getArtifactsDir(), tenantId, projectId, 'evidence', issueId);
}

export async function deleteIssue(tenantId: string, actorUserId: string, issueId: string): Promise<void> {
  const issue = await getIssue(tenantId, issueId);
  await writeAudit({ tenantId, actorUserId, action: 'report.deleted', resourceType: 'reported_issue', resourceId: issueId, metadata: { title: issue.title, projectId: issue.projectId } });
  await exec(`DELETE FROM reported_issues WHERE id = $1 AND tenant_id = $2`, [issueId, tenantId]);
  removeTree(evidenceDir(tenantId, issue.projectId, issueId));
}

// ---- evidence files -------------------------------------------------------------------------------------

/** The image type, decided from the first bytes. SVG (it can carry script) and GIF are not taken. */
export function sniffImage(data: Buffer): { mime: string; ext: string } | null {
  if (data.length >= 8 && data.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return { mime: 'image/png', ext: 'png' };
  if (data.length >= 3 && data[0] === 0xff && data[1] === 0xd8 && data[2] === 0xff) return { mime: 'image/jpeg', ext: 'jpg' };
  if (data.length >= 12 && data.subarray(0, 4).toString('latin1') === 'RIFF' && data.subarray(8, 12).toString('latin1') === 'WEBP') return { mime: 'image/webp', ext: 'webp' };
  return null;
}

/** What an evidence file is: a screenshot, or a request export that can be read as one. */
export function classifyEvidence(fileName: string, data: Buffer): { kind: Attachment['kind']; mime: string; ext: string; requestText?: string } {
  const image = sniffImage(data);
  if (image) {
    if (data.length > LIMITS.screenshotBytes) throw new ReportError(413, 'FILE_TOO_LARGE', `Screenshots are limited to ${LIMITS.screenshotBytes / 1024 / 1024} MB.`);
    return { kind: 'screenshot', ...image };
  }
  if (data.length > LIMITS.exportBytes) throw new ReportError(413, 'FILE_TOO_LARGE', `Request exports are limited to ${LIMITS.exportBytes / 1024 / 1024} MB.`);
  const content = data.toString('utf8');
  if (content.includes('\u0000') || content.includes('�')) {
    throw new ReportError(415, 'UNSUPPORTED_FILE', `${fileName} is neither a PNG, JPEG or WebP screenshot nor a text export of a request.`);
  }
  const parsed = parseRequests(content);
  if ('error' in parsed) throw new ReportError(415, 'UNSUPPORTED_FILE', `${fileName} is not a screenshot, and as a request export: ${parsed.error}`);
  const first = requestText(redactRequest(parsed.requests[0]));
  if (parsed.format === 'har') return { kind: 'har', mime: 'application/json', ext: 'har.json', requestText: first };
  if (parsed.format === 'postman') return { kind: 'postman', mime: 'application/json', ext: 'postman.json', requestText: first };
  return { kind: 'request', mime: 'text/plain', ext: 'txt', requestText: first };
}

/**
 * Keep one evidence file. A request export is stored with its credentials taken out, never as sent;
 * a screenshot is stored as it is, because an image cannot be cleaned without losing what it proves.
 */
export async function addAttachment(tenantId: string, actorUserId: string, issueId: string, fileName: string, data: Buffer): Promise<Attachment> {
  const issue = await getIssue(tenantId, issueId);
  const count = await q1<{ n: number }>(`SELECT count(*)::int AS n FROM reported_issue_attachments WHERE issue_id = $1 AND tenant_id = $2`, [issueId, tenantId]);
  if (Number(count?.n ?? 0) >= LIMITS.attachments) throw new ReportError(409, 'TOO_MANY_FILES', `An issue keeps at most ${LIMITS.attachments} evidence files.`);
  if (!data.length) throw new ReportError(400, 'EMPTY_FILE', `${fileName} is empty.`);

  const what = classifyEvidence(fileName, data);
  const stored = what.kind === 'screenshot' ? data : Buffer.from(redactedExport(data.toString('utf8'), what.kind));
  const id = nanoid();
  const dir = evidenceDir(tenantId, issue.projectId, issueId);
  fs.mkdirSync(dir, { recursive: true });
  const storageKey = path.join(tenantId, issue.projectId, 'evidence', issueId, `${id}.${what.ext}`).replace(/\\/g, '/');
  const absolute = path.join(getArtifactsDir(), storageKey);
  fs.writeFileSync(absolute, stored, { flag: 'wx' });

  const safeName = path.basename(fileName).replace(/[^\w.() -]+/g, '_').slice(0, 120) || `evidence.${what.ext}`;
  let row: unknown;
  try {
    row = await q1(
      `INSERT INTO reported_issue_attachments (id, tenant_id, issue_id, kind, file_name, mime, bytes, sha256, storage_key, created_by, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING *`,
      [id, tenantId, issueId, what.kind, safeName, what.mime, stored.length, crypto.createHash('sha256').update(stored).digest('hex'), storageKey, actorUserId, new Date().toISOString()]
    );
  } catch (error) {
    // No record, no file: a file nobody can reach would only take up space.
    removeTree(absolute);
    throw error;
  }
  // An export that holds the request fills the issue's request when it has none yet.
  if (what.requestText && !issue.request) {
    await exec(`UPDATE reported_issues SET request_text = $3, updated_at = $4 WHERE id = $1 AND tenant_id = $2`, [issueId, tenantId, what.requestText, new Date().toISOString()]);
  }
  await writeAudit({ tenantId, actorUserId, action: 'report.evidence_added', resourceType: 'reported_issue', resourceId: issueId, metadata: { attachmentId: id, kind: what.kind, bytes: stored.length } });
  return mapAttachment(row);
}

/** A HAR file or collection kept with every request's credentials taken out. */
function redactedExport(content: string, kind: Attachment['kind']): string {
  const parsed = parseRequests(content);
  if ('error' in parsed) return '';
  const requests = parsed.requests.map((r) => requestText(redactRequest(r)));
  return kind === 'request' ? requests[0] : JSON.stringify({ format: parsed.format, note: 'Credentials were taken out before this was stored.', requests }, null, 2);
}

export async function listAttachments(tenantId: string, issueId: string): Promise<Attachment[]> {
  const rows = await q(`SELECT * FROM reported_issue_attachments WHERE issue_id = $1 AND tenant_id = $2 ORDER BY created_at`, [issueId, tenantId]);
  return rows.map(mapAttachment);
}

export async function attachmentFile(tenantId: string, issueId: string, attachmentId: string): Promise<{ attachment: Attachment; absolutePath: string }> {
  const row = await q1(`SELECT * FROM reported_issue_attachments WHERE id = $1 AND issue_id = $2 AND tenant_id = $3`, [attachmentId, issueId, tenantId]);
  if (!row) throw new ReportError(404, 'EVIDENCE_NOT_FOUND', 'Evidence file not found.');
  const absolutePath = path.join(getArtifactsDir(), row.storage_key);
  if (!fs.existsSync(absolutePath)) throw new ReportError(410, 'EVIDENCE_GONE', 'This evidence file is no longer on disk.');
  return { attachment: mapAttachment(row), absolutePath };
}

/**
 * What a fix run did for the reported issues tied to its findings: each issue's status, and its
 * retest results before and after, kept so the report can show them later.
 */
export async function recordReportOutcomes(
  tenantId: string,
  jobId: string,
  issues: ReadonlyArray<{ id: string; linked_findings: string[] }>,
  result: { items: ReadonlyArray<{ ref: { id: string }; status: string; retest: ReadonlyArray<{ id: string; title: string; before: string; after: string; detail: string }> }> }
): Promise<void> {
  const now = new Date().toISOString();
  for (const issue of issues) {
    const items = result.items.filter((i) => (issue.linked_findings ?? []).includes(i.ref.id));
    if (!items.length) continue;
    const status = items.some((i) => i.status === 'fixed_retested')
      ? 'fixed_retested'
      : items.some((i) => i.status === 'fixed_not_retested')
        ? 'fixed_not_retested'
        : items.some((i) => i.status === 'no_proven_fix')
          ? 'fix_failed'
          : // Nothing here could be fixed automatically: back to "found in the code".
            'located';
    if (status) await exec(`UPDATE reported_issues SET status = $3, updated_at = $4 WHERE id = $1 AND tenant_id = $2`, [issue.id, tenantId, status, now]);
    for (const item of items) {
      for (const r of item.retest) {
        for (const [phase, check] of [['before', r.before], ['after', r.after]] as const) {
          await exec(
            `INSERT INTO reported_issue_retests (id, tenant_id, issue_id, job_id, phase, check_id, status, detail, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
            [nanoid(), tenantId, issue.id, jobId, phase, r.title.slice(0, 200), check, phase === 'after' ? r.detail.slice(0, 2000) : '', now]
          );
        }
      }
    }
  }
}

/**
 * A retest of the application as uploaded: each check's result is kept as the "before" phase, and the
 * issue moves between "found in the code" and "not reproduced on this copy". An issue already fixed
 * keeps that status, since the upload itself did not change.
 */
export async function recordRetest(
  tenantId: string,
  issueId: string,
  jobId: string,
  result: { verdict: 'reproduced' | 'not_reproduced' | 'not_run'; results: ReadonlyArray<{ title: string; status: 'passed' | 'failed' | 'not_run'; detail: string }> }
): Promise<void> {
  const now = new Date().toISOString();
  for (const r of result.results) {
    await exec(
      `INSERT INTO reported_issue_retests (id, tenant_id, issue_id, job_id, phase, check_id, status, detail, created_at) VALUES ($1, $2, $3, $4, 'before', $5, $6, $7, $8)`,
      [nanoid(), tenantId, issueId, jobId, r.title.slice(0, 200), r.status, r.detail.slice(0, 2000), now]
    );
  }
  if (result.verdict === 'not_reproduced') {
    await exec(`UPDATE reported_issues SET status = 'not_reproduced', updated_at = $3 WHERE id = $1 AND tenant_id = $2 AND status IN ('located', 'fix_failed')`, [issueId, tenantId, now]);
  } else if (result.verdict === 'reproduced') {
    await exec(`UPDATE reported_issues SET status = 'located', updated_at = $3 WHERE id = $1 AND tenant_id = $2 AND status = 'not_reproduced'`, [issueId, tenantId, now]);
  }
}

export async function recordOcr(tenantId: string, attachmentId: string, textRead: string, confidence: number): Promise<void> {
  await exec(`UPDATE reported_issue_attachments SET ocr_text = $3, ocr_confidence = $4, ocr_at = $5 WHERE id = $1 AND tenant_id = $2`, [attachmentId, tenantId, textRead, confidence, new Date().toISOString()]);
}
