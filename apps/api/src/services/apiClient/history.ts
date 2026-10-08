/**
 * History (7 October 2026): every send, kept whole and written once.
 *
 * The person who sent a request needs to read the answer back later, so bodies are kept as sent and
 * received, up to 2 MB each. What is never kept: the value of a credential header on either side
 * (Authorization, Cookie, Set-Cookie, API keys: the traffic engine's CREDENTIAL_HEADERS list, plus the
 * request reader's SECRET_HEADERS), credentials typed into the address, and any value that came from
 * a secret variable, wherever it appears. Those read `<masked>`. A bearer or basic credential, or a
 * JWT, that turns up in some other header or in the address is masked too. In a body only secret
 * values and `Bearer ...`/`Basic ...` credentials are masked: a bare token in a sign-in answer stays,
 * because reading it back is exactly what the person wants.
 */
import { nanoid } from 'nanoid';
import { q, q1 } from '../../db/client';
import { CREDENTIAL_HEADERS } from '../../traffic/redaction';
import type { CheckOutcome } from '../../verification/runtimeCheck';
import { SECRET_HEADERS } from '../reports/requestParse';
import { ApiClientError } from './errors';
import type { BodyCapture, RedirectHop, SendPartial, SendResult, SentRequest } from './send';
import type { TargetKind } from './targets';
import type { KeyValue } from './types';

export const MASKED = '<masked>';
export type RunOutcome = 'ok' | 'refused' | 'error' | 'timeout';

export interface RunLinks {
  savedRequestId?: string | null;
  collectionId?: string | null;
  environmentId?: string | null;
  collectionRunId?: string | null;
  appRunSessionId?: string | null;
  trafficEventId?: string | null;
}

export interface RunRequest {
  headers: KeyValue[];
  body: BodyCapture;
  /** What was sent differently from what was written (a Host row left out, for one). */
  notes?: string[];
}

export interface RunResponse {
  status: number;
  statusText: string;
  headers: KeyValue[];
  body: BodyCapture;
  redirects: RedirectHop[];
  finalUrl: string;
  /** What was not read as received (headers past the limit, for one). */
  notes?: string[];
}

export interface RunRecord {
  id: string;
  projectId: string;
  savedRequestId: string | null;
  collectionId: string | null;
  environmentId: string | null;
  collectionRunId: string | null;
  appRunSessionId: string | null;
  trafficEventId: string | null;
  /** Null when the send was refused before a target was known. */
  targetKind: TargetKind | null;
  method: string;
  url: string;
  request: RunRequest;
  response: RunResponse | null;
  statusCode: number | null;
  durationMs: number | null;
  firstByteMs: number | null;
  requestBytes: number;
  responseBytes: number;
  outcome: RunOutcome;
  error: string | null;
  checks: CheckOutcome[];
  createdBy: string;
  createdAt: string;
}

/** A run without its bodies, for lists. */
export type RunSummary = Omit<RunRecord, 'request' | 'response'> & { checksPassed: number; checksFailed: number };

export interface RunInput {
  projectId: string;
  links?: RunLinks;
  targetKind: TargetKind | null;
  outcome: RunOutcome;
  sent: SentRequest;
  result?: SendResult;
  partial?: SendPartial;
  error?: string | null;
  checks?: CheckOutcome[];
  /** Values from secret variables, to be masked wherever they appear. */
  secretValues?: readonly string[];
}

const MASK_HEADERS: ReadonlySet<string> = new Set([...CREDENTIAL_HEADERS, ...SECRET_HEADERS]);
/** Below this length a secret is masked only where it stands alone (between non-letters), so a PIN of 42 does not erase every 42 in a page. */
const SHORT_SECRET = 4;

/**
 * Every form a secret may take on the wire or in text: as typed, URL-encoded by encodeURIComponent and
 * by URLSearchParams (space as +, and !'()~ escaped), inside JSON text, and as base64 (a Basic header
 * echoed back). Longest first, so a form that contains another is replaced whole.
 */
export function secretForms(secrets: readonly string[]): string[] {
  const forms = new Set<string>();
  for (const s of secrets) {
    if (typeof s !== 'string' || s.length === 0) continue;
    forms.add(s);
    forms.add(encodeURIComponent(s));
    forms.add(new URLSearchParams({ v: s }).toString().slice(2));
    forms.add(encodeURI(s));
    // What the URL serialiser puts on the wire for http(s): a Params row is encodeURIComponent'd and the
    // query then escapes ' as %27; a value typed into the address keeps ( ) ! ~ | and escapes only the
    // query set (C0 controls, space, " # < > ' and non-ASCII). A host name is lower-cased.
    forms.add(encodeURIComponent(s).replace(/'/g, '%27'));
    forms.add(s.replace(/[\u0000- "#<>'\u007f]|[^\u0000-\u007f]/gu, (c) => [...Buffer.from(c, 'utf8')].map((b) => `%${b.toString(16).toUpperCase().padStart(2, '0')}`).join('')));
    forms.add(s.toLowerCase());
    forms.add(JSON.stringify(s).slice(1, -1));
    if (s.length >= SHORT_SECRET) forms.add(Buffer.from(s, 'utf8').toString('base64').replace(/=+$/, ''));
  }
  return [...forms].sort((a, b) => b.length - a.length);
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function maskSecrets(text: string, forms: readonly string[]): string {
  let out = text;
  for (const s of forms) {
    if (!out.includes(s)) continue;
    out = s.length >= SHORT_SECRET ? out.split(s).join(MASKED) : out.replace(new RegExp(`(?<![A-Za-z0-9])${escapeRegExp(s)}(?![A-Za-z0-9])`, 'g'), MASKED);
  }
  return out;
}

/** The same over bytes, for a body kept as base64 (multipart with a secret field, a binary upload). */
export function maskSecretBytes(bytes: Buffer, forms: readonly string[]): Buffer {
  // latin1 maps each byte to one character and back, so UTF-8 forms can be replaced byte for byte.
  const asBytes = forms.map((f) => Buffer.from(f, 'utf8').toString('latin1'));
  const text = bytes.toString('latin1');
  const masked = maskSecrets(text, asBytes);
  return masked === text ? bytes : Buffer.from(masked, 'latin1');
}

/** The credentials written into an address (user:password@host), as typed and as the Basic header carries them. */
export function addressCredentialsOf(url: string): string[] {
  try {
    const u = new URL(url);
    if (!u.password) return [];
    const user = decodeURIComponent(u.username);
    const password = decodeURIComponent(u.password);
    return [password, Buffer.from(`${user}:${password}`, 'utf8').toString('base64')];
  } catch {
    return [];
  }
}

/** The credentials an auth setting puts on the wire, so they are masked wherever an echo repeats them. */
export function credentialValuesOf(auth: { type: string; token?: string; username?: string; password?: string; value?: string }): string[] {
  switch (auth.type) {
    case 'bearer':
      return auth.token ? [auth.token] : [];
    case 'basic':
      return [Buffer.from(`${auth.username ?? ''}:${auth.password ?? ''}`, 'utf8').toString('base64'), ...(auth.password ? [auth.password] : [])];
    case 'apikey':
      return auth.value ? [auth.value] : [];
    default:
      return [];
  }
}

/** A credential written the way an Authorization header carries it: `Bearer ...` or `Basic ...`. */
export function scrubAuthorization(text: string): string {
  return text.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9\-_.=+/]{16,}/gi, `$1 ${MASKED}`);
}

/** A bearer or basic credential, or a bare JWT, in free text. For addresses, headers and errors. */
export function scrubCredentials(text: string): string {
  return scrubAuthorization(text).replace(/\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]*/g, MASKED);
}

export function maskUrl(url: string, forms: readonly string[]): string {
  let text = url;
  try {
    const u = new URL(url);
    if (u.username || u.password) {
      u.username = '';
      u.password = '';
    }
    text = u.href;
  } catch {
    /* not a full address; mask the text as it is */
  }
  // In an address a space is %20 or +, so "Bearer <token>" is matched in that form too.
  return scrubCredentials(maskSecrets(text, forms)).replace(/\b(Bearer|Basic)(?:%20|\+)+(?:[A-Za-z0-9\-_.~=/]|%[0-9A-Fa-f]{2}){16,}/gi, `$1%20${MASKED}`);
}

/**
 * The credentials written out in credential header rows (Authorization, Cookie, API keys): history
 * masks the rows by name, and these values are masked wherever an echo repeats them in a body.
 */
export function credentialHeaderValuesOf(headers: readonly KeyValue[]): string[] {
  const out: string[] = [];
  for (const h of headers) {
    if (h.enabled === false || !h.value || !isMaskedHeader(h.key)) continue;
    out.push(h.value);
    const scheme = /^(?:Bearer|Basic)\s+(.+)$/i.exec(h.value);
    if (scheme) out.push(scheme[1]);
    if (h.key.toLowerCase() === 'cookie') {
      for (const pair of h.value.split(';')) {
        const at = pair.indexOf('=');
        const v = at >= 0 ? pair.slice(at + 1).trim() : '';
        if (v.length >= 8) out.push(v);
      }
    }
  }
  return out;
}

/** A header whose value history never keeps: Authorization, Cookie, Set-Cookie, API keys and the like. */
export function isMaskedHeader(name: string): boolean {
  return MASK_HEADERS.has(name.toLowerCase());
}

/** Check outcomes as a run or history keeps them: a detail may quote the address or a JSON value. */
export function maskChecks(checks: readonly CheckOutcome[], forms: readonly string[]): CheckOutcome[] {
  return checks.map((c) => ({ ...c, detail: scrubCredentials(maskSecrets(c.detail, forms)) }));
}

export function maskHeaders(headers: readonly KeyValue[], forms: readonly string[]): KeyValue[] {
  return headers.map((h) => (MASK_HEADERS.has(h.key.toLowerCase()) ? { key: h.key, value: MASKED } : { key: h.key, value: scrubCredentials(maskSecrets(h.value, forms)) }));
}

/** An address with its secret values masked, for callers outside a run (the refusal's audit entry). */
export function maskUrlWithSecrets(url: string, secrets: readonly string[]): string {
  return maskUrl(url, secretForms(secrets));
}

export function maskBody(body: BodyCapture, forms: readonly string[]): BodyCapture {
  if (body.kind === 'text' && body.text !== undefined) return { ...body, text: scrubAuthorization(maskSecrets(body.text, forms)) };
  if (body.kind === 'base64' && body.base64 && forms.length) {
    const bytes = Buffer.from(body.base64, 'base64');
    const masked = maskSecretBytes(bytes, forms);
    return masked === bytes ? body : { ...body, base64: masked.toString('base64'), note: [body.note, 'secret values in these bytes are replaced by <masked>'].filter(Boolean).join('; ') };
  }
  return body;
}

/** The run as history keeps it: nothing in it is a credential or a secret value. */
export function maskRun(input: RunInput): Omit<RunRecord, 'id' | 'createdBy' | 'createdAt'> {
  const forms = secretForms(input.secretValues ?? []);
  const links = input.links ?? {};
  const result = input.result;
  const redirects = (result?.redirects ?? input.partial?.redirects ?? []).map((r) => ({ ...r, from: maskUrl(r.from, forms), location: maskUrl(r.location, forms) }));
  const response: RunResponse | null = result
    ? {
        status: result.status,
        statusText: result.statusText,
        headers: maskHeaders(result.headers, forms),
        body: maskBody(result.body, forms),
        redirects,
        finalUrl: maskUrl(result.finalUrl, forms),
        ...(result.notes?.length ? { notes: result.notes } : {}),
      }
    : null;
  const checks = maskChecks(input.checks ?? [], forms);
  return {
    projectId: input.projectId,
    savedRequestId: links.savedRequestId ?? null,
    collectionId: links.collectionId ?? null,
    environmentId: links.environmentId ?? null,
    collectionRunId: links.collectionRunId ?? null,
    appRunSessionId: links.appRunSessionId ?? null,
    trafficEventId: links.trafficEventId ?? null,
    targetKind: input.targetKind,
    method: input.sent.method,
    url: maskUrl(input.sent.url, forms),
    request: { headers: maskHeaders(input.sent.headers, forms), body: maskBody(input.sent.body, forms), ...(input.sent.notes?.length ? { notes: input.sent.notes } : {}) },
    response,
    statusCode: result?.status ?? null,
    durationMs: result?.timing.totalMs ?? input.partial?.totalMs ?? null,
    firstByteMs: result?.timing.firstByteMs ?? null,
    requestBytes: result?.requestBytes ?? input.partial?.requestBytes ?? 0,
    responseBytes: result?.body.bytes ?? 0,
    outcome: input.outcome,
    error: input.error ? maskSecrets(scrubCredentials(input.error), forms) : null,
    checks,
  };
}

/**
 * Write the run. The caller is inside the tenant scope. A saved request, collection or environment the
 * send named may be deleted while the send is in flight; the link is then written empty (the row's own
 * ON DELETE SET NULL would have done the same a moment later) instead of failing the whole record.
 */
export async function recordRun(tenantId: string, userId: string, input: RunInput): Promise<RunRecord> {
  const masked = maskRun(input);
  const record: RunRecord = { ...masked, id: nanoid(), createdBy: userId, createdAt: new Date().toISOString() };
  const linked = await q1<{ saved_request_id: string | null; collection_id: string | null; environment_id: string | null }>(
    `INSERT INTO request_runs (
       id, tenant_id, project_id, saved_request_id, collection_id, environment_id, collection_run_id, app_run_session_id, traffic_event_id,
       target_kind, method, url, request, response, status_code, duration_ms, first_byte_ms, request_bytes, response_bytes,
       outcome, error, checks, created_by, created_at)
     VALUES ($1,$2,$3,
       (SELECT id FROM saved_requests WHERE id = $4 AND tenant_id = $2),
       (SELECT id FROM request_collections WHERE id = $5 AND tenant_id = $2),
       (SELECT id FROM request_environments WHERE id = $6 AND tenant_id = $2),
       $7,$8,$9,$10,$11,$12,$13::jsonb,$14::jsonb,$15,$16,$17,$18,$19,$20,$21,$22::jsonb,$23,$24)
     RETURNING saved_request_id, collection_id, environment_id`,
    [
      record.id,
      tenantId,
      record.projectId,
      record.savedRequestId,
      record.collectionId,
      record.environmentId,
      record.collectionRunId,
      record.appRunSessionId,
      record.trafficEventId,
      record.targetKind,
      record.method,
      record.url,
      JSON.stringify(record.request),
      record.response ? JSON.stringify(record.response) : null,
      record.statusCode,
      record.durationMs,
      record.firstByteMs,
      record.requestBytes,
      record.responseBytes,
      record.outcome,
      record.error,
      JSON.stringify(record.checks),
      record.createdBy,
      record.createdAt,
    ]
  );
  return { ...record, savedRequestId: linked?.saved_request_id ?? null, collectionId: linked?.collection_id ?? null, environmentId: linked?.environment_id ?? null };
}

type RunRow = {
  id: string;
  project_id: string;
  saved_request_id: string | null;
  collection_id: string | null;
  environment_id: string | null;
  collection_run_id: string | null;
  app_run_session_id: string | null;
  traffic_event_id: string | null;
  target_kind: TargetKind | null;
  method: string;
  url: string;
  request?: RunRequest;
  response?: RunResponse | null;
  status_code: number | null;
  duration_ms: number | null;
  first_byte_ms: number | null;
  request_bytes: number;
  response_bytes: number;
  outcome: RunOutcome;
  error: string | null;
  checks: CheckOutcome[] | null;
  created_by: string;
  created_at: string;
};

const SUMMARY_COLUMNS = `id, project_id, saved_request_id, collection_id, environment_id, collection_run_id, app_run_session_id, traffic_event_id,
  target_kind, method, url, status_code, duration_ms, first_byte_ms, request_bytes, response_bytes, outcome, error, checks, created_by, created_at`;

function common(r: RunRow): Omit<RunRecord, 'request' | 'response'> {
  return {
    id: r.id,
    projectId: r.project_id,
    savedRequestId: r.saved_request_id,
    collectionId: r.collection_id,
    environmentId: r.environment_id,
    collectionRunId: r.collection_run_id,
    appRunSessionId: r.app_run_session_id,
    trafficEventId: r.traffic_event_id,
    targetKind: r.target_kind,
    method: r.method,
    url: r.url,
    statusCode: r.status_code,
    durationMs: r.duration_ms,
    firstByteMs: r.first_byte_ms,
    requestBytes: Number(r.request_bytes ?? 0),
    responseBytes: Number(r.response_bytes ?? 0),
    outcome: r.outcome,
    error: r.error,
    checks: Array.isArray(r.checks) ? r.checks : [],
    createdBy: r.created_by,
    createdAt: r.created_at,
  };
}

export function summarise(run: Omit<RunRecord, 'request' | 'response'>): RunSummary {
  const { request: _request, response: _response, ...rest } = run as RunRecord;
  return { ...rest, checksPassed: run.checks.filter((c) => c.status === 'passed').length, checksFailed: run.checks.filter((c) => c.status === 'failed').length };
}

/** Newest first, without bodies. The caller is inside the tenant scope. */
export async function listRuns(tenantId: string, projectId: string, options: { savedRequestId?: string; limit?: number; before?: string } = {}): Promise<RunSummary[]> {
  // A project that is not this tenant's is not found, rather than an empty history that looks real.
  const project = await q1<{ id: string }>('SELECT id FROM projects WHERE id = $1 AND tenant_id = $2', [projectId, tenantId]);
  if (!project) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
  // A whole number of rows, whatever was asked (1.5 used to reach PostgreSQL and fail there).
  const limit = Math.min(Math.max(1, Math.floor(Number(options.limit ?? 50)) || 50), 200);
  // Older pages: the rows created before the last one shown (created_at is ISO text, so it orders as time).
  const rows = await q<RunRow>(
    `SELECT ${SUMMARY_COLUMNS} FROM request_runs
      WHERE tenant_id = $1 AND project_id = $2 AND ($3::text IS NULL OR saved_request_id = $3) AND ($5::text IS NULL OR created_at < $5)
      ORDER BY created_at DESC LIMIT $4`,
    [tenantId, projectId, options.savedRequestId ?? null, limit, options.before ?? null]
  );
  return rows.map((r) => summarise(common(r)));
}

export async function getRun(tenantId: string, id: string): Promise<RunRecord | null> {
  const r = await q1<RunRow>(`SELECT * FROM request_runs WHERE tenant_id = $1 AND id = $2`, [tenantId, id]);
  if (!r) return null;
  return { ...common(r), request: r.request ?? { headers: [], body: { kind: 'none', bytes: 0, truncated: false, contentType: null } }, response: r.response ?? null };
}
