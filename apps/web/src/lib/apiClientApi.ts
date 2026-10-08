/**
 * The console's view of the API client routes (7 October 2026): the shapes the API answers with,
 * one function per route, and the browser-side store for secret variable values. Secret values
 * never leave this computer except inside the request that uses them; they live in localStorage,
 * per environment, until the person forgets them.
 */
import { API_URL, api, getToken } from './api';

export const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE'] as const;
export type Method = (typeof METHODS)[number];

export interface KeyValue {
  key: string;
  value: string;
  enabled?: boolean;
}

export interface FormField extends KeyValue {
  kind?: 'text' | 'file';
  fileName?: string;
  contentType?: string;
}

export type RawLanguage = 'json' | 'text' | 'xml' | 'html' | 'javascript';

export type BodySpec =
  | { mode: 'none' }
  | { mode: 'raw'; text: string; language?: RawLanguage; contentType?: string }
  | { mode: 'urlencoded'; fields: KeyValue[] }
  | { mode: 'formdata'; fields: FormField[] }
  | { mode: 'binary'; base64: string; contentType?: string; fileName?: string };

export type AuthSpec =
  | { type: 'inherit' }
  | { type: 'noauth' }
  | { type: 'bearer'; token: string }
  | { type: 'basic'; username: string; password: string }
  | { type: 'apikey'; key: string; value: string; in: 'header' | 'query' };

export interface RequestSpec {
  method: Method;
  url: string;
  query: KeyValue[];
  headers: KeyValue[];
  body: BodySpec;
  auth: AuthSpec;
}

export interface Expectation {
  status?: number[];
  statusBelow?: number;
  bodyContains?: string[];
  bodyExcludes?: string[];
  headersAbsent?: string[];
  headersPresent?: string[];
  jsonEquals?: Array<{ path: string; value: unknown }>;
}

export interface RequestCheck {
  id: string;
  title: string;
  expect: Expectation;
}

export interface CheckOutcome {
  id: string;
  title: string;
  kind: 'behaviour' | 'security';
  status: 'passed' | 'failed' | 'not_run';
  detail: string;
}

export interface BodyCapture {
  kind: 'text' | 'base64' | 'none';
  text?: string;
  base64?: string;
  bytes: number;
  truncated: boolean;
  contentType: string | null;
  encoding?: string;
  note?: string;
}

export interface RedirectHop {
  hop: number;
  status: number;
  from: string;
  location: string;
}

export type TargetKind = 'loopback' | 'env_allowlist' | 'tenant_allowlist' | 'app_run';

export interface SendResponse {
  status: number;
  statusText: string;
  headers: KeyValue[];
  body: BodyCapture;
  timing: { totalMs: number; firstByteMs: number };
  requestBytes: number;
  redirects: RedirectHop[];
  target: { kind: TargetKind; sessionId?: string };
  finalUrl: string;
  /** `notes` says what was sent differently from what was written, such as a Host row left out. */
  sent: { method: string; url: string; headers: KeyValue[]; body: BodyCapture; notes?: string[] };
  /** What was not read as received, such as headers past the limit. */
  notes?: string[];
}

export type RunOutcome = 'ok' | 'refused' | 'error' | 'timeout';

export interface RunSummary {
  id: string;
  projectId: string;
  savedRequestId: string | null;
  collectionId: string | null;
  environmentId: string | null;
  /** Set when the send was one item of a collection run. */
  collectionRunId?: string | null;
  targetKind: TargetKind | null;
  method: string;
  url: string;
  statusCode: number | null;
  durationMs: number | null;
  firstByteMs: number | null;
  requestBytes: number;
  responseBytes: number;
  outcome: RunOutcome;
  error: string | null;
  checks: CheckOutcome[];
  checksPassed: number;
  checksFailed: number;
  createdBy: string;
  createdAt: string;
}

export interface RunRecord extends Omit<RunSummary, 'checksPassed' | 'checksFailed'> {
  request: { headers: KeyValue[]; body: BodyCapture; notes?: string[] };
  response: { status: number; statusText: string; headers: KeyValue[]; body: BodyCapture; redirects: RedirectHop[]; finalUrl: string; notes?: string[] } | null;
}

export interface SendResult {
  /** Null when history could not keep the send; historyError then says why. */
  run: RunSummary | null;
  response: SendResponse | null;
  checks: CheckOutcome[];
  historyError?: string;
  /** Set when no answer came back and history could not keep the run that would have said so. */
  outcome?: RunOutcome;
  error?: string;
  /** A redirect that pointed outside the scope: the first request went, the refused hop did not. */
  refused?: { host: string | null; hop: number | null; message: string; redirects: RedirectHop[]; allowed: Omit<Targets, 'canAuthorize'> };
}

export interface AuthorizedHost {
  id: string;
  host: string;
  note: string;
  addedBy: string;
  addedAt: string;
}

export interface AppRunTarget {
  id: string;
  projectId: string;
  origin: string;
  proxyOrigin?: string;
}

export interface Targets {
  loopback: string[];
  envHosts: string[];
  tenantHosts: AuthorizedHost[];
  appRuns: AppRunTarget[];
  canAuthorize: boolean;
}

export interface Collection {
  id: string;
  projectId: string;
  name: string;
  description: string;
  variables: KeyValue[];
  auth: AuthSpec;
  sourceFormat: 'manual' | 'postman' | 'curl' | 'har' | 'raw';
  createdAt: string;
  updatedAt: string;
}

export interface CollectionSummary extends Collection {
  requests: number;
  folders: number;
}

export interface Folder {
  id: string;
  collectionId: string;
  parentId: string | null;
  name: string;
  description: string;
  position: number;
  auth: AuthSpec;
}

export interface SavedRequest extends RequestSpec {
  id: string;
  collectionId: string;
  folderId: string | null;
  name: string;
  position: number;
  description: string;
  checks: RequestCheck[];
  updatedAt: string;
}

export interface CollectionDetail {
  collection: Collection;
  folders: Folder[];
  requests: SavedRequest[];
}

export interface EnvironmentVariable extends KeyValue {
  secret?: boolean;
}

export interface Environment {
  id: string;
  projectId: string;
  name: string;
  variables: EnvironmentVariable[];
  updatedAt: string;
}

export interface ImportSummary {
  format: 'postman' | 'postman-environment' | 'curl' | 'har' | 'raw';
  requests: number;
  folders: number;
  variables: number;
  scriptsIgnored: number;
  credentialsReplaced: string[];
  warnings: string[];
}

export interface ImportResult {
  /** Null when the file was a Postman environment: only the environment is made. */
  collection: Collection | null;
  environment: Environment | null;
  summary: ImportSummary;
}

/** A failure the API explained with a code, and sometimes with more. */
export class ApiClientFailure extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details: Record<string, unknown> = {}
  ) {
    super(message);
    this.name = 'ApiClientFailure';
  }
}

/**
 * The words to show for a failed call. Our routes answer `{ error }` with the reason. Fastify's own
 * errors answer `{ statusCode, error: "Payload Too Large", message }`, where `error` is only the HTTP
 * reason phrase; for those the message says what happened, and a body that was too large says the limit.
 */
function failureText(res: Response, body: Record<string, unknown>): string {
  if (res.status === 413) return 'The request is larger than the 4 MB the API client accepts. A body can be at most 2 MB; send a smaller one.';
  if (typeof body.statusCode === 'number' && typeof body.message === 'string' && body.message) return body.message.charAt(0).toUpperCase() + body.message.slice(1);
  if (typeof body.error === 'string' && body.error) return body.error;
  if (typeof body.message === 'string' && body.message) return body.message;
  return res.statusText || `HTTP ${res.status}`;
}

/** A call whose failure body matters: the send answers 403 with the allow-list and 400 with the missing variables. */
async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = getToken();
  if (token) headers.set('Authorization', `Bearer ${token}`);
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  const res = await fetch(`${API_URL}${path}`, { ...init, headers });
  const text = await res.text();
  let body: Record<string, unknown> = {};
  try {
    body = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    body = {};
  }
  if (!res.ok) {
    throw new ApiClientFailure(res.status, typeof body.code === 'string' ? body.code : 'HTTP_ERROR', failureText(res, body), body);
  }
  return body as T;
}

// ---- targets -----------------------------------------------------------------------------------------------

export const loadTargets = () => api<Targets>('/api-client/targets');
export const authorizeHost = (input: { host: string; note?: string; confirmOwnership: boolean }) => call<{ host: AuthorizedHost }>('/api-client/targets', { method: 'POST', body: JSON.stringify(input) });
export const revokeHost = (id: string) => api<{ deleted: string }>(`/api-client/targets/${encodeURIComponent(id)}`, { method: 'DELETE' });

// ---- sending and history -----------------------------------------------------------------------------------

export interface SendInput {
  projectId: string;
  request: RequestSpec;
  environmentId?: string | null;
  collectionId?: string | null;
  savedRequestId?: string | null;
  secrets?: Record<string, string>;
  options?: { timeoutMs?: number; followRedirects?: boolean; maxRedirects?: number; insecureTls?: boolean };
  checks?: Array<{ id?: string; title?: string; expect: Expectation }>;
}

/** The API's own limit on a send (its route body limit). A body larger than 2 MB is refused before then, with words. */
const SEND_REQUEST_BYTES = 4 * 1024 * 1024;

export const send = (input: SendInput) => {
  const body = JSON.stringify(input);
  // Past the route limit the API answers 413 and closes the connection, which a browser reports only as
  // "Failed to fetch": refuse it here instead, saying why. Nothing is sent.
  if (new Blob([body]).size > SEND_REQUEST_BYTES) return Promise.reject(new ApiClientFailure(413, 'BODY_TOO_LARGE', `The request is larger than the ${formatBytes(SEND_REQUEST_BYTES)} the API client accepts. A body can be at most ${formatBytes(MAX_BODY_BYTES)}; nothing was sent.`));
  return call<SendResult>('/api-client/send', { method: 'POST', body });
};
/** Newest first; `before` (the createdAt of the oldest send shown) gives the next, older page. */
export const listHistory = (projectId: string, options: { savedRequestId?: string; before?: string; limit?: number } = {}) => {
  const q = new URLSearchParams({ projectId });
  if (options.savedRequestId) q.set('savedRequestId', options.savedRequestId);
  if (options.before) q.set('before', options.before);
  if (options.limit) q.set('limit', String(options.limit));
  return api<{ runs: RunSummary[] }>(`/api-client/history?${q}`);
};
export const getRun = (id: string) => api<{ run: RunRecord }>(`/api-client/history/${encodeURIComponent(id)}`);

// ---- collections -------------------------------------------------------------------------------------------

export const listCollections = (projectId: string) => api<{ collections: CollectionSummary[] }>(`/api-client/collections?projectId=${encodeURIComponent(projectId)}`);
export const getCollection = (id: string) => api<CollectionDetail>(`/api-client/collections/${encodeURIComponent(id)}`);
export const createCollection = (input: { projectId: string; name: string; description?: string; variables?: KeyValue[]; auth?: AuthSpec }) =>
  call<{ collection: Collection }>('/api-client/collections', { method: 'POST', body: JSON.stringify(input) });
export const updateCollection = (id: string, patch: Partial<Pick<Collection, 'name' | 'description' | 'variables' | 'auth'>>) =>
  call<{ collection: Collection }>(`/api-client/collections/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(patch) });
export const deleteCollection = (id: string) => call<{ deleted: string }>(`/api-client/collections/${encodeURIComponent(id)}`, { method: 'DELETE', body: JSON.stringify({ confirm: true }) });
export const createFolder = (collectionId: string, input: { name: string; parentId?: string | null }) =>
  call<{ folder: Folder }>(`/api-client/collections/${encodeURIComponent(collectionId)}/folders`, { method: 'POST', body: JSON.stringify(input) });
export const updateFolder = (id: string, patch: Partial<Pick<Folder, 'name' | 'parentId' | 'position'>>) => call<{ folder: Folder }>(`/api-client/folders/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(patch) });
export const deleteFolder = (id: string) => api<{ deleted: string }>(`/api-client/folders/${encodeURIComponent(id)}`, { method: 'DELETE' });

export interface SavedRequestInput extends RequestSpec {
  name: string;
  folderId?: string | null;
  description?: string;
  checks?: Array<{ id?: string; title?: string; expect: Expectation }>;
}

export const createRequest = (collectionId: string, input: SavedRequestInput) =>
  call<{ request: SavedRequest }>(`/api-client/collections/${encodeURIComponent(collectionId)}/requests`, { method: 'POST', body: JSON.stringify(input) });
export const updateRequest = (id: string, patch: Partial<SavedRequestInput>) => call<{ request: SavedRequest }>(`/api-client/requests/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(patch) });
export const deleteRequest = (id: string) => api<{ deleted: string }>(`/api-client/requests/${encodeURIComponent(id)}`, { method: 'DELETE' });
export const importCollection = (input: { projectId: string; text: string; name?: string }) => call<ImportResult>('/api-client/collections/import', { method: 'POST', body: JSON.stringify(input) });
export const exportPath = (collectionId: string) => `/api-client/collections/${encodeURIComponent(collectionId)}/export`;

// ---- collection runs ---------------------------------------------------------------------------------------

export type ItemStatus = 'pending' | 'running' | 'passed' | 'failed' | 'error' | 'skipped';

export interface CollectionRunItem {
  savedRequestId: string;
  name: string;
  path: string;
  method: string;
  url: string;
  runId: string | null;
  status: ItemStatus;
  statusCode: number | null;
  durationMs: number | null;
  checks: CheckOutcome[];
  error: string | null;
}

export interface CollectionRunTotals {
  items: number;
  passed: number;
  failed: number;
  errors: number;
  skipped: number;
}

export interface CollectionRunProgress {
  done: number;
  total: number;
  current: string | null;
  items: CollectionRunItem[];
  totals: CollectionRunTotals;
}

export interface CollectionRunResult {
  id: string;
  collectionId: string;
  environmentId: string | null;
  status: 'running' | 'done' | 'failed' | 'stopped';
  totals: CollectionRunTotals;
  items: CollectionRunItem[];
  startedAt: string;
  finishedAt: string | null;
  error: string | null;
}

export interface CollectionRunView {
  id: string;
  status: 'running' | 'done' | 'failed';
  progress: CollectionRunProgress | null;
  result: CollectionRunResult | null;
  error: string | null;
  elapsedMs: number;
}

export const startCollectionRun = (collectionId: string, input: { environmentId?: string | null; secrets?: Record<string, string>; options?: SendInput['options'] }) =>
  call<{ job: CollectionRunView }>(`/api-client/collections/${encodeURIComponent(collectionId)}/run`, { method: 'POST', body: JSON.stringify(input) });
export const getCollectionRun = (id: string) => api<{ job: CollectionRunView }>(`/api-client/collection-runs/${encodeURIComponent(id)}`);
export const stopCollectionRun = (id: string) => api<{ job: CollectionRunView }>(`/api-client/collection-runs/${encodeURIComponent(id)}/stop`, { method: 'POST' });
export const listCollectionRuns = (collectionId: string) => api<{ runs: CollectionRunResult[] }>(`/api-client/collections/${encodeURIComponent(collectionId)}/runs`);

// ---- running an uploaded application ----------------------------------------------------------------------

export interface ImagePlan {
  image: string;
  role: 'app' | 'service';
  present: boolean | null;
  approxBytes: number | null;
}

export interface AppRunPlan {
  projectId: string;
  runner: 'iis-express' | 'container' | null;
  stack: string | null;
  images: ImagePlan[];
  needsApproval: boolean;
  needsHostRunOptIn: boolean;
  hostRunAllowed: boolean;
  cannotRun: string[];
  notes: string[];
  limits: { perProject: number; perTenant: number; idleMinutes: number };
}

export interface AppRunSession {
  id: string;
  projectId: string;
  runner: 'iis-express' | 'container';
  stack: string | null;
  status: 'starting' | 'running' | 'stopping' | 'stopped' | 'failed';
  url: string | null;
  proxyUrl: string | null;
  problem: string | null;
  notes: Record<string, unknown> & { steps?: string[] };
  idleTimeoutMs: number;
  lastActivityAt: string;
  startedAt: string;
  stoppedAt: string | null;
  stopReason: string | null;
  idleRemainingMs?: number;
}

export const planAppRun = (projectId: string) => api<{ plan: AppRunPlan }>(`/api-client/app-runs/plan?projectId=${encodeURIComponent(projectId)}`);
export const listAppRuns = (projectId: string) => api<{ sessions: AppRunSession[] }>(`/api-client/app-runs?projectId=${encodeURIComponent(projectId)}`);
export const startAppRun = (input: { projectId: string; pullApproved?: boolean; idleTimeoutMinutes?: number }) => call<{ session: AppRunSession }>('/api-client/app-runs', { method: 'POST', body: JSON.stringify(input) });
export const getAppRun = (id: string) => api<{ session: AppRunSession }>(`/api-client/app-runs/${encodeURIComponent(id)}`);
export const stopAppRun = (id: string) => api<{ session: AppRunSession }>(`/api-client/app-runs/${encodeURIComponent(id)}`, { method: 'DELETE' });

// ---- environments ------------------------------------------------------------------------------------------

export const listEnvironments = (projectId: string) => api<{ environments: Environment[] }>(`/api-client/environments?projectId=${encodeURIComponent(projectId)}`);
export const createEnvironment = (input: { projectId: string; name: string; variables?: EnvironmentVariable[] }) =>
  call<{ environment: Environment }>('/api-client/environments', { method: 'POST', body: JSON.stringify(input) });
export const updateEnvironment = (id: string, patch: { name?: string; variables?: EnvironmentVariable[] }) =>
  call<{ environment: Environment }>(`/api-client/environments/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(patch) });
export const deleteEnvironment = (id: string) => api<{ deleted: string }>(`/api-client/environments/${encodeURIComponent(id)}`, { method: 'DELETE' });
export const environmentExportPath = (id: string) => `/api-client/environments/${encodeURIComponent(id)}/export`;

// ---- secret values, in this browser only --------------------------------------------------------------------

const SECRETS_PREFIX = 'apic_secrets:';
/** Whose secrets these are: values are kept per workspace and person, so a teammate on the same browser does not get them. */
let secretsOwner = '';

export function setSecretsOwner(tenantId: string, userId: string): void {
  secretsOwner = tenantId && userId ? `${tenantId}:${userId}:` : '';
}

function secretsKey(environmentId: string): string | null {
  return secretsOwner && environmentId ? `${SECRETS_PREFIX}${secretsOwner}${environmentId}` : null;
}

/** Every secret value this browser keeps, for every person: called on sign out. */
export function forgetAllSecrets(): void {
  if (typeof window === 'undefined') return;
  try {
    const keys: string[] = [];
    for (let i = 0; i < localStorage.length; i += 1) {
      const key = localStorage.key(i);
      if (key?.startsWith(SECRETS_PREFIX)) keys.push(key);
    }
    for (const key of keys) localStorage.removeItem(key);
  } catch {
    /* storage unavailable: nothing was kept */
  }
}

export function loadSecrets(environmentId: string): Record<string, string> {
  const key = secretsKey(environmentId);
  if (typeof window === 'undefined' || !key) return {};
  try {
    const raw = localStorage.getItem(key);
    const parsed = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
    return Object.fromEntries(Object.entries(parsed).filter(([, v]) => typeof v === 'string')) as Record<string, string>;
  } catch {
    return {};
  }
}

export function saveSecrets(environmentId: string, secrets: Record<string, string>): void {
  const key = secretsKey(environmentId);
  if (typeof window === 'undefined' || !key) return;
  try {
    const kept = Object.fromEntries(Object.entries(secrets).filter(([, v]) => v !== ''));
    if (Object.keys(kept).length) localStorage.setItem(key, JSON.stringify(kept));
    else localStorage.removeItem(key);
  } catch {
    /* storage unavailable: the values live for this page only */
  }
}

export function forgetSecrets(environmentId: string): void {
  const key = secretsKey(environmentId);
  if (typeof window === 'undefined' || !key) return;
  try {
    localStorage.removeItem(key);
  } catch {
    /* nothing to forget */
  }
}

/** The secret values a send may carry: rows of the environment that are secret, switched on and named by the request (or by a variable it names). */
export function secretsFor(environment: Environment | null, secrets: Record<string, string>, names: readonly string[] | null): Record<string, string> {
  if (!environment) return {};
  const wanted = names ? new Set(names) : null;
  const out: Record<string, string> = {};
  for (const v of environment.variables) {
    if (!v.secret || v.enabled === false || !secrets[v.key]) continue;
    if (wanted && !wanted.has(v.key)) continue;
    out[v.key] = secrets[v.key];
  }
  return out;
}

/**
 * Every variable a request needs, following variables whose values name other variables
 * ({{baseUrl}} = {{scheme}}://{{host}}), so a secret used only through another variable is still sent.
 */
export function namesNeeded(direct: readonly string[], layers: ReadonlyArray<readonly KeyValue[]>): string[] {
  const values = new Map<string, string>();
  for (const layer of [...layers].reverse()) for (const row of layer) if (row.enabled !== false && typeof row.value === 'string') values.set(row.key, row.value);
  const seen = new Set<string>();
  const queue = [...direct];
  while (queue.length) {
    const name = queue.shift()!;
    if (seen.has(name)) continue;
    seen.add(name);
    const value = values.get(name);
    if (value) for (const m of value.matchAll(PLACEHOLDER)) if (!seen.has(m[1])) queue.push(m[1]);
  }
  return [...seen];
}

/** The largest file a body may carry: the API sends at most 2 MB. */
export const MAX_BODY_BYTES = 2 * 1024 * 1024;
/** The largest import the API reads (its route limit, less room for the rest of the call). */
export const MAX_IMPORT_BYTES = 4 * 1024 * 1024 - 4096;
/** The import route's own limit: the text inside JSON, where quotes, backslashes and line breaks take two bytes each. */
export const MAX_IMPORT_REQUEST_BYTES = 2 * 4 * 1024 * 1024 + 64 * 1024 - 4096;

// ---- small helpers the components share ----------------------------------------------------------------------

export const PLACEHOLDER = /\{\{\s*([A-Za-z_][\w.-]*)\s*\}\}/g;

/** Every variable name a request names, once each. */
export function placeholdersIn(spec: RequestSpec): string[] {
  const texts: string[] = [spec.url];
  for (const row of [...spec.query, ...spec.headers]) if (row.enabled !== false) texts.push(row.key, row.value);
  if (spec.body.mode === 'raw') texts.push(spec.body.text);
  if (spec.body.mode === 'urlencoded' || spec.body.mode === 'formdata') {
    for (const f of spec.body.fields as FormField[]) if (f.enabled !== false && f.kind !== 'file') texts.push(f.key, f.value);
  }
  if (spec.auth.type === 'bearer') texts.push(spec.auth.token);
  if (spec.auth.type === 'basic') texts.push(spec.auth.username, spec.auth.password);
  if (spec.auth.type === 'apikey') texts.push(spec.auth.key, spec.auth.value);
  const names: string[] = [];
  for (const text of texts) for (const m of text.matchAll(PLACEHOLDER)) if (!names.includes(m[1])) names.push(m[1]);
  return names;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export function formatMs(n: number): string {
  return n < 1000 ? `${n} ms` : `${(n / 1000).toFixed(2)} s`;
}

export function statusClass(status: number): string {
  if (status >= 500) return 'apic-status-5xx';
  if (status >= 400) return 'apic-status-4xx';
  if (status >= 300) return 'apic-status-3xx';
  if (status >= 200) return 'apic-status-2xx';
  return '';
}
