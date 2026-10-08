/**
 * Collections, folders, saved requests and environments (7 October 2026).
 *
 * The workspace a tester keeps: collections per project with a folder tree and saved requests, and
 * environments that give the {{variables}} their values. Everything here runs inside the caller's
 * tenant transaction. Two rules hold on every write:
 *   - a saved row never holds a credential: a literal value in a credential header, a literal bearer
 *     token, basic password or API key, or a variable value that looks like a token is refused with
 *     the reason, and the person is told to use a secret variable instead;
 *   - a secret environment variable keeps its name and an empty value, whatever was sent.
 * Importing follows the same rules by turning credentials into secret variables (postman.ts).
 */
import { nanoid } from 'nanoid';
import { exec, q, q1 } from '../../db/client';
import { writeAudit } from '../audit';
import { parseChecks, type RequestCheck } from './checks';
import { ApiClientError } from './errors';
import {
  credentialInAddress,
  credentialInVariable,
  headerHoldsCredential,
  isCredentialHeader,
  onlyTemplates,
  queryHoldsCredential,
  readImportAny,
  writePostmanCollection,
  writePostmanEnvironment,
  type ImportSummary,
  type ImportedFolder,
  type ImportedRequest,
} from './postman';
import { parseAuth, parseKeyValues, parseRequestSpec, type AuthSpec, type BodySpec, type KeyValue, type Method, type RequestSpec } from './types';
import type { EnvironmentVariable } from './variables';

export type SourceFormat = 'manual' | 'postman' | 'curl' | 'har' | 'raw';

export interface CollectionRecord {
  id: string;
  projectId: string;
  name: string;
  description: string;
  variables: KeyValue[];
  auth: AuthSpec;
  sourceFormat: SourceFormat;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface CollectionSummary extends CollectionRecord {
  requests: number;
  folders: number;
}

export interface FolderRecord {
  id: string;
  collectionId: string;
  parentId: string | null;
  name: string;
  description: string;
  position: number;
  auth: AuthSpec;
  createdAt: string;
  updatedAt: string;
}

export interface SavedRequestRecord {
  id: string;
  collectionId: string;
  folderId: string | null;
  name: string;
  position: number;
  description: string;
  method: Method;
  url: string;
  query: KeyValue[];
  headers: KeyValue[];
  body: BodySpec;
  auth: AuthSpec;
  checks: RequestCheck[];
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface EnvironmentRecord {
  id: string;
  projectId: string;
  name: string;
  variables: EnvironmentVariable[];
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

const MAX_NAME = 200;
const MAX_ENV_NAME = 100;
const MAX_DESCRIPTION = 5000;
const SOURCE_FORMATS: readonly SourceFormat[] = ['manual', 'postman', 'curl', 'har', 'raw'];
const CREDENTIAL_ADVICE = 'SPECTRA does not store credentials. Put it in an environment as a secret variable and write {{name}} here.';

const now = () => new Date().toISOString();

function invalid(code: string, message: string): never {
  throw new ApiClientError(400, code, message);
}

/** PostgreSQL text cannot hold a NUL character; one in a name or description is refused, not a 500. */
const NUL = '\u0000';
/** Positions order siblings in a tree; the column is a 32-bit integer, and a tree never needs more. */
const MAX_POSITION = 1_000_000;

function readName(value: unknown, field: string, code: string, max = MAX_NAME): string {
  if (typeof value !== 'string' || !value.trim()) invalid(code, `${field} is required.`);
  const name = value.trim();
  if (name.length > max) invalid(code, `${field} is longer than ${max} characters.`);
  if (name.includes(NUL)) invalid(code, `${field} contains a NUL character.`);
  return name;
}

function readDescription(value: unknown, code: string): string {
  if (value === undefined || value === null) return '';
  if (typeof value !== 'string') invalid(code, 'description must be text.');
  if (value.length > MAX_DESCRIPTION) invalid(code, `description is longer than ${MAX_DESCRIPTION} characters.`);
  if (value.includes(NUL)) invalid(code, 'description contains a NUL character.');
  return value;
}

function readPosition(value: unknown, code: string): number | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > MAX_POSITION) invalid(code, `position must be a whole number from 0 to ${MAX_POSITION}.`);
  return value;
}

/** A name a {{placeholder}} can refer to. */
const VARIABLE_NAME = /^[A-Za-z_][\w.-]*$/;

/**
 * Variable rows as they will be stored: blank rows dropped, names a {{placeholder}} cannot refer to
 * refused, a name given twice refused, and a plain value that is a credential (named or shaped like
 * one) refused with the advice to keep it as a secret.
 */
function checkVariableRows<T extends KeyValue & { secret?: boolean }>(list: readonly T[], code: string, where: string, advice: string): T[] {
  const out: T[] = [];
  const seen = new Set<string>();
  for (const row of list) {
    const key = row.key.trim();
    if (!key) {
      if (row.value.trim()) invalid(code, `A ${where.toLowerCase()} has a value but no name.`);
      continue;
    }
    if (!VARIABLE_NAME.test(key)) invalid(code, `"${key}" cannot be written as {{${key}}}: use letters, digits, _ . or -, starting with a letter or _.`);
    if (seen.has(key)) invalid(code, `The ${where.toLowerCase()} "${key}" appears twice.`);
    seen.add(key);
    if (!row.secret && credentialInVariable(key, row.value)) invalid(code, `${where} "${key}" holds what looks like a credential. ${advice}`);
    out.push({ ...row, key });
  }
  return out;
}

function assertNoCredentialAuth(auth: AuthSpec, code: string): void {
  const literal = (v: string) => v !== '' && !onlyTemplates(v);
  if (auth.type === 'bearer' && literal(auth.token)) invalid(code, `The bearer token is written out. ${CREDENTIAL_ADVICE}`);
  if (auth.type === 'basic' && literal(auth.password)) invalid(code, `The basic auth password is written out. ${CREDENTIAL_ADVICE}`);
  if (auth.type === 'apikey' && literal(auth.value)) invalid(code, `The API key is written out. ${CREDENTIAL_ADVICE}`);
}

function assertNoCredentialHeaders(headers: readonly KeyValue[], code: string): void {
  for (const h of headers) {
    if (!headerHoldsCredential(h.key, h.value)) continue;
    invalid(code, isCredentialHeader(h.key) ? `The ${h.key} header is written out. ${CREDENTIAL_ADVICE}` : `The ${h.key} header holds what looks like a credential. ${CREDENTIAL_ADVICE}`);
  }
}

/** The address and the query rows: no password, JWT or credential parameter written out. */
function assertNoCredentialAddress(spec: RequestSpec, code: string): void {
  const problem = credentialInAddress(spec.url);
  if (problem) invalid(code, problem);
  for (const row of spec.query) if (queryHoldsCredential(row.key, row.value)) invalid(code, `The ${row.key} parameter holds a credential. ${CREDENTIAL_ADVICE}`);
}

async function requireProject(tenantId: string, projectId: string): Promise<void> {
  const project = await q1<{ id: string }>('SELECT id FROM projects WHERE id = $1 AND tenant_id = $2', [projectId, tenantId]);
  if (!project) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
}

// ---- collections -------------------------------------------------------------------------------------------

type CollectionRow = { id: string; project_id: string; name: string; description: string; variables: unknown; auth: unknown; source_format: SourceFormat; created_by: string; created_at: string; updated_at: string; requests?: string; folders?: string };

function collectionOf(r: CollectionRow): CollectionRecord {
  return {
    id: r.id,
    projectId: r.project_id,
    name: r.name,
    description: r.description,
    variables: Array.isArray(r.variables) ? (r.variables as KeyValue[]) : [],
    auth: parseAuth(r.auth, { type: 'noauth' }),
    sourceFormat: r.source_format,
    createdBy: r.created_by,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export async function listCollections(tenantId: string, projectId: string): Promise<CollectionSummary[]> {
  await requireProject(tenantId, projectId);
  const rows = await q<CollectionRow>(
    `SELECT c.*,
            (SELECT count(*) FROM saved_requests r WHERE r.tenant_id = c.tenant_id AND r.collection_id = c.id)::text AS requests,
            (SELECT count(*) FROM request_folders f WHERE f.tenant_id = c.tenant_id AND f.collection_id = c.id)::text AS folders
       FROM request_collections c WHERE c.tenant_id = $1 AND c.project_id = $2 ORDER BY c.updated_at DESC`,
    [tenantId, projectId]
  );
  return rows.map((r) => ({ ...collectionOf(r), requests: Number(r.requests ?? 0), folders: Number(r.folders ?? 0) }));
}

async function collectionRow(tenantId: string, id: string): Promise<CollectionRecord> {
  const row = await q1<CollectionRow>('SELECT * FROM request_collections WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
  if (!row) throw new ApiClientError(404, 'COLLECTION_NOT_FOUND', 'That collection does not exist.');
  return collectionOf(row);
}

export async function getCollection(tenantId: string, id: string): Promise<{ collection: CollectionRecord; folders: FolderRecord[]; requests: SavedRequestRecord[] } | null> {
  const row = await q1<CollectionRow>('SELECT * FROM request_collections WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
  if (!row) return null;
  const folders = await q<FolderRow>('SELECT * FROM request_folders WHERE tenant_id = $1 AND collection_id = $2 ORDER BY position, created_at, name', [tenantId, id]);
  const requests = await q<RequestRow>('SELECT * FROM saved_requests WHERE tenant_id = $1 AND collection_id = $2 ORDER BY position, created_at, name', [tenantId, id]);
  return { collection: collectionOf(row), folders: folders.map(folderOf), requests: requests.map(requestOf) };
}

interface CollectionInput {
  name: string;
  description: string;
  variables: KeyValue[];
  auth: AuthSpec;
  sourceFormat: SourceFormat;
}

function readCollectionInput(value: unknown, existing?: CollectionRecord): CollectionInput {
  if (!value || typeof value !== 'object') invalid('INVALID_COLLECTION', 'Give the collection as an object.');
  const v = value as Record<string, unknown>;
  const name = v.name === undefined && existing ? existing.name : readName(v.name, 'name', 'INVALID_COLLECTION');
  const description = v.description === undefined && existing ? existing.description : readDescription(v.description, 'INVALID_COLLECTION');
  let variables = existing?.variables ?? [];
  if (v.variables !== undefined || !existing) {
    try {
      variables = parseKeyValues(v.variables, 'variables');
    } catch (error) {
      if (error instanceof ApiClientError) invalid('INVALID_COLLECTION', error.message);
      throw error;
    }
    // Collection variables are plain text for everyone in the tenant: a token does not belong there.
    variables = checkVariableRows(variables, 'INVALID_COLLECTION', 'Collection variable', CREDENTIAL_ADVICE);
  }
  let auth = existing?.auth ?? { type: 'noauth' as const };
  if (v.auth !== undefined || !existing) {
    try {
      auth = parseAuth(v.auth, { type: 'noauth' });
    } catch (error) {
      if (error instanceof ApiClientError) invalid('INVALID_COLLECTION', error.message);
      throw error;
    }
    if (auth.type === 'inherit') auth = { type: 'noauth' };
    assertNoCredentialAuth(auth, 'INVALID_COLLECTION');
  }
  let sourceFormat: SourceFormat = existing?.sourceFormat ?? 'manual';
  if (v.sourceFormat !== undefined) {
    if (!SOURCE_FORMATS.includes(v.sourceFormat as SourceFormat)) invalid('INVALID_COLLECTION', `sourceFormat must be one of ${SOURCE_FORMATS.join(', ')}.`);
    sourceFormat = v.sourceFormat as SourceFormat;
  }
  return { name, description, variables, auth, sourceFormat };
}

async function insertCollection(tenantId: string, userId: string, projectId: string, input: CollectionInput): Promise<CollectionRecord> {
  const at = now();
  const record: CollectionRecord = { id: nanoid(), projectId, ...input, createdBy: userId, createdAt: at, updatedAt: at };
  await exec(
    `INSERT INTO request_collections (id, tenant_id, project_id, name, description, variables, auth, source_format, created_by, created_at, updated_at)
     VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,$9,$10,$10)`,
    [record.id, tenantId, projectId, record.name, record.description, JSON.stringify(record.variables), JSON.stringify(record.auth), record.sourceFormat, userId, at]
  );
  return record;
}

export async function createCollection(tenantId: string, userId: string, projectId: string, value: unknown): Promise<CollectionRecord> {
  await requireProject(tenantId, projectId);
  return insertCollection(tenantId, userId, projectId, readCollectionInput(value));
}

export async function updateCollection(tenantId: string, id: string, value: unknown): Promise<CollectionRecord> {
  const existing = await collectionRow(tenantId, id);
  const input = readCollectionInput(value, existing);
  const at = now();
  await exec(
    `UPDATE request_collections SET name = $3, description = $4, variables = $5::jsonb, auth = $6::jsonb, source_format = $7, updated_at = $8 WHERE tenant_id = $1 AND id = $2`,
    [tenantId, id, input.name, input.description, JSON.stringify(input.variables), JSON.stringify(input.auth), input.sourceFormat, at]
  );
  return { ...existing, ...input, updatedAt: at };
}

export async function deleteCollection(tenantId: string, userId: string, id: string): Promise<void> {
  const existing = await collectionRow(tenantId, id);
  const counts = await q1<{ requests: string; folders: string }>(
    `SELECT (SELECT count(*) FROM saved_requests WHERE tenant_id = $1 AND collection_id = $2)::text AS requests,
            (SELECT count(*) FROM request_folders WHERE tenant_id = $1 AND collection_id = $2)::text AS folders`,
    [tenantId, id]
  );
  await exec('DELETE FROM request_collections WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
  await writeAudit({ tenantId, actorUserId: userId, action: 'api_client.collection_deleted', resourceType: 'request_collection', resourceId: id, metadata: { name: existing.name, projectId: existing.projectId, requests: Number(counts?.requests ?? 0), folders: Number(counts?.folders ?? 0) } });
}

async function touchCollection(tenantId: string, id: string): Promise<void> {
  await exec('UPDATE request_collections SET updated_at = $3 WHERE tenant_id = $1 AND id = $2', [tenantId, id, now()]);
}

// ---- folders -----------------------------------------------------------------------------------------------

type FolderRow = { id: string; collection_id: string; parent_id: string | null; name: string; description: string; position: number; auth: unknown; created_at: string; updated_at: string };

function folderOf(r: FolderRow): FolderRecord {
  return { id: r.id, collectionId: r.collection_id, parentId: r.parent_id, name: r.name, description: r.description, position: Number(r.position), auth: parseAuth(r.auth, { type: 'inherit' }), createdAt: r.created_at, updatedAt: r.updated_at };
}

async function folderRow(tenantId: string, id: string): Promise<FolderRecord> {
  const row = await q1<FolderRow>('SELECT * FROM request_folders WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
  if (!row) throw new ApiClientError(404, 'FOLDER_NOT_FOUND', 'That folder does not exist.');
  return folderOf(row);
}

async function requireParent(tenantId: string, collectionId: string, parentId: unknown, code: string): Promise<string | null> {
  if (parentId === undefined || parentId === null || parentId === '') return null;
  if (typeof parentId !== 'string') invalid(code, 'parentId must be a folder id.');
  const parent = await q1<{ id: string }>('SELECT id FROM request_folders WHERE tenant_id = $1 AND id = $2 AND collection_id = $3', [tenantId, parentId, collectionId]);
  if (!parent) invalid(code, 'The parent folder is not in this collection.');
  return parentId;
}

/**
 * The next place under a parent. Folders and requests share one sequence, so a new item of either kind
 * lands at the end of the tree, in the order the person created things (and a collection run follows it).
 */
async function nextPosition(tenantId: string, collectionId: string, parentId: string | null): Promise<number> {
  const row = await q1<{ n: number | null }>(
    `SELECT max(position)::int AS n FROM (
       SELECT position FROM request_folders WHERE tenant_id = $1 AND collection_id = $2 AND parent_id IS NOT DISTINCT FROM $3
       UNION ALL
       SELECT position FROM saved_requests WHERE tenant_id = $1 AND collection_id = $2 AND folder_id IS NOT DISTINCT FROM $3) siblings`,
    [tenantId, collectionId, parentId]
  );
  return row?.n === null || row?.n === undefined ? 0 : Number(row.n) + 1;
}

function readAuthFor(value: unknown, code: string, fallback: AuthSpec): AuthSpec {
  try {
    const auth = parseAuth(value, fallback);
    assertNoCredentialAuth(auth, code);
    return auth;
  } catch (error) {
    if (error instanceof ApiClientError && error.code === 'INVALID_REQUEST') invalid(code, error.message);
    throw error;
  }
}

async function insertFolder(tenantId: string, collectionId: string, input: { name: string; description: string; parentId: string | null; position: number; auth: AuthSpec }): Promise<FolderRecord> {
  const at = now();
  const record: FolderRecord = { id: nanoid(), collectionId, ...input, createdAt: at, updatedAt: at };
  await exec(
    `INSERT INTO request_folders (id, tenant_id, collection_id, parent_id, name, description, position, auth, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$9)`,
    [record.id, tenantId, collectionId, record.parentId, record.name, record.description, record.position, JSON.stringify(record.auth), at]
  );
  return record;
}

export async function createFolder(tenantId: string, collectionId: string, value: unknown): Promise<FolderRecord> {
  await collectionRow(tenantId, collectionId);
  if (!value || typeof value !== 'object') invalid('INVALID_FOLDER', 'Give the folder as an object.');
  const v = value as Record<string, unknown>;
  const parentId = await requireParent(tenantId, collectionId, v.parentId, 'INVALID_FOLDER');
  const folder = await insertFolder(tenantId, collectionId, {
    name: readName(v.name, 'name', 'INVALID_FOLDER'),
    description: readDescription(v.description, 'INVALID_FOLDER'),
    parentId,
    position: readPosition(v.position, 'INVALID_FOLDER') ?? (await nextPosition(tenantId, collectionId, parentId)),
    auth: readAuthFor(v.auth, 'INVALID_FOLDER', { type: 'inherit' }),
  });
  await touchCollection(tenantId, collectionId);
  return folder;
}

export async function updateFolder(tenantId: string, id: string, value: unknown): Promise<FolderRecord> {
  const existing = await folderRow(tenantId, id);
  if (!value || typeof value !== 'object') invalid('INVALID_FOLDER', 'Give the changes as an object.');
  const v = value as Record<string, unknown>;
  let parentId = existing.parentId;
  if (v.parentId !== undefined) {
    parentId = await requireParent(tenantId, existing.collectionId, v.parentId, 'INVALID_FOLDER');
    // A folder cannot be moved into itself or into one of its own folders.
    let cursor = parentId;
    while (cursor) {
      if (cursor === id) invalid('INVALID_FOLDER', 'A folder cannot be moved inside itself.');
      const up = await q1<{ parent_id: string | null }>('SELECT parent_id FROM request_folders WHERE tenant_id = $1 AND id = $2', [tenantId, cursor]);
      cursor = up?.parent_id ?? null;
    }
  }
  const next: FolderRecord = {
    ...existing,
    parentId,
    name: v.name === undefined ? existing.name : readName(v.name, 'name', 'INVALID_FOLDER'),
    description: v.description === undefined ? existing.description : readDescription(v.description, 'INVALID_FOLDER'),
    position: readPosition(v.position, 'INVALID_FOLDER') ?? existing.position,
    auth: v.auth === undefined ? existing.auth : readAuthFor(v.auth, 'INVALID_FOLDER', { type: 'inherit' }),
    updatedAt: now(),
  };
  await exec(
    `UPDATE request_folders SET parent_id = $3, name = $4, description = $5, position = $6, auth = $7::jsonb, updated_at = $8 WHERE tenant_id = $1 AND id = $2`,
    [tenantId, id, next.parentId, next.name, next.description, next.position, JSON.stringify(next.auth), next.updatedAt]
  );
  await touchCollection(tenantId, existing.collectionId);
  return next;
}

export async function deleteFolder(tenantId: string, id: string): Promise<void> {
  const existing = await folderRow(tenantId, id);
  await exec('DELETE FROM request_folders WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
  await touchCollection(tenantId, existing.collectionId);
}

// ---- saved requests ----------------------------------------------------------------------------------------

type RequestRow = {
  id: string;
  collection_id: string;
  folder_id: string | null;
  name: string;
  position: number;
  description: string;
  method: Method;
  url: string;
  query: unknown;
  headers: unknown;
  body: unknown;
  auth: unknown;
  checks: unknown;
  created_by: string;
  created_at: string;
  updated_at: string;
};

function requestOf(r: RequestRow): SavedRequestRecord {
  // A row that no longer reads cleanly (written before a rule tightened) is shown as it is, so the rest of
  // the collection still opens; sending it gives the reason.
  let spec: RequestSpec;
  try {
    spec = parseRequestSpec({ method: r.method, url: r.url, query: r.query, headers: r.headers, body: r.body, auth: r.auth });
  } catch {
    spec = { method: r.method, url: typeof r.url === 'string' ? r.url : '', query: [], headers: [], body: { mode: 'none' }, auth: { type: 'inherit' } };
  }
  return {
    id: r.id,
    collectionId: r.collection_id,
    folderId: r.folder_id,
    name: r.name,
    position: Number(r.position),
    description: r.description,
    ...spec,
    checks: Array.isArray(r.checks) ? (r.checks as RequestCheck[]) : [],
    createdBy: r.created_by,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

async function requestRow(tenantId: string, id: string): Promise<SavedRequestRecord> {
  const row = await q1<RequestRow>('SELECT * FROM saved_requests WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
  if (!row) throw new ApiClientError(404, 'REQUEST_NOT_FOUND', 'That saved request does not exist.');
  return requestOf(row);
}

function readSpec(value: Record<string, unknown>, existing?: SavedRequestRecord): RequestSpec {
  try {
    const spec = parseRequestSpec({
      method: value.method ?? existing?.method ?? 'GET',
      url: value.url ?? existing?.url,
      query: value.query ?? existing?.query,
      headers: value.headers ?? existing?.headers,
      body: value.body ?? existing?.body,
      auth: value.auth ?? existing?.auth,
    });
    assertNoCredentialHeaders(spec.headers, 'INVALID_SAVED_REQUEST');
    assertNoCredentialAuth(spec.auth, 'INVALID_SAVED_REQUEST');
    assertNoCredentialAddress(spec, 'INVALID_SAVED_REQUEST');
    // A NUL can be sent but not kept as text: such a body is saved as a binary body instead.
    if (spec.body.mode === 'raw' && spec.body.text.includes('\u0000')) invalid('INVALID_SAVED_REQUEST', 'The body contains a NUL character, which cannot be kept as text. Use a binary body for bytes like that.');
    return spec;
  } catch (error) {
    if (error instanceof ApiClientError && error.code === 'INVALID_REQUEST') invalid('INVALID_SAVED_REQUEST', error.message);
    throw error;
  }
}

function readChecks(value: unknown, existing?: SavedRequestRecord): RequestCheck[] {
  if (value === undefined && existing) return existing.checks;
  try {
    return parseChecks(value);
  } catch (error) {
    if (error instanceof ApiClientError) invalid('INVALID_SAVED_REQUEST', error.message);
    throw error;
  }
}

async function insertRequest(tenantId: string, userId: string, collectionId: string, input: Omit<SavedRequestRecord, 'id' | 'collectionId' | 'createdBy' | 'createdAt' | 'updatedAt'>): Promise<SavedRequestRecord> {
  const at = now();
  const record: SavedRequestRecord = { id: nanoid(), collectionId, ...input, createdBy: userId, createdAt: at, updatedAt: at };
  await exec(
    `INSERT INTO saved_requests (id, tenant_id, collection_id, folder_id, name, position, method, url, query, headers, body, auth, checks, description, created_by, created_at, updated_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11::jsonb,$12::jsonb,$13::jsonb,$14,$15,$16,$16)`,
    [record.id, tenantId, collectionId, record.folderId, record.name, record.position, record.method, record.url, JSON.stringify(record.query), JSON.stringify(record.headers), JSON.stringify(record.body), JSON.stringify(record.auth), JSON.stringify(record.checks), record.description, userId, at]
  );
  return record;
}

export async function createRequest(tenantId: string, userId: string, collectionId: string, value: unknown): Promise<SavedRequestRecord> {
  await collectionRow(tenantId, collectionId);
  if (!value || typeof value !== 'object') invalid('INVALID_SAVED_REQUEST', 'Give the request as an object.');
  const v = value as Record<string, unknown>;
  const folderId = await requireParent(tenantId, collectionId, v.folderId, 'INVALID_SAVED_REQUEST');
  const spec = readSpec(v);
  const request = await insertRequest(tenantId, userId, collectionId, {
    folderId,
    name: readName(v.name ?? `${spec.method} ${spec.url}`, 'name', 'INVALID_SAVED_REQUEST'),
    position: readPosition(v.position, 'INVALID_SAVED_REQUEST') ?? (await nextPosition(tenantId, collectionId, folderId)),
    description: readDescription(v.description, 'INVALID_SAVED_REQUEST'),
    ...spec,
    checks: readChecks(v.checks),
  });
  await touchCollection(tenantId, collectionId);
  return request;
}

export async function updateRequest(tenantId: string, id: string, value: unknown): Promise<SavedRequestRecord> {
  const existing = await requestRow(tenantId, id);
  if (!value || typeof value !== 'object') invalid('INVALID_SAVED_REQUEST', 'Give the changes as an object.');
  const v = value as Record<string, unknown>;
  const folderId = v.folderId === undefined ? existing.folderId : await requireParent(tenantId, existing.collectionId, v.folderId, 'INVALID_SAVED_REQUEST');
  const spec = readSpec(v, existing);
  const next: SavedRequestRecord = {
    ...existing,
    folderId,
    name: v.name === undefined ? existing.name : readName(v.name, 'name', 'INVALID_SAVED_REQUEST'),
    position: readPosition(v.position, 'INVALID_SAVED_REQUEST') ?? existing.position,
    description: v.description === undefined ? existing.description : readDescription(v.description, 'INVALID_SAVED_REQUEST'),
    ...spec,
    checks: readChecks(v.checks, existing),
    updatedAt: now(),
  };
  await exec(
    `UPDATE saved_requests SET folder_id = $3, name = $4, position = $5, method = $6, url = $7, query = $8::jsonb, headers = $9::jsonb, body = $10::jsonb, auth = $11::jsonb, checks = $12::jsonb, description = $13, updated_at = $14
      WHERE tenant_id = $1 AND id = $2`,
    [tenantId, id, next.folderId, next.name, next.position, next.method, next.url, JSON.stringify(next.query), JSON.stringify(next.headers), JSON.stringify(next.body), JSON.stringify(next.auth), JSON.stringify(next.checks), next.description, next.updatedAt]
  );
  await touchCollection(tenantId, existing.collectionId);
  return next;
}

export async function deleteRequest(tenantId: string, id: string): Promise<void> {
  const existing = await requestRow(tenantId, id);
  await exec('DELETE FROM saved_requests WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
  await touchCollection(tenantId, existing.collectionId);
}

// ---- environments ------------------------------------------------------------------------------------------

type EnvironmentRow = { id: string; project_id: string; name: string; variables: unknown; created_by: string; created_at: string; updated_at: string };

function environmentOf(r: EnvironmentRow): EnvironmentRecord {
  return { id: r.id, projectId: r.project_id, name: r.name, variables: Array.isArray(r.variables) ? (r.variables as EnvironmentVariable[]) : [], createdBy: r.created_by, createdAt: r.created_at, updatedAt: r.updated_at };
}

/**
 * Rows of {key, value, secret, enabled}, checked as collection variables are. A secret keeps its name
 * and loses whatever value was sent.
 */
export function readEnvironmentVariables(value: unknown): EnvironmentVariable[] {
  let rows: KeyValue[];
  try {
    rows = parseKeyValues(value, 'variables');
  } catch (error) {
    if (error instanceof ApiClientError) invalid('INVALID_ENVIRONMENT', error.message);
    throw error;
  }
  const list = Array.isArray(value) ? (value as Array<Record<string, unknown>>) : [];
  const marked = rows.map((row, i) => ({ ...row, ...(list[i]?.secret === true ? { secret: true } : {}) }));
  const checked = checkVariableRows(marked, 'INVALID_ENVIRONMENT', 'Variable', 'Mark it secret: the value then stays in your browser and is never stored.');
  return checked.map((row) => ({ key: row.key, value: row.secret ? '' : row.value, ...(row.secret ? { secret: true } : {}), ...(row.enabled === false ? { enabled: false } : {}) }));
}

export async function listEnvironments(tenantId: string, projectId: string): Promise<EnvironmentRecord[]> {
  await requireProject(tenantId, projectId);
  const rows = await q<EnvironmentRow>('SELECT * FROM request_environments WHERE tenant_id = $1 AND project_id = $2 ORDER BY name', [tenantId, projectId]);
  return rows.map(environmentOf);
}

async function environmentRow(tenantId: string, id: string): Promise<EnvironmentRecord> {
  const row = await q1<EnvironmentRow>('SELECT * FROM request_environments WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
  if (!row) throw new ApiClientError(404, 'ENVIRONMENT_NOT_FOUND', 'That environment does not exist.');
  return environmentOf(row);
}

export async function getEnvironment(tenantId: string, id: string): Promise<EnvironmentRecord | null> {
  const row = await q1<EnvironmentRow>('SELECT * FROM request_environments WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
  return row ? environmentOf(row) : null;
}

async function insertEnvironment(tenantId: string, userId: string, projectId: string, name: string, variables: EnvironmentVariable[]): Promise<EnvironmentRecord> {
  const taken = await q1<{ id: string }>('SELECT id FROM request_environments WHERE tenant_id = $1 AND project_id = $2 AND name = $3', [tenantId, projectId, name]);
  if (taken) throw new ApiClientError(409, 'ENVIRONMENT_EXISTS', `An environment named "${name}" already exists in this project.`);
  const at = now();
  const record: EnvironmentRecord = { id: nanoid(), projectId, name, variables, createdBy: userId, createdAt: at, updatedAt: at };
  await exec(
    `INSERT INTO request_environments (id, tenant_id, project_id, name, variables, created_by, created_at, updated_at) VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$7)`,
    [record.id, tenantId, projectId, name, JSON.stringify(variables), userId, at]
  );
  return record;
}

export async function createEnvironment(tenantId: string, userId: string, projectId: string, value: unknown): Promise<EnvironmentRecord> {
  await requireProject(tenantId, projectId);
  if (!value || typeof value !== 'object') invalid('INVALID_ENVIRONMENT', 'Give the environment as an object.');
  const v = value as Record<string, unknown>;
  return insertEnvironment(tenantId, userId, projectId, readName(v.name, 'name', 'INVALID_ENVIRONMENT', MAX_ENV_NAME), readEnvironmentVariables(v.variables));
}

export async function updateEnvironment(tenantId: string, id: string, value: unknown): Promise<EnvironmentRecord> {
  const existing = await environmentRow(tenantId, id);
  if (!value || typeof value !== 'object') invalid('INVALID_ENVIRONMENT', 'Give the changes as an object.');
  const v = value as Record<string, unknown>;
  const name = v.name === undefined ? existing.name : readName(v.name, 'name', 'INVALID_ENVIRONMENT', MAX_ENV_NAME);
  if (name !== existing.name) {
    const taken = await q1<{ id: string }>('SELECT id FROM request_environments WHERE tenant_id = $1 AND project_id = $2 AND name = $3 AND id <> $4', [tenantId, existing.projectId, name, id]);
    if (taken) throw new ApiClientError(409, 'ENVIRONMENT_EXISTS', `An environment named "${name}" already exists in this project.`);
  }
  const variables = v.variables === undefined ? existing.variables : readEnvironmentVariables(v.variables);
  const at = now();
  await exec('UPDATE request_environments SET name = $3, variables = $4::jsonb, updated_at = $5 WHERE tenant_id = $1 AND id = $2', [tenantId, id, name, JSON.stringify(variables), at]);
  return { ...existing, name, variables, updatedAt: at };
}

export async function deleteEnvironment(tenantId: string, id: string): Promise<void> {
  await environmentRow(tenantId, id);
  await exec('DELETE FROM request_environments WHERE tenant_id = $1 AND id = $2', [tenantId, id]);
}

// ---- import and export -------------------------------------------------------------------------------------

export interface ImportResult {
  /** Null when the text was a Postman environment, which becomes only an environment. */
  collection: CollectionRecord | null;
  /** Created when the import replaced credentials with secret variables, or when it was an environment; null otherwise. */
  environment: EnvironmentRecord | null;
  summary: ImportSummary;
}

/**
 * An environment under the first free name: "name", then "name (2)" and so on. The insert itself claims
 * the name (ON CONFLICT DO NOTHING), so two imports at once each get their own instead of failing.
 */
async function insertEnvironmentWithFreeName(tenantId: string, userId: string, projectId: string, base: string, variables: EnvironmentVariable[]): Promise<EnvironmentRecord> {
  const stem = base.slice(0, MAX_ENV_NAME - 6).trim() || 'Imported';
  for (let n = 1; n <= 100; n += 1) {
    const name = n === 1 ? stem : `${stem} (${n})`;
    const at = now();
    const id = nanoid();
    const row = await q1<{ id: string }>(
      `INSERT INTO request_environments (id, tenant_id, project_id, name, variables, created_by, created_at, updated_at) VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$7)
       ON CONFLICT (tenant_id, project_id, name) DO NOTHING RETURNING id`,
      [id, tenantId, projectId, name, JSON.stringify(variables), userId, at]
    );
    if (row) return { id, projectId, name, variables, createdBy: userId, createdAt: at, updatedAt: at };
  }
  throw new ApiClientError(409, 'ENVIRONMENT_EXISTS', `Too many environments are named "${stem}"; rename some first.`);
}

/** Folders and requests keep the places the export gave them, so the tree reads in the same order. */
async function insertTree(tenantId: string, userId: string, collectionId: string, parentId: string | null, folders: readonly ImportedFolder[], requests: readonly ImportedRequest[]): Promise<void> {
  for (const folder of folders) {
    const row = await insertFolder(tenantId, collectionId, { name: folder.name.slice(0, MAX_NAME) || 'Folder', description: folder.description.slice(0, MAX_DESCRIPTION), parentId, position: folder.position, auth: folder.auth });
    await insertTree(tenantId, userId, collectionId, row.id, folder.folders, folder.requests);
  }
  for (const request of requests) {
    await insertRequest(tenantId, userId, collectionId, {
      folderId: parentId,
      name: request.name.slice(0, MAX_NAME) || `${request.request.method} ${request.request.url}`,
      position: request.position,
      description: request.description.slice(0, MAX_DESCRIPTION),
      ...request.request,
      checks: request.checks,
    });
  }
}

/**
 * Read the text and store what it holds, inside the caller's transaction. Credentials become secret
 * variables of a new environment. A Postman environment export becomes an environment. Nothing is
 * created when nothing in the text can be sent.
 */
export async function importCollection(tenantId: string, userId: string, projectId: string, text: string, options: { name?: string } = {}): Promise<ImportResult> {
  await requireProject(tenantId, projectId);
  const read = readImportAny(text, options);
  if (read.kind === 'environment') {
    const environment = await insertEnvironmentWithFreeName(tenantId, userId, projectId, read.environment.name, read.environment.variables);
    return { collection: null, environment, summary: read.environment.summary };
  }
  const imported = read.collection;
  if (!imported.summary.requests) {
    const why = imported.summary.warnings.length ? ` ${imported.summary.warnings.slice(0, 5).join('; ')}.` : '';
    throw new ApiClientError(400, 'NOTHING_TO_IMPORT', `Nothing in this text can be sent from here, so no collection was created.${why}`);
  }
  const collection = await insertCollection(tenantId, userId, projectId, {
    name: imported.name.slice(0, MAX_NAME),
    description: imported.description.slice(0, MAX_DESCRIPTION),
    variables: imported.variables,
    auth: imported.auth,
    sourceFormat: imported.summary.format === 'postman-environment' ? 'postman' : imported.summary.format,
  });
  await insertTree(tenantId, userId, collection.id, null, imported.folders, imported.requests);

  let environment: EnvironmentRecord | null = null;
  if (imported.secretVariables.length) {
    environment = await insertEnvironmentWithFreeName(tenantId, userId, projectId, collection.name, imported.secretVariables.map((key) => ({ key, value: '', secret: true })));
  }
  return { collection, environment, summary: imported.summary };
}

/**
 * A file name from a collection or environment name: letters of every alphabet kept, only the
 * characters a file system refuses replaced. The route sends an ASCII fallback beside it.
 */
export function fileNameFor(name: string, suffix: string): string {
  const cleaned = name.replace(/[\\/:*?"<>|\u0000-\u001f]+/g, '_').replace(/\s+/g, ' ').trim();
  return `${cleaned || 'collection'}${suffix}`;
}

export async function exportCollection(tenantId: string, id: string): Promise<{ fileName: string; document: Record<string, unknown> } | null> {
  const found = await getCollection(tenantId, id);
  if (!found) return null;
  return { fileName: fileNameFor(found.collection.name, '.postman_collection.json'), document: writePostmanCollection(found.collection, found.folders, found.requests) };
}

export async function exportEnvironment(tenantId: string, id: string): Promise<{ fileName: string; document: Record<string, unknown> } | null> {
  const environment = await getEnvironment(tenantId, id);
  if (!environment) return null;
  return { fileName: fileNameFor(environment.name, '.postman_environment.json'), document: writePostmanEnvironment(environment) };
}
