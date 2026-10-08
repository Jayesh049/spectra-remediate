/**
 * What the editor holds between keystrokes (7 October 2026): the request as the person typed it,
 * where it came from, and its checks in a shape a form can edit. Converting to and from the API's
 * shapes lives here so the components stay small.
 */
import type { AuthSpec, BodySpec, CollectionDetail, Expectation, Folder, KeyValue, Method, RequestCheck, RequestSpec, RunRecord, SavedRequest } from '@/lib/apiClientApi';

export type CheckType = 'status' | 'statusBelow' | 'bodyContains' | 'bodyExcludes' | 'headersPresent' | 'headersAbsent' | 'jsonEquals';

export const CHECK_TYPES: Array<{ value: CheckType; label: string; a: string; b?: string }> = [
  { value: 'status', label: 'Status is', a: '200, 201' },
  { value: 'statusBelow', label: 'Status below', a: '500' },
  { value: 'bodyContains', label: 'Body contains', a: 'text' },
  { value: 'bodyExcludes', label: 'Body excludes', a: 'text' },
  { value: 'headersPresent', label: 'Header present', a: 'X-Content-Type-Options' },
  { value: 'headersAbsent', label: 'Header absent', a: 'Server' },
  { value: 'jsonEquals', label: 'JSON at path equals', a: 'data.items[0].id', b: '7 or "text" or true' },
];

export interface CheckRow {
  id: string;
  title: string;
  type: CheckType;
  a: string;
  b: string;
}

export interface Draft {
  name: string;
  method: Method;
  url: string;
  query: KeyValue[];
  headers: KeyValue[];
  body: BodySpec;
  auth: AuthSpec;
  checks: CheckRow[];
  followRedirects: boolean;
  savedRequestId: string | null;
  collectionId: string | null;
  folderId: string | null;
}

let counter = 0;
export const nextId = (prefix: string) => `${prefix}-${Date.now().toString(36)}-${(counter += 1)}`;

export function emptyDraft(): Draft {
  return { name: '', method: 'GET', url: '', query: [], headers: [], body: { mode: 'none' }, auth: { type: 'inherit' }, checks: [], followRedirects: false, savedRequestId: null, collectionId: null, folderId: null };
}

export function specOf(draft: Draft): RequestSpec {
  return { method: draft.method, url: draft.url.trim(), query: draft.query, headers: draft.headers, body: draft.body, auth: draft.auth };
}

function parseJsonLoosely(text: string): unknown {
  const t = text.trim();
  if (!t) return '';
  try {
    return JSON.parse(t);
  } catch {
    return t;
  }
}

/** Rows to the API's expectations. Rows that say nothing are left out. */
export function checksOf(rows: CheckRow[]): Array<{ id: string; title?: string; expect: Expectation }> {
  const out: Array<{ id: string; title?: string; expect: Expectation }> = [];
  for (const row of rows) {
    const a = row.a.trim();
    if (!a) continue;
    let expect: Expectation;
    switch (row.type) {
      case 'status': {
        const codes = a.split(/[\s,]+/).map(Number).filter((n) => Number.isInteger(n) && n >= 100 && n <= 599);
        if (!codes.length) continue;
        expect = { status: codes };
        break;
      }
      case 'statusBelow': {
        const n = Number(a);
        if (!Number.isInteger(n)) continue;
        expect = { statusBelow: n };
        break;
      }
      case 'jsonEquals':
        expect = { jsonEquals: [{ path: a, value: parseJsonLoosely(row.b) }] };
        break;
      default:
        expect = { [row.type]: [a] };
    }
    out.push({ id: row.id.replace(/[^\w.-]/g, '-').slice(0, 64) || 'check', ...(row.title.trim() ? { title: row.title.trim() } : {}), expect });
  }
  return out;
}

/** The API's expectations back to rows, one row per expectation. */
export function rowsOf(checks: RequestCheck[]): CheckRow[] {
  const rows: CheckRow[] = [];
  for (const check of checks) {
    const e = check.expect;
    const add = (type: CheckType, a: string, b = '') => rows.push({ id: rows.length ? `${check.id}-${rows.length + 1}` : check.id, title: check.title === check.id ? '' : check.title, type, a, b });
    if (e.status?.length) add('status', e.status.join(', '));
    if (e.statusBelow !== undefined) add('statusBelow', String(e.statusBelow));
    for (const t of e.bodyContains ?? []) add('bodyContains', t);
    for (const t of e.bodyExcludes ?? []) add('bodyExcludes', t);
    for (const t of e.headersPresent ?? []) add('headersPresent', t);
    for (const t of e.headersAbsent ?? []) add('headersAbsent', t);
    for (const j of e.jsonEquals ?? []) add('jsonEquals', j.path, JSON.stringify(j.value));
  }
  return rows;
}

export function draftOfSaved(saved: SavedRequest): Draft {
  return {
    name: saved.name,
    method: saved.method,
    url: saved.url,
    query: saved.query,
    headers: saved.headers,
    body: saved.body,
    auth: saved.auth,
    checks: rowsOf(saved.checks),
    followRedirects: false,
    savedRequestId: saved.id,
    collectionId: saved.collectionId,
    folderId: saved.folderId,
  };
}

const MASKED = '<masked>';
/** What a masked value becomes in the editor: a variable with no value, so the send stops and asks for it instead of sending "<masked>". */
export const MASKED_VARIABLE = '{{masked}}';

function unmask(text: string): string {
  return text.split(MASKED).join(MASKED_VARIABLE).split(encodeURIComponent(MASKED)).join(MASKED_VARIABLE);
}

/**
 * A run from history, back into the editor, as a new unsaved request: Save never overwrites the
 * saved request it came from. A masked value comes back as {{masked}}: the credential was never kept.
 */
export function draftOfRun(run: RunRecord): Draft {
  const headers = run.request.headers.filter((h) => !['user-agent', 'accept', 'accept-encoding', 'content-length', 'host'].includes(h.key.toLowerCase())).map((h) => ({ key: h.key, value: unmask(h.value) }));
  const contentType = run.request.headers.find((h) => h.key.toLowerCase() === 'content-type')?.value ?? '';
  let body: BodySpec = { mode: 'none' };
  if (run.request.body.kind === 'text' && run.request.body.text) {
    // The Content-Type the send used is kept on the raw body, so a form or a vendor JSON type goes out as before.
    body = { mode: 'raw', text: unmask(run.request.body.text), language: /json/i.test(contentType) ? 'json' : /xml/i.test(contentType) ? 'xml' : /html/i.test(contentType) ? 'html' : 'text', ...(contentType ? { contentType } : {}) };
  } else if (run.request.body.kind === 'base64' && run.request.body.base64) {
    body = { mode: 'binary', base64: run.request.body.base64, contentType: contentType || undefined };
  }
  return {
    ...emptyDraft(),
    name: '',
    method: (run.method as Method) ?? 'GET',
    url: unmask(run.url),
    headers: headers.filter((h) => !(h.key.toLowerCase() === 'content-type' && body.mode === 'raw')),
    body,
    auth: { type: 'noauth' },
    savedRequestId: null,
    collectionId: run.collectionId,
  };
}

/** The auth an inheriting request sends: the nearest folder that says, then the collection's. Mirrors the API. */
export function inheritedAuthOf(draft: Draft, context: CollectionDetail | null): AuthSpec {
  if (!context || (draft.collectionId && draft.collectionId !== context.collection.id)) return { type: 'noauth' };
  const byId = new Map<string, Folder>(context.folders.map((f) => [f.id, f]));
  const seen = new Set<string>();
  for (let f = draft.folderId ? byId.get(draft.folderId) : undefined; f && !seen.has(f.id); f = f.parentId ? byId.get(f.parentId) : undefined) {
    seen.add(f.id);
    if (f.auth.type !== 'inherit') return f.auth;
  }
  return context.collection.auth.type === 'inherit' ? { type: 'noauth' } : context.collection.auth;
}

/** The request as it will go out, with an inherited auth filled in: what the variable chips read. */
export function effectiveSpecOf(draft: Draft, context: CollectionDetail | null): RequestSpec {
  const spec = specOf(draft);
  return spec.auth.type === 'inherit' ? { ...spec, auth: inheritedAuthOf(draft, context) } : spec;
}

/** What Save would keep, as text: an editor whose text differs from the one last opened or saved has unsaved edits. */
export function savedForm(draft: Draft): string {
  return JSON.stringify({ name: draft.name, folderId: draft.folderId, spec: specOf(draft), checks: checksOf(draft.checks) });
}

/** Folders of a collection as "Parent / Child" paths, in tree order, for a folder picker. */
export function folderPaths(folders: readonly Folder[]): Array<{ id: string; path: string }> {
  const out: Array<{ id: string; path: string }> = [];
  const walk = (parentId: string | null, prefix: string) => {
    const level = folders.filter((f) => f.parentId === parentId).sort((a, b) => a.position - b.position || a.name.localeCompare(b.name));
    for (const f of level) {
      const path = prefix ? `${prefix} / ${f.name}` : f.name;
      out.push({ id: f.id, path });
      walk(f.id, path);
    }
  };
  walk(null, '');
  return out;
}

/** Where an inheriting request's auth comes from, in words, for the Auth tab: "a bearer token ({{token}}) from the folder Admin". */
export function describeInherited(draft: Draft, context: CollectionDetail | null): string {
  if (!context || (draft.collectionId && draft.collectionId !== context.collection.id)) return 'no auth, as this request is not in a collection';
  const byId = new Map<string, Folder>(context.folders.map((f) => [f.id, f]));
  let auth: AuthSpec = context.collection.auth;
  let from = 'the collection';
  const seen = new Set<string>();
  for (let f = draft.folderId ? byId.get(draft.folderId) : undefined; f && !seen.has(f.id); f = f.parentId ? byId.get(f.parentId) : undefined) {
    seen.add(f.id);
    if (f.auth.type !== 'inherit') {
      auth = f.auth;
      from = `the folder ${f.name}`;
      break;
    }
  }
  switch (auth.type) {
    case 'bearer':
      return `a bearer token (${auth.token}) from ${from}`;
    case 'basic':
      return `basic auth as ${auth.username || 'no user name'} from ${from}`;
    case 'apikey':
      return `the API key ${auth.key} in the ${auth.in} from ${from}`;
    default:
      return `no auth, as ${from} sets none`;
  }
}
