/**
 * Running a whole collection (7 October 2026).
 *
 * The saved requests go out one after another in tree order, each resolved, checked against the
 * authorised scope, sent, kept in history, recorded as test traffic and judged by its checks, as a
 * single send would be. No variable chaining between requests: there are no scripts. The run is a
 * job in memory while it goes (the console follows it once a second) and a row in collection_runs
 * for good, so a finished run survives a restart. Stopping leaves the rest of the items skipped.
 */
import { nanoid } from 'nanoid';
import { exec, q, q1, withTenant } from '../../db/client';
import type { CheckOutcome } from '../../verification/runtimeCheck';
import { writeAudit } from '../audit';
import { JobRegistry } from '../remediation/fixAllJobs';
import { evaluateChecks } from './checks';
import { getCollection, type FolderRecord, type SavedRequestRecord } from './collections';
import { ApiClientError } from './errors';
import { addressCredentialsOf, credentialHeaderValuesOf, credentialValuesOf, maskChecks, maskSecrets, recordRun, scrubCredentials, secretForms } from './history';
import { SendFailure, sendRequest, type SendOptions } from './send';
import { loadTargetScope } from './targets';
import { recordAsTraffic, recordUnansweredAsTraffic } from './traffic';
import type { AuthSpec } from './types';
import { resolveRequest, type EnvironmentVariable } from './variables';

export type ItemStatus = 'pending' | 'running' | 'passed' | 'failed' | 'error' | 'skipped';

export interface CollectionRunItem {
  savedRequestId: string;
  name: string;
  /** Folder names from the root, joined with " / ". */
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

export type CollectionRunStatus = 'running' | 'done' | 'failed' | 'stopped';

export interface CollectionRunResult {
  id: string;
  collectionId: string;
  environmentId: string | null;
  status: CollectionRunStatus;
  totals: CollectionRunTotals;
  items: CollectionRunItem[];
  startedAt: string;
  finishedAt: string | null;
  error: string | null;
}

/** What the routes answer, from memory while the run goes and from the row afterwards. */
export interface CollectionRunView {
  id: string;
  status: 'running' | 'done' | 'failed';
  progress: CollectionRunProgress | null;
  result: CollectionRunResult | null;
  error: string | null;
  elapsedMs: number;
}

export const collectionRunJobs = new JobRegistry<CollectionRunResult, CollectionRunProgress>();
const stopRequested = new Set<string>();
const MAX_ITEMS = 500;

function totalsOf(items: readonly CollectionRunItem[]): CollectionRunTotals {
  return {
    items: items.length,
    passed: items.filter((i) => i.status === 'passed').length,
    failed: items.filter((i) => i.status === 'failed').length,
    errors: items.filter((i) => i.status === 'error').length,
    skipped: items.filter((i) => i.status === 'skipped').length,
  };
}

/** Folders and requests in the order the tree shows them, with the folder path of each request. */
export function orderedRequests(folders: readonly FolderRecord[], requests: readonly SavedRequestRecord[]): Array<{ request: SavedRequestRecord; path: string; chain: FolderRecord[] }> {
  const out: Array<{ request: SavedRequestRecord; path: string; chain: FolderRecord[] }> = [];
  const walk = (parentId: string | null, chain: FolderRecord[]) => {
    const entries: Array<{ position: number; name: string; run: () => void }> = [];
    for (const folder of folders.filter((f) => f.parentId === parentId)) entries.push({ position: folder.position, name: folder.name, run: () => walk(folder.id, [...chain, folder]) });
    for (const request of requests.filter((r) => r.folderId === parentId)) entries.push({ position: request.position, name: request.name, run: () => out.push({ request, path: chain.map((f) => f.name).join(' / '), chain }) });
    entries.sort((a, b) => a.position - b.position || a.name.localeCompare(b.name));
    for (const e of entries) e.run();
  };
  walk(null, []);
  return out;
}

/** The auth a request inherits: the nearest folder that says, then the collection. */
export function inheritedAuthFor(chain: readonly FolderRecord[], collectionAuth: AuthSpec): AuthSpec {
  for (let i = chain.length - 1; i >= 0; i -= 1) if (chain[i].auth.type !== 'inherit') return chain[i].auth;
  return collectionAuth.type === 'inherit' ? { type: 'noauth' } : collectionAuth;
}

export interface StartRunInput {
  collectionId: string;
  environmentId?: string | null;
  secrets?: Record<string, string>;
  options?: SendOptions;
}

type RunRow = {
  id: string;
  project_id: string;
  collection_id: string;
  environment_id: string | null;
  status: CollectionRunStatus;
  totals: CollectionRunTotals | null;
  items: CollectionRunItem[] | null;
  error: string | null;
  started_by: string;
  started_at: string;
  finished_at: string | null;
};

function resultOfRow(r: RunRow): CollectionRunResult {
  const items = Array.isArray(r.items) ? r.items : [];
  return { id: r.id, collectionId: r.collection_id, environmentId: r.environment_id, status: r.status, totals: r.totals ?? totalsOf(items), items, startedAt: r.started_at, finishedAt: r.finished_at, error: r.error };
}

/**
 * Start a run. The caller is outside any tenant transaction: the collection and the scope are read in
 * one short transaction, the row is written, and the items go out afterwards. Answers at once.
 */
export async function startCollectionRun(tenantId: string, userId: string, input: StartRunInput): Promise<CollectionRunView> {
  const prepared = await withTenant(tenantId, userId, async () => {
    const found = await getCollection(tenantId, input.collectionId);
    if (!found) throw new ApiClientError(404, 'COLLECTION_NOT_FOUND', 'That collection does not exist.');
    let environment: EnvironmentVariable[] = [];
    if (input.environmentId) {
      const row = await q1<{ variables: unknown }>('SELECT variables FROM request_environments WHERE id = $1 AND tenant_id = $2 AND project_id = $3', [input.environmentId, tenantId, found.collection.projectId]);
      if (!row) throw new ApiClientError(404, 'ENVIRONMENT_NOT_FOUND', 'That environment does not exist in this project.');
      environment = Array.isArray(row.variables) ? (row.variables as EnvironmentVariable[]) : [];
    }
    const ordered = orderedRequests(found.folders, found.requests);
    if (!ordered.length) throw new ApiClientError(400, 'EMPTY_COLLECTION', 'This collection has no saved request to run.');
    if (ordered.length > MAX_ITEMS) throw new ApiClientError(400, 'TOO_MANY_REQUESTS', `This collection has ${ordered.length} requests; at most ${MAX_ITEMS} are run at once.`);
    const scope = await loadTargetScope(tenantId);
    return { ...found, environment, ordered, scope };
  });

  const job = collectionRunJobs.start({ tenantId, userId, sessionId: input.collectionId });
  const startedAt = new Date().toISOString();
  const items: CollectionRunItem[] = prepared.ordered.map(({ request, path }) => ({
    savedRequestId: request.id,
    name: request.name,
    path,
    method: request.method,
    url: request.url,
    runId: null,
    status: 'pending',
    statusCode: null,
    durationMs: null,
    checks: [],
    error: null,
  }));
  const projectId = prepared.collection.projectId;
  const environmentId = input.environmentId ?? null;

  try {
    await withTenant(tenantId, userId, () =>
      exec(
        `INSERT INTO collection_runs (id, tenant_id, project_id, collection_id, environment_id, status, totals, items, started_by, started_at)
         VALUES ($1,$2,$3,$4,$5,'running',$6::jsonb,$7::jsonb,$8,$9)`,
        [job.id, tenantId, projectId, input.collectionId, environmentId, JSON.stringify(totalsOf(items)), JSON.stringify(items), userId, startedAt]
      )
    );
  } catch (error) {
    job.fail(error instanceof Error ? error.message : String(error));
    throw error;
  }

  const progress = (current: string | null) => job.progress({ done: items.filter((i) => i.status !== 'pending' && i.status !== 'running').length, total: items.length, current, items: items.map((i) => ({ ...i })), totals: totalsOf(items) });
  progress(null);

  const session: Record<string, string> = {};
  const running = prepared.scope.appRuns.find((r) => r.projectId === projectId);
  if (running) session.appUrl = running.proxyOrigin ?? running.origin;
  const secrets = input.secrets ?? {};
  const sendOptions: SendOptions = { timeoutMs: input.options?.timeoutMs, followRedirects: input.options?.followRedirects, maxRedirects: input.options?.maxRedirects, insecureTls: input.options?.insecureTls };

  const persist = (status: CollectionRunStatus, error: string | null, finished: boolean) =>
    withTenant(tenantId, userId, () =>
      exec(`UPDATE collection_runs SET status = $3, totals = $4::jsonb, items = $5::jsonb, error = $6, finished_at = $7 WHERE tenant_id = $1 AND id = $2`, [
        tenantId,
        job.id,
        status,
        JSON.stringify(totalsOf(items)),
        JSON.stringify(items),
        error,
        finished ? new Date().toISOString() : null,
      ])
    );

  // Before each item: is what the run was started from still there? A collection or environment deleted
  // mid-run ends the run (nothing more is sent to a target on its behalf); a deleted request is skipped.
  const stillThere = (savedRequestId: string) =>
    withTenant(tenantId, userId, () =>
      q1<{ collection: boolean; request: boolean; environment: boolean }>(
        `SELECT EXISTS (SELECT 1 FROM request_collections WHERE id = $1 AND tenant_id = $4) AS collection,
                EXISTS (SELECT 1 FROM saved_requests WHERE id = $2 AND tenant_id = $4) AS request,
                ($3::text IS NULL OR EXISTS (SELECT 1 FROM request_environments WHERE id = $3 AND tenant_id = $4)) AS environment`,
        [input.collectionId, savedRequestId, environmentId, tenantId]
      )
    );

  const work = async () => {
    let stopped = false;
    let ended: string | null = null;
    for (const [index, { request, chain }] of prepared.ordered.entries()) {
      const item = items[index];
      if (stopRequested.has(job.id) || ended) {
        stopped = true;
        item.status = 'skipped';
        continue;
      }
      const present = await stillThere(request.id);
      if (!present?.collection || !present.environment) {
        ended = !present?.collection ? 'The collection was deleted during the run, so the rest were not sent.' : 'The environment was deleted during the run, so the rest were not sent.';
        stopped = true;
        item.status = 'skipped';
        item.error = ended;
        continue;
      }
      if (!present.request) {
        item.status = 'skipped';
        item.error = 'This request was deleted before its turn, so it was not sent.';
        progress(null);
        continue;
      }
      item.status = 'running';
      progress(item.name);
      // A request that inherits its auth takes the nearest folder's or the collection's, filled from the same variables.
      const effective = request.auth.type === 'inherit' ? { ...request, auth: inheritedAuthFor(chain, prepared.collection.auth) } : request;
      const resolved = resolveRequest(effective, { secrets, environment: prepared.environment, collection: prepared.collection.variables, session });
      if (resolved.unresolved.length) {
        item.status = 'error';
        item.error = `No value for ${resolved.unresolved.map((n) => `{{${n}}}`).join(', ')}.`;
        progress(null);
        continue;
      }
      // Secret values and the auth credentials are masked wherever the run, its history or its errors repeat them.
      const maskValues = [...resolved.secretValues, ...credentialValuesOf(resolved.request.auth), ...addressCredentialsOf(resolved.request.url), ...credentialHeaderValuesOf(resolved.request.headers)];
      const forms = secretForms(maskValues);
      const safe = (message: string) => maskSecrets(scrubCredentials(message), forms);
      const observedAt = new Date().toISOString();
      const links = { collectionId: input.collectionId, savedRequestId: request.id, environmentId, collectionRunId: job.id };
      // History is written after the send; when it cannot be, the item keeps its result and says why.
      const keep = async (record: () => Promise<{ id: string }>) => {
        try {
          item.runId = (await withTenant(tenantId, userId, record)).id;
        } catch (error) {
          item.error = [item.error, `Not in history: ${safe(error instanceof Error ? error.message : String(error))}`].filter(Boolean).join(' ');
        }
      };
      try {
        const result = await sendRequest(resolved.request, prepared.scope, sendOptions);
        const checks = evaluateChecks(request.checks, result);
        item.statusCode = result.status;
        item.durationMs = result.timing.totalMs;
        item.checks = maskChecks(checks, forms);
        item.status = checks.some((c) => c.status === 'failed') ? 'failed' : 'passed';
        const trafficEventId = await recordAsTraffic({ tenantId, userId, projectId, result, observedAt, secretValues: maskValues });
        await keep(() =>
          recordRun(tenantId, userId, { projectId, links: { ...links, trafficEventId, appRunSessionId: result.target.sessionId ?? null }, targetKind: result.target.kind, outcome: 'ok', sent: result.sent, result, checks, secretValues: maskValues })
        );
      } catch (error) {
        item.status = 'error';
        if (error instanceof SendFailure) {
          item.durationMs = error.partial.totalMs;
          item.error = safe(error.message);
          if (error.outcome === 'refused') {
            await withTenant(tenantId, userId, () =>
              writeAudit({ tenantId, actorUserId: userId, action: 'api_client.refused', resourceType: 'project', resourceId: projectId, metadata: { host: error.partial.host ? safe(error.partial.host) : null, hop: error.partial.hop, collectionRunId: job.id, savedRequestId: request.id } })
            ).catch(() => undefined);
          }
          // A request that went out and got no answer in time is traffic too.
          const trafficEventId = error.outcome === 'timeout' ? await recordUnansweredAsTraffic({ tenantId, userId, projectId, sent: error.partial.sent, observedAt, secretValues: maskValues }) : null;
          await keep(() => recordRun(tenantId, userId, { projectId, links: { ...links, trafficEventId }, targetKind: error.partial.target?.kind ?? null, outcome: error.outcome, sent: error.partial.sent, partial: error.partial, error: error.message, secretValues: maskValues }));
        } else {
          item.error = safe(error instanceof Error ? error.message : String(error));
        }
      }
      progress(null);
      await persist('running', null, false).catch(() => undefined);
    }
    const status: CollectionRunStatus = stopped ? 'stopped' : 'done';
    // After a delete the row is gone with its collection; the run still ends in memory, saying why.
    await persist(status, ended, true).catch((error) => {
      if (!ended) throw error;
    });
    const result: CollectionRunResult = { id: job.id, collectionId: input.collectionId, environmentId, status, totals: totalsOf(items), items: items.map((i) => ({ ...i })), startedAt, finishedAt: new Date().toISOString(), error: ended };
    // Audit first, then report the run as finished: anyone who sees it done can also find its audit entry.
    await withTenant(tenantId, userId, () =>
      writeAudit({ tenantId, actorUserId: userId, action: 'api_client.collection_run', resourceType: 'request_collection', resourceId: input.collectionId, metadata: { runId: job.id, status, totals: result.totals } })
    ).catch(() => undefined);
    job.finish(result);
  };

  void work()
    .catch(async (error) => {
      const message = error instanceof Error ? error.message : String(error);
      for (const item of items) if (item.status === 'pending' || item.status === 'running') item.status = 'skipped';
      await persist('failed', message, true).catch(() => undefined);
      job.fail(message);
    })
    .finally(() => stopRequested.delete(job.id));

  return collectionRunJobs.getInTenant(tenantId, job.id) as CollectionRunView;
}

/** Ask a running run to stop after the item in flight. The rest are left skipped. */
export function stopCollectionRun(tenantId: string, _userId: string, id: string): CollectionRunView | null {
  // Anyone in the workspace who may send may stop a run, not only the person who started it.
  const job = collectionRunJobs.getInTenant(tenantId, id);
  if (!job) return null;
  if (job.status === 'running') stopRequested.add(id);
  return job as CollectionRunView;
}

/** Memory first, then the row: a finished run is readable after a restart. The row read needs the tenant scope; `inScope` opens one when the caller has none. */
export async function getCollectionRun(tenantId: string, _userId: string, id: string, inScope: <T>(fn: () => Promise<T>) => Promise<T>): Promise<CollectionRunView | null> {
  // Every member of the workspace sees a run while it goes, not only the person who started it.
  const job = collectionRunJobs.getInTenant(tenantId, id);
  if (job) return job as CollectionRunView;
  const row = await inScope(() => q1<RunRow>('SELECT * FROM collection_runs WHERE tenant_id = $1 AND id = $2', [tenantId, id]));
  if (!row) return null;
  const result = resultOfRow(row);
  const orphaned = row.status === 'running';
  const startedMs = Date.parse(row.started_at);
  const finishedMs = row.finished_at ? Date.parse(row.finished_at) : Date.now();
  return {
    id: row.id,
    status: orphaned || row.status === 'failed' ? 'failed' : 'done',
    progress: null,
    result: orphaned ? { ...result, status: 'failed' } : result,
    error: orphaned ? 'The API stopped while this run was in progress; the items that had answered are kept.' : row.error,
    elapsedMs: Math.max(0, finishedMs - startedMs),
  };
}

/** Recent runs of a collection, newest first. The caller is inside the tenant scope. */
export async function listCollectionRuns(tenantId: string, collectionId: string, limit = 20): Promise<CollectionRunResult[]> {
  // A collection that is not this tenant's, or not there, is not found: an empty list would look like one never run.
  const collection = await q1<{ id: string }>('SELECT id FROM request_collections WHERE id = $1 AND tenant_id = $2', [collectionId, tenantId]);
  if (!collection) throw new ApiClientError(404, 'COLLECTION_NOT_FOUND', 'That collection does not exist.');
  const rows = await q<RunRow>('SELECT * FROM collection_runs WHERE tenant_id = $1 AND collection_id = $2 ORDER BY started_at DESC LIMIT $3', [tenantId, collectionId, Math.min(Math.max(1, limit), 100)]);
  return rows.map(resultOfRow);
}
