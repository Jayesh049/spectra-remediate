/**
 * The API client's surface (7 October 2026).
 *
 *   GET    /api-client/targets          where this tenant may send: this computer, the .env list, authorised hosts, running copies
 *   POST   /api-client/targets          authorise a host the tenant owns (owner, admin)
 *   DELETE /api-client/targets/:id      revoke one
 *   POST   /api-client/send             build, check, send, record; outside the per-request transaction
 *   GET    /api-client/history          sends for a project, newest first, without bodies
 *   GET    /api-client/history/:id      one send with its bodies, credentials masked
 *   collections                         GET/POST /api-client/collections, GET/PATCH/DELETE /api-client/collections/:id,
 *                                       POST .../:id/folders, PATCH/DELETE /api-client/folders/:id,
 *                                       POST .../:id/requests, PATCH/DELETE /api-client/requests/:id,
 *                                       POST /api-client/collections/import, GET /api-client/collections/:id/export
 *   environments                        GET/POST /api-client/environments, PATCH/DELETE /:id, GET /:id/export
 *   collection runs                     POST /api-client/collections/:id/run, GET /api-client/collections/:id/runs,
 *                                       GET /api-client/collection-runs/:id, POST /api-client/collection-runs/:id/stop
 *   app runs                            GET /api-client/app-runs/plan, GET /api-client/app-runs, POST /api-client/app-runs,
 *                                       GET /api-client/app-runs/:id, DELETE /api-client/app-runs/:id
 *
 * Sending needs scan.run, as pointing the traffic engine at a host does. Saving and importing need
 * project.write. Reading needs project.read.
 */

import type { FastifyInstance, FastifyReply } from 'fastify';
import { q, q1, withTenant } from '../db/client';
import { can } from '../plugins/roles';
import { writeAudit } from '../services/audit';
import { evaluateChecks, parseChecks } from '../services/apiClient/checks';
import {
  createCollection,
  createEnvironment,
  createFolder,
  createRequest,
  deleteCollection,
  deleteEnvironment,
  deleteFolder,
  deleteRequest,
  exportCollection,
  exportEnvironment,
  getCollection,
  importCollection,
  listCollections,
  listEnvironments,
  updateCollection,
  updateEnvironment,
  updateFolder,
  updateRequest,
} from '../services/apiClient/collections';
import { getCollectionRun, listCollectionRuns, startCollectionRun, stopCollectionRun } from '../services/apiClient/collectionRun';
import { ApiClientError } from '../services/apiClient/errors';
import { addressCredentialsOf, credentialHeaderValuesOf, credentialValuesOf, getRun, listRuns, maskChecks, maskUrlWithSecrets, recordRun, secretForms, summarise, type RunLinks } from '../services/apiClient/history';
import { getAppRun, listAppRuns, planAppRun, startAppRun, stopAppRun, type ImagePlan } from '../services/apiClient/runSessions';
import { SendFailure, parseSendOptions, sendRequest, type SendOptions, type SendResult } from '../services/apiClient/send';
import { addAuthorizedHost, describeTargets, loadTargetScope, removeAuthorizedHost } from '../services/apiClient/targets';
import { IMPORT_LIMITS } from '../services/apiClient/postman';
import { recordAsTraffic, recordUnansweredAsTraffic } from '../services/apiClient/traffic';
import { parseAuth, parseRequestSpec, type AuthSpec, type KeyValue } from '../services/apiClient/types';
import { resolveRequest, type EnvironmentVariable } from '../services/apiClient/variables';

const ID = /^[A-Za-z0-9_-]{8,40}$/;
const VARIABLE_NAME = /^[A-Za-z_][\w.-]*$/;
const MAX_SECRETS = 100;
const MAX_SECRET_LENGTH = 64 * 1024;
/** Room for a 2 MB body written as JSON text, with headers and base64 around it. */
const SEND_BODY_LIMIT = 4 * 1024 * 1024;
/** An import's text may be 4 MB; inside JSON, quotes, backslashes and line breaks take two bytes each. */
const IMPORT_BODY_LIMIT = 2 * IMPORT_LIMITS.maxText + 64 * 1024;

async function answer(reply: FastifyReply, fn: () => unknown | Promise<unknown>) {
  try {
    return await fn();
  } catch (error) {
    if (error instanceof ApiClientError) {
      const images = (error as ApiClientError & { images?: ImagePlan[] }).images;
      return reply.code(error.status).send({ error: error.message, code: error.code, ...(images ? { images } : {}) });
    }
    const known = databaseRefusal(error);
    if (known) return reply.code(known.status).send(known.body);
    throw error;
  }
}

/**
 * The few database refusals a person can act on, in plain words instead of a 500 with PostgreSQL's
 * text: a character the database's encoding cannot hold (a local database created as WIN1252), a
 * number too large for its column, and a name taken by a request that ran at the same moment.
 */
function databaseRefusal(error: unknown): { status: number; body: { error: string; code: string } } | null {
  const code = (error as { code?: unknown } | null)?.code;
  if (code === '22P05' || code === '22021') {
    return { status: 422, body: { error: 'The database cannot store some characters in this text. Its encoding is not UTF-8 (a local database created as WIN1252 does this); remove those characters, or use a UTF-8 database.', code: 'UNSTORABLE_CHARACTERS' } };
  }
  if (code === '22003') return { status: 400, body: { error: 'A number in the request is too large to keep.', code: 'NUMBER_OUT_OF_RANGE' } };
  if (code === '23505') return { status: 409, body: { error: 'Something with the same name was created at the same moment. Try again.', code: 'CONFLICT' } };
  return null;
}

/** A download header that keeps every alphabet (filename*) with a plain ASCII fallback for older clients. */
function contentDisposition(fileName: string): string {
  const ascii = fileName.normalize('NFKD').replace(/[^\x20-\x7e]/g, '').replace(/["\\]/g, '_').trim() || 'download.json';
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(fileName)}`;
}

function checkId(id: string): void {
  if (!ID.test(id)) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
}

function optionalId(value: unknown): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
  checkId(value);
  return value;
}

/**
 * Why a send was not made, in words the person can act on: a secret the chosen environment defines but
 * whose value was not typed in this browser is a different fix from a name no layer knows.
 */
function unresolvedMessage(names: readonly string[], environment: readonly EnvironmentVariable[]): string {
  const list = (n: readonly string[]) => n.map((x) => `{{${x}}}`).join(', ');
  const secret = names.filter((n) => environment.some((v) => v.key === n && v.secret && v.enabled !== false));
  const unknown = names.filter((n) => !secret.includes(n));
  const parts: string[] = [];
  if (secret.length) parts.push(`${list(secret)} ${secret.length === 1 ? 'is a secret' : 'are secrets'} of this environment with no value typed in this browser: type ${secret.length === 1 ? 'it' : 'them'} in the Environment panel.`);
  if (unknown.length) parts.push(`No value for ${list(unknown)}: choose an environment that defines ${unknown.length === 1 ? 'it' : 'them'}, or type the value in its place.`);
  return `Not sent. ${parts.join(' ')}`;
}

/** Project ids are nanoids. Anything else (a NUL byte, a path) is a project that does not exist, not a 500. */
const PROJECT_ID = /^[A-Za-z0-9_-]{1,64}$/;

function projectIdFrom(value: unknown): string {
  if (value === undefined || value === null || value === '') throw new ApiClientError(400, 'INVALID_REQUEST', 'projectId is required.');
  if (typeof value !== 'string' || !PROJECT_ID.test(value)) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
  return value;
}

/**
 * History is written after the send happened. When it cannot be written (the database refused it, a
 * link vanished mid-send), the person still gets the answer they asked for, with the reason history
 * does not have it, rather than a 500 that hides an answer that was already received.
 */
async function keepInHistory<T>(fn: () => Promise<T>): Promise<{ value: T | null; historyError: string | null }> {
  try {
    return { value: await fn(), historyError: null };
  } catch (error) {
    return { value: null, historyError: `This send is not in history: ${error instanceof Error ? error.message : String(error)}` };
  }
}

/** Secret variable values for this send only: never stored, never logged. */
function parseSecrets(value: unknown): Record<string, string> {
  if (value === undefined || value === null) return {};
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new ApiClientError(400, 'INVALID_REQUEST', 'secrets must be an object of variable name to value.');
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length > MAX_SECRETS) throw new ApiClientError(400, 'INVALID_REQUEST', `secrets has more than ${MAX_SECRETS} entries.`);
  const out: Record<string, string> = {};
  for (const [name, v] of entries) {
    if (!VARIABLE_NAME.test(name)) throw new ApiClientError(400, 'INVALID_REQUEST', `"${name}" is not a variable name.`);
    if (typeof v !== 'string') throw new ApiClientError(400, 'INVALID_REQUEST', `secrets.${name} must be text.`);
    if (v.length > MAX_SECRET_LENGTH) throw new ApiClientError(400, 'INVALID_REQUEST', `secrets.${name} is longer than ${MAX_SECRET_LENGTH} characters.`);
    if (v.includes('\u0000')) throw new ApiClientError(400, 'INVALID_REQUEST', `secrets.${name} contains a NUL character.`);
    out[name] = v;
  }
  return out;
}

export async function registerApiClientRoutes(app: FastifyInstance): Promise<void> {
  const read = { preHandler: [app.authenticate, app.authorize('project.read')] };
  const authorize = { preHandler: [app.authenticate, app.authorize('target.authorize')] };

  // ---- targets ------------------------------------------------------------------------------------------

  app.get('/api-client/targets', read, (req, reply) =>
    answer(reply, async () => {
      const scope = await loadTargetScope(req.user.tenantId);
      // The server's machine name is not shown: it is the operator's, not the workspace's.
      return { ...describeTargets(scope), canAuthorize: can(req.user.role, 'target.authorize') };
    })
  );

  app.post('/api-client/targets', authorize, (req, reply) =>
    answer(reply, async () => {
      const body = (req.body ?? {}) as { host?: unknown; note?: unknown; confirmOwnership?: unknown };
      const host = await addAuthorizedHost(req.user.tenantId, req.user.id, body);
      return reply.code(201).send({ host });
    })
  );

  app.delete<{ Params: { id: string } }>('/api-client/targets/:id', authorize, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      const host = await removeAuthorizedHost(req.user.tenantId, req.user.id, req.params.id);
      return { deleted: host.id, host: host.host };
    })
  );

  // ---- sending ------------------------------------------------------------------------------------------

  // Outside the per-request transaction: a send may wait up to 30 s, and a tenant connection must not be
  // held that long. Reading the layers and writing the record are two short transactions of their own.
  app.post('/api-client/send', { preHandler: [app.authenticate, app.authorize('scan.run')], config: { noTenantScope: true }, bodyLimit: SEND_BODY_LIMIT }, (req, reply) =>
    answer(reply, async () => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const tenantId = req.user.tenantId;
      const userId = req.user.id;
      const projectId = projectIdFrom(body.projectId);
      const spec = parseRequestSpec(body.request);
      const options = parseSendOptions(body.options);
      const checks = parseChecks(body.checks);
      const secrets = parseSecrets(body.secrets);
      const links: RunLinks = { savedRequestId: optionalId(body.savedRequestId), collectionId: optionalId(body.collectionId), environmentId: optionalId(body.environmentId) };

      const prep = await withTenant(tenantId, userId, async () => {
        const project = await q1<{ id: string }>('SELECT id FROM projects WHERE id = $1 AND tenant_id = $2', [projectId, tenantId]);
        if (!project) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
        // A saved request named by the send must be one of this tenant's, in this project: history links to it.
        // Its folders decide what an inheriting request sends, nearest first, as in a collection run.
        const folderAuths: AuthSpec[] = [];
        if (links.savedRequestId) {
          const saved = await q1<{ id: string; collection_id: string; folder_id: string | null }>(
            `SELECT r.id, r.collection_id, r.folder_id FROM saved_requests r JOIN request_collections c ON c.id = r.collection_id AND c.tenant_id = r.tenant_id
              WHERE r.id = $1 AND r.tenant_id = $2 AND c.project_id = $3`,
            [links.savedRequestId, tenantId, projectId]
          );
          if (!saved) throw new ApiClientError(404, 'SAVED_REQUEST_NOT_FOUND', 'That saved request does not exist in this project.');
          if (links.collectionId && links.collectionId !== saved.collection_id) throw new ApiClientError(400, 'SAVED_REQUEST_NOT_IN_COLLECTION', 'That saved request is in another collection.');
          links.collectionId = saved.collection_id;
          if (saved.folder_id) {
            const folders = await q<{ id: string; parent_id: string | null; auth: unknown }>('SELECT id, parent_id, auth FROM request_folders WHERE tenant_id = $1 AND collection_id = $2', [tenantId, saved.collection_id]);
            const byId = new Map(folders.map((f) => [f.id, f]));
            const seen = new Set<string>();
            for (let f = byId.get(saved.folder_id); f && !seen.has(f.id); f = f.parent_id ? byId.get(f.parent_id) : undefined) {
              seen.add(f.id);
              folderAuths.push(parseAuth(f.auth, { type: 'inherit' }));
            }
          }
        }
        let environment: EnvironmentVariable[] = [];
        if (links.environmentId) {
          const row = await q1<{ variables: unknown }>('SELECT variables FROM request_environments WHERE id = $1 AND tenant_id = $2 AND project_id = $3', [links.environmentId, tenantId, projectId]);
          if (!row) throw new ApiClientError(404, 'ENVIRONMENT_NOT_FOUND', 'That environment does not exist in this project.');
          environment = Array.isArray(row.variables) ? (row.variables as EnvironmentVariable[]) : [];
        }
        let collection: KeyValue[] = [];
        let inheritedAuth: AuthSpec | undefined;
        if (links.collectionId) {
          const row = await q1<{ variables: unknown; auth: unknown }>('SELECT variables, auth FROM request_collections WHERE id = $1 AND tenant_id = $2 AND project_id = $3', [links.collectionId, tenantId, projectId]);
          if (!row) throw new ApiClientError(404, 'COLLECTION_NOT_FOUND', 'That collection does not exist in this project.');
          collection = Array.isArray(row.variables) ? (row.variables as KeyValue[]) : [];
          inheritedAuth = parseAuth(row.auth, { type: 'noauth' });
        }
        // The nearest folder that says, then the collection; a collection that says inherit is no auth.
        const fromFolder = folderAuths.find((a) => a.type !== 'inherit');
        if (fromFolder) inheritedAuth = fromFolder;
        else if (inheritedAuth?.type === 'inherit') inheritedAuth = { type: 'noauth' };
        const scope = await loadTargetScope(tenantId);
        return { environment, collection, inheritedAuth, scope };
      });

      const session: Record<string, string> = {};
      const running = prep.scope.appRuns.find((r) => r.projectId === projectId);
      if (running) session.appUrl = running.proxyOrigin ?? running.origin;
      // A request that inherits its auth takes its folder's or the collection's, filled from the same variables as the rest of it.
      const effective = spec.auth.type === 'inherit' ? { ...spec, auth: prep.inheritedAuth ?? { type: 'noauth' as const } } : spec;
      const resolved = resolveRequest(effective, { secrets, environment: prep.environment, collection: prep.collection, session });
      if (resolved.unresolved.length) {
        return reply.code(400).send({ error: unresolvedMessage(resolved.unresolved, prep.environment), code: 'UNRESOLVED_VARIABLES', unresolved: resolved.unresolved });
      }
      // Secret values and the credentials the auth setting puts on the wire are masked wherever history or an audit entry would repeat them.
      const maskValues = [...resolved.secretValues, ...credentialValuesOf(resolved.request.auth), ...addressCredentialsOf(resolved.request.url), ...credentialHeaderValuesOf(resolved.request.headers)];

      const observedAt = new Date().toISOString();
      const sendOptions: SendOptions = { ...options };
      let result: SendResult;
      try {
        result = await sendRequest(resolved.request, prep.scope, sendOptions);
      } catch (error) {
        if (!(error instanceof SendFailure)) throw error;
        const failure = error;
        const refusedBeforeSending = failure.outcome === 'refused' && failure.partial.hop === 0;
        // The refusal is audited in its own transaction, so a history row that cannot be written never loses it.
        if (failure.outcome === 'refused') {
          await withTenant(tenantId, userId, () =>
            writeAudit({
              tenantId,
              actorUserId: userId,
              action: 'api_client.refused',
              resourceType: 'project',
              resourceId: projectId,
              // The host may have been built from a secret variable: it is masked like the address.
              metadata: { host: failure.partial.host ? maskUrlWithSecrets(failure.partial.host, maskValues) : null, hop: failure.partial.hop, url: maskUrlWithSecrets(failure.partial.sent.url, maskValues), allowed: describeTargets(prep.scope) },
            })
          );
        }
        // A request that went out and got no answer in time is traffic too (Live shows it, the map has it).
        const trafficEventId = failure.outcome === 'timeout' ? await recordUnansweredAsTraffic({ tenantId, userId, projectId, sent: failure.partial.sent, observedAt, secretValues: maskValues }) : null;
        const kept = await keepInHistory(() =>
          withTenant(tenantId, userId, () =>
            recordRun(tenantId, userId, {
              projectId,
              links: { ...links, trafficEventId },
              targetKind: failure.partial.target?.kind ?? null,
              outcome: failure.outcome,
              sent: failure.partial.sent,
              partial: failure.partial,
              error: failure.message,
              secretValues: maskValues,
            })
          )
        );
        const run = kept.value ? summarise(kept.value) : null;
        const history = kept.historyError ? { historyError: kept.historyError } : {};
        if (refusedBeforeSending) {
          return reply.code(403).send({ error: failure.message, code: 'TARGET_NOT_AUTHORIZED', host: failure.partial.host, allowed: describeTargets(prep.scope), run, ...history });
        }
        // A redirect pointing outside the scope: the first request went and was answered, so this is not a 403,
        // but the console shows the same allow-list and names the hop that was refused.
        const midChain = failure.outcome === 'refused' ? { refused: { host: failure.partial.host ?? null, hop: failure.partial.hop ?? null, message: failure.message, redirects: failure.partial.redirects, allowed: describeTargets(prep.scope) } } : {};
        // No answer came back; say what happened as the run's outcome, or here when history could not keep it.
        return { run, response: null, checks: [], ...history, ...midChain, ...(run ? {} : { outcome: failure.outcome, error: failure.message }) };
      }

      const outcomes = evaluateChecks(checks, result);
      const trafficEventId = await recordAsTraffic({ tenantId, userId, projectId, result, observedAt, secretValues: maskValues });
      const kept = await keepInHistory(() =>
        withTenant(tenantId, userId, () =>
          recordRun(tenantId, userId, {
            projectId,
            links: { ...links, trafficEventId, appRunSessionId: result.target.sessionId ?? null },
            targetKind: result.target.kind,
            outcome: 'ok',
            sent: result.sent,
            result,
            checks: outcomes,
            secretValues: maskValues,
          })
        )
      );
      // The checks read as history keeps them; the answer itself is the sender's to read whole.
      return { run: kept.value ? summarise(kept.value) : null, response: result, checks: maskChecks(outcomes, secretForms(maskValues)), ...(kept.historyError ? { historyError: kept.historyError } : {}) };
    })
  );

  // ---- collections, folders, saved requests -------------------------------------------------------------

  const write = { preHandler: [app.authenticate, app.authorize('project.write')] };
  // A saved request may carry a body up to the send limit, so saving it takes the same room as sending it.
  const writeLarge = { ...write, bodyLimit: SEND_BODY_LIMIT };
  const projectIdOf = (query: unknown): string => {
    return projectIdFrom(((query ?? {}) as { projectId?: unknown }).projectId);
  };
  const attachment = (reply: FastifyReply, fileName: string, document: Record<string, unknown>) => {
    reply.header('Content-Type', 'application/json; charset=utf-8');
    reply.header('Content-Disposition', contentDisposition(fileName));
    return reply.send(JSON.stringify(document, null, 2));
  };

  app.get('/api-client/collections', read, (req, reply) => answer(reply, async () => ({ collections: await listCollections(req.user.tenantId, projectIdOf(req.query)) })));

  app.post('/api-client/collections', write, (req, reply) =>
    answer(reply, async () => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const projectId = projectIdFrom(body.projectId);
      return reply.code(201).send({ collection: await createCollection(req.user.tenantId, req.user.id, projectId, body) });
    })
  );

  app.get<{ Params: { id: string } }>('/api-client/collections/:id', read, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      const found = await getCollection(req.user.tenantId, req.params.id);
      if (!found) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
      return found;
    })
  );

  app.patch<{ Params: { id: string } }>('/api-client/collections/:id', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      return { collection: await updateCollection(req.user.tenantId, req.params.id, req.body ?? {}) };
    })
  );

  app.delete<{ Params: { id: string }; Body: { confirm?: unknown } }>('/api-client/collections/:id', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      if ((req.body as { confirm?: unknown } | undefined)?.confirm !== true) {
        throw new ApiClientError(400, 'CONFIRMATION_REQUIRED', 'Confirm that this collection, its folders and its saved requests should be removed.');
      }
      await deleteCollection(req.user.tenantId, req.user.id, req.params.id);
      return { deleted: req.params.id };
    })
  );

  app.post<{ Params: { id: string } }>('/api-client/collections/:id/folders', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      return reply.code(201).send({ folder: await createFolder(req.user.tenantId, req.params.id, req.body ?? {}) });
    })
  );

  app.patch<{ Params: { id: string } }>('/api-client/folders/:id', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      return { folder: await updateFolder(req.user.tenantId, req.params.id, req.body ?? {}) };
    })
  );

  app.delete<{ Params: { id: string } }>('/api-client/folders/:id', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      await deleteFolder(req.user.tenantId, req.params.id);
      return { deleted: req.params.id };
    })
  );

  app.post<{ Params: { id: string } }>('/api-client/collections/:id/requests', writeLarge, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      return reply.code(201).send({ request: await createRequest(req.user.tenantId, req.user.id, req.params.id, req.body ?? {}) });
    })
  );

  app.patch<{ Params: { id: string } }>('/api-client/requests/:id', writeLarge, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      return { request: await updateRequest(req.user.tenantId, req.params.id, req.body ?? {}) };
    })
  );

  app.delete<{ Params: { id: string } }>('/api-client/requests/:id', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      await deleteRequest(req.user.tenantId, req.params.id);
      return { deleted: req.params.id };
    })
  );

  // A Postman collection, a HAR file, a cURL command or a raw request, as text. Credentials in it become
  // secret variables of a new environment and are never stored.
  app.post('/api-client/collections/import', { ...write, bodyLimit: IMPORT_BODY_LIMIT }, (req, reply) =>
    answer(reply, async () => {
      const body = (req.body ?? {}) as { projectId?: unknown; text?: unknown; name?: unknown };
      const projectId = projectIdFrom(body.projectId);
      if (typeof body.text !== 'string') throw new ApiClientError(400, 'INVALID_IMPORT', 'Send the export as text in "text".');
      const result = await importCollection(req.user.tenantId, req.user.id, projectId, body.text, { name: typeof body.name === 'string' ? body.name : undefined });
      return reply.code(201).send(result);
    })
  );

  app.get<{ Params: { id: string } }>('/api-client/collections/:id/export', read, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      const exported = await exportCollection(req.user.tenantId, req.params.id);
      if (!exported) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
      return attachment(reply, exported.fileName, exported.document);
    })
  );

  // ---- environments -------------------------------------------------------------------------------------

  app.get('/api-client/environments', read, (req, reply) => answer(reply, async () => ({ environments: await listEnvironments(req.user.tenantId, projectIdOf(req.query)) })));

  app.post('/api-client/environments', write, (req, reply) =>
    answer(reply, async () => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const projectId = projectIdFrom(body.projectId);
      return reply.code(201).send({ environment: await createEnvironment(req.user.tenantId, req.user.id, projectId, body) });
    })
  );

  app.patch<{ Params: { id: string } }>('/api-client/environments/:id', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      return { environment: await updateEnvironment(req.user.tenantId, req.params.id, req.body ?? {}) };
    })
  );

  app.delete<{ Params: { id: string } }>('/api-client/environments/:id', write, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      await deleteEnvironment(req.user.tenantId, req.params.id);
      return { deleted: req.params.id };
    })
  );

  app.get<{ Params: { id: string } }>('/api-client/environments/:id/export', read, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      const exported = await exportEnvironment(req.user.tenantId, req.params.id);
      if (!exported) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
      return attachment(reply, exported.fileName, exported.document);
    })
  );

  // ---- collection runs ----------------------------------------------------------------------------------

  // Outside the per-request transaction, as a send is: the run goes on after the answer.
  const sendRun = { preHandler: [app.authenticate, app.authorize('scan.run')], config: { noTenantScope: true } };
  const readRun = { preHandler: [app.authenticate, app.authorize('project.read')], config: { noTenantScope: true } };

  app.post<{ Params: { id: string } }>('/api-client/collections/:id/run', sendRun, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const job = await startCollectionRun(req.user.tenantId, req.user.id, {
        collectionId: req.params.id,
        environmentId: optionalId(body.environmentId),
        secrets: parseSecrets(body.secrets),
        options: parseSendOptions(body.options),
      });
      return reply.code(202).send({ job });
    })
  );

  app.get<{ Params: { id: string } }>('/api-client/collection-runs/:id', readRun, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      const job = await getCollectionRun(req.user.tenantId, req.user.id, req.params.id, (fn) => withTenant(req.user.tenantId, req.user.id, fn));
      if (!job) throw new ApiClientError(404, 'JOB_NOT_FOUND', 'No collection run with this id is known for you.');
      return { job };
    })
  );

  app.post<{ Params: { id: string } }>('/api-client/collection-runs/:id/stop', sendRun, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      const job = stopCollectionRun(req.user.tenantId, req.user.id, req.params.id);
      if (!job) throw new ApiClientError(404, 'JOB_NOT_FOUND', 'No running collection run with this id is known for you.');
      return { job };
    })
  );

  app.get<{ Params: { id: string } }>('/api-client/collections/:id/runs', read, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      return { runs: await listCollectionRuns(req.user.tenantId, req.params.id) };
    })
  );

  // ---- running an uploaded application --------------------------------------------------------------

  app.get('/api-client/app-runs/plan', read, (req, reply) => answer(reply, async () => ({ plan: await planAppRun(req.user.tenantId, projectIdOf(req.query)) })));

  app.get('/api-client/app-runs', read, (req, reply) => answer(reply, async () => ({ sessions: await listAppRuns(req.user.tenantId, projectIdOf(req.query)) })));

  // Starting and stopping take minutes and must not hold a tenant connection: short transactions inside.
  app.post('/api-client/app-runs', sendRun, (req, reply) =>
    answer(reply, async () => {
      const body = (req.body ?? {}) as { projectId?: unknown; pullApproved?: unknown; idleTimeoutMinutes?: unknown };
      const projectId = projectIdFrom(body.projectId);
      if (body.pullApproved !== undefined && typeof body.pullApproved !== 'boolean') throw new ApiClientError(400, 'INVALID_REQUEST', 'pullApproved must be true or false.');
      if (body.idleTimeoutMinutes !== undefined && (typeof body.idleTimeoutMinutes !== 'number' || !Number.isFinite(body.idleTimeoutMinutes) || body.idleTimeoutMinutes <= 0)) {
        throw new ApiClientError(400, 'INVALID_REQUEST', 'idleTimeoutMinutes must be a number of minutes.');
      }
      const session = await startAppRun(req.user.tenantId, req.user.id, { projectId, pullApproved: body.pullApproved === true, idleTimeoutMinutes: body.idleTimeoutMinutes as number | undefined });
      return reply.code(202).send({ session });
    })
  );

  app.get<{ Params: { id: string } }>('/api-client/app-runs/:id', readRun, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      const session = await getAppRun(req.user.tenantId, req.params.id, (fn) => withTenant(req.user.tenantId, req.user.id, fn));
      if (!session) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
      return { session };
    })
  );

  app.delete<{ Params: { id: string } }>('/api-client/app-runs/:id', sendRun, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      const session = await stopAppRun(req.user.tenantId, req.user.id, req.params.id);
      if (!session) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
      return { session };
    })
  );

  // ---- history ------------------------------------------------------------------------------------------

  app.get('/api-client/history', read, (req, reply) =>
    answer(reply, async () => {
      const { savedRequestId, limit, before } = req.query as { savedRequestId?: string; limit?: string; before?: string };
      const projectId = projectIdOf(req.query);
      const saved = savedRequestId ? optionalId(savedRequestId) ?? undefined : undefined;
      // `before` is the createdAt of the oldest send already shown: the next page is older than it.
      if (before !== undefined && (typeof before !== 'string' || Number.isNaN(Date.parse(before)))) throw new ApiClientError(400, 'INVALID_REQUEST', 'before must be a time, as createdAt gives it.');
      return { runs: await listRuns(req.user.tenantId, projectId, { savedRequestId: saved, limit: Math.min(Math.floor(Number(limit)) || 50, 200), before }) };
    })
  );

  app.get<{ Params: { id: string } }>('/api-client/history/:id', read, (req, reply) =>
    answer(reply, async () => {
      checkId(req.params.id);
      const run = await getRun(req.user.tenantId, req.params.id);
      if (!run) throw new ApiClientError(404, 'NOT_FOUND', 'Not found.');
      return { run };
    })
  );
}
