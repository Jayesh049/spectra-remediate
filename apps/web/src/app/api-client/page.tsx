'use client';

/**
 * The API client (7 October 2026): a request workspace inside SPECTRA.
 *
 * Build a request, send it to this computer, to a host your organisation authorised, or to the
 * running copy of an upload, read the whole answer with its timing, keep it in a collection with
 * an environment, import a Postman collection, and find every send in history and in Live. Secret
 * variable values stay in this browser and travel only inside the requests that use them.
 *
 * 8 October 2026: the collection and the open request are kept in the address, so a reload comes
 * back to them; the editor follows deletes and project switches; secrets are kept per person and
 * sent only when the request uses them.
 */

import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import {
  ApiClientFailure,
  authorizeHost,
  createCollection,
  createEnvironment,
  createFolder,
  createRequest,
  deleteCollection,
  deleteEnvironment,
  deleteFolder,
  deleteRequest,
  environmentExportPath,
  exportPath,
  MAX_BODY_BYTES,
  formatBytes,
  forgetSecrets,
  getCollection,
  listCollections,
  listEnvironments,
  loadSecrets,
  loadTargets,
  namesNeeded,
  placeholdersIn,
  revokeHost,
  saveSecrets,
  secretsFor,
  send,
  setSecretsOwner,
  startCollectionRun,
  updateCollection,
  updateEnvironment,
  updateFolder,
  updateRequest,
  type BodySpec,
  type CheckOutcome,
  type CollectionDetail,
  type CollectionSummary,
  type Environment,
  type EnvironmentVariable,
  type RunRecord,
  type RunSummary,
  type SavedRequest,
  type SendResponse,
  type Targets,
} from '@/lib/apiClientApi';
import { downloadAuthed } from '@/lib/download';
import type { Project } from '@/lib/security';
import { AppRunPanel } from '@/components/apiClient/AppRunPanel';
import { CollectionRunPanel } from '@/components/apiClient/CollectionRunPanel';
import { CollectionTree } from '@/components/apiClient/CollectionTree';
import { checksOf, describeInherited, draftOfRun, draftOfSaved, effectiveSpecOf, emptyDraft, folderPaths, savedForm, specOf, type Draft } from '@/components/apiClient/draft';
import { EnvironmentPicker } from '@/components/apiClient/EnvironmentPicker';
import { HistoryDrawer } from '@/components/apiClient/HistoryDrawer';
import { ImportExport } from '@/components/apiClient/ImportExport';
import { RecentRuns } from '@/components/apiClient/RecentRuns';
import { RequestEditor, type VariableState } from '@/components/apiClient/RequestEditor';
import { ResponsePane, connectionWords, outcomeHeading, type Refusal } from '@/components/apiClient/ResponsePane';
import { TargetsPanel } from '@/components/apiClient/TargetsPanel';

interface Me {
  capabilities?: string[];
  role?: string;
  user?: { id?: string; tenantId?: string };
  tenant?: { id?: string };
}

/** A file name the person's computer accepts, keeping letters of every language. */
/** The bytes a body takes on the wire, before it is sent: a file kept as base64 is three quarters of its text. */
function bodyBytesOf(body: BodySpec): number {
  const utf8 = (text: string) => new Blob([text]).size;
  switch (body.mode) {
    case 'raw':
      return utf8(body.text);
    case 'binary':
      return Math.floor((body.base64.length * 3) / 4);
    case 'urlencoded':
      return utf8(new URLSearchParams(body.fields.filter((f) => f.enabled !== false).map((f) => [f.key, f.value])).toString());
    case 'formdata':
      return body.fields.filter((f) => f.enabled !== false).reduce((n, f) => n + utf8(f.key) + (f.kind === 'file' ? Math.floor((f.value.length * 3) / 4) : utf8(f.value)), 0);
    default:
      return 0;
  }
}

function safeFileName(name: string): string {
  return name.replace(/[\\/:*?"<>|\u0000-\u001f]+/g, '_').trim().slice(0, 120) || 'export';
}

const NOT_FOUND = new Set(['NOT_FOUND', 'SAVED_REQUEST_NOT_FOUND']);

function ApiClientInner() {
  const router = useRouter();
  const search = useSearchParams();
  const projectId = search.get('projectId') || '';
  // Read once: where a reload should come back to.
  const initial = useRef({ collectionId: search.get('collectionId') || '', requestId: search.get('requestId') || '' });
  const restored = useRef(false);
  const firstProject = useRef(true);

  const [projects, setProjects] = useState<Project[]>([]);
  const [projectsLoaded, setProjectsLoaded] = useState(false);
  const [capabilities, setCapabilities] = useState<string[]>([]);
  const [owner, setOwner] = useState('');
  const [collections, setCollections] = useState<CollectionSummary[]>([]);
  const [collectionId, setCollectionId] = useState('');
  const [detail, setDetail] = useState<CollectionDetail | null>(null);
  const [ownDetail, setOwnDetail] = useState<CollectionDetail | null>(null);
  const [saveDetail, setSaveDetail] = useState<CollectionDetail | null>(null);
  const [environments, setEnvironments] = useState<Environment[]>([]);
  const [environmentId, setEnvironmentId] = useState('');
  const [secrets, setSecrets] = useState<Record<string, string>>({});
  const [targets, setTargets] = useState<Targets | null>(null);
  const [draft, setDraft] = useState<Draft>(emptyDraft);
  const [baseline, setBaseline] = useState(() => savedForm(emptyDraft()));
  const [sending, setSending] = useState(false);
  const [response, setResponse] = useState<SendResponse | null>(null);
  const [run, setRun] = useState<RunSummary | null>(null);
  const [checks, setChecks] = useState<CheckOutcome[]>([]);
  const [refusal, setRefusal] = useState<Refusal | null>(null);
  const [sendError, setSendError] = useState<string | null>(null);
  const [historyNotice, setHistoryNotice] = useState('');
  const [unresolved, setUnresolved] = useState<string[]>([]);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [historyRunId, setHistoryRunId] = useState<string | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveBusy, setSaveBusy] = useState(false);
  const [saveName, setSaveName] = useState('');
  const [saveCollection, setSaveCollection] = useState('');
  const [saveFolder, setSaveFolder] = useState('');
  const [saveProblem, setSaveProblem] = useState('');
  const [pageError, setPageError] = useState('');
  const [runJobId, setRunJobId] = useState('');
  const [runCollectionName, setRunCollectionName] = useState('');
  const [runStatus, setRunStatus] = useState('');
  const [runStarting, setRunStarting] = useState(false);
  const [runsOpen, setRunsOpen] = useState(false);

  const canWrite = capabilities.includes('project.write');
  const canSend = capabilities.includes('scan.run');

  /** Keep what a reload should come back to in the address, without adding a history entry. */
  const setParams = useCallback(
    (patch: Record<string, string | null>) => {
      const params = new URLSearchParams(window.location.search);
      for (const [key, value] of Object.entries(patch)) {
        if (value) params.set(key, value);
        else params.delete(key);
      }
      router.replace(`/api-client${params.toString() ? `?${params}` : ''}`, { scroll: false });
    },
    [router]
  );

  const setProject = (id: string) => setParams({ projectId: id || null, collectionId: null, requestId: null });

  const selectCollection = (id: string) => {
    setCollectionId(id);
    setPageError('');
    setRunsOpen(false);
    setParams({ collectionId: id || null });
  };

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    api<{ projects: Project[] }>('/projects')
      .then((r) => {
        setProjects(r.projects);
        setProjectsLoaded(true);
      })
      .catch(() => setProjects([]));
    api<Me>('/auth/me')
      .then((me) => {
        setCapabilities(me.capabilities ?? []);
        const tenantId = me.tenant?.id ?? me.user?.tenantId ?? '';
        const userId = me.user?.id ?? '';
        setSecretsOwner(tenantId, userId);
        setOwner(tenantId && userId ? `${tenantId}:${userId}` : '');
      })
      .catch(() => setCapabilities([]));
    loadTargets()
      .then(setTargets)
      .catch(() => setTargets(null));
  }, [router]);

  const refreshCollections = useCallback(() => {
    if (!projectId) return Promise.resolve();
    return listCollections(projectId)
      .then((r) => setCollections(r.collections))
      .catch((e) => setPageError(e instanceof Error ? e.message : 'Could not load collections.'));
  }, [projectId]);

  const refreshDetail = useCallback(
    (id = collectionId) => {
      if (!id) {
        setDetail(null);
        return Promise.resolve();
      }
      return getCollection(id)
        .then(setDetail)
        .catch(() => setDetail(null));
    },
    [collectionId]
  );

  const refreshEnvironments = useCallback(() => {
    if (!projectId) return Promise.resolve();
    return listEnvironments(projectId)
      .then((r) => setEnvironments(r.environments))
      .catch(() => setEnvironments([]));
  }, [projectId]);

  const clearAnswer = () => {
    setResponse(null);
    setRun(null);
    setChecks([]);
    setRefusal(null);
    setSendError(null);
    setHistoryNotice('');
    setUnresolved([]);
  };

  // A new project starts empty: nothing from the previous one may be sent or saved here.
  useEffect(() => {
    if (!getToken() || !projectId) return;
    const first = firstProject.current;
    firstProject.current = false;
    // Only the first project shown comes back to the address's collection and request.
    if (!first || !initial.current.collectionId) restored.current = true;
    setCollectionId(first ? initial.current.collectionId : '');
    setDetail(null);
    setOwnDetail(null);
    setEnvironmentId('');
    const fresh = emptyDraft();
    setDraft(fresh);
    setBaseline(savedForm(fresh));
    setSaving(false);
    setSaveProblem('');
    setPageError('');
    setRunJobId('');
    setRunsOpen(false);
    clearAnswer();
    void refreshCollections();
    void refreshEnvironments();
  }, [projectId, refreshCollections, refreshEnvironments]);

  useEffect(() => {
    void refreshDetail(collectionId);
  }, [collectionId, refreshDetail]);

  useEffect(() => {
    setSecrets(loadSecrets(environmentId));
  }, [environmentId, owner]);

  // An environment deleted elsewhere is no longer chosen.
  useEffect(() => {
    if (environmentId && environments.length && !environments.some((e) => e.id === environmentId)) setEnvironmentId('');
  }, [environments, environmentId]);

  // After a reload: open the request the address names, once its collection has loaded.
  useEffect(() => {
    if (restored.current || !detail) return;
    restored.current = true;
    const request = detail.requests.find((r) => r.id === initial.current.requestId);
    if (request) openRequest(request);
  }, [detail]); // eslint-disable-line react-hooks/exhaustive-deps

  // The open request, or its folder, deleted (here or by a teammate): the editor keeps the text as an
  // unsaved request, and forgets a folder that is gone (Save as would otherwise target it, unseen).
  useEffect(() => {
    if (!detail || draft.collectionId !== detail.collection.id) return;
    const requestGone = Boolean(draft.savedRequestId) && !detail.requests.some((r) => r.id === draft.savedRequestId);
    const folderGone = Boolean(draft.folderId) && !detail.folders.some((f) => f.id === draft.folderId);
    if (requestGone) setParams({ requestId: null });
    if (requestGone || folderGone) setDraft((d) => ({ ...d, savedRequestId: requestGone ? null : d.savedRequestId, folderId: folderGone ? null : d.folderId }));
  }, [detail]); // eslint-disable-line react-hooks/exhaustive-deps

  const sendCollectionId = draft.collectionId || collectionId || '';
  // The collection the request belongs to, which is not always the one chosen in the tree.
  useEffect(() => {
    if (!sendCollectionId || sendCollectionId === detail?.collection.id) {
      setOwnDetail(null);
      return;
    }
    let stale = false;
    getCollection(sendCollectionId)
      .then((d) => !stale && setOwnDetail(d))
      .catch(() => !stale && setOwnDetail(null));
    return () => {
      stale = true;
    };
  }, [sendCollectionId, detail?.collection.id]);
  const context = detail && detail.collection.id === sendCollectionId ? detail : ownDetail && ownDetail.collection.id === sendCollectionId ? ownDetail : null;

  // The Save-as form may target another collection: its folders are read for it.
  useEffect(() => {
    if (!saving || !saveCollection || saveCollection === detail?.collection.id) {
      setSaveDetail(null);
      return;
    }
    let stale = false;
    getCollection(saveCollection)
      .then((d) => !stale && setSaveDetail(d))
      .catch(() => !stale && setSaveDetail(null));
    return () => {
      stale = true;
    };
  }, [saving, saveCollection, detail?.collection.id]);

  const environment = environments.find((e) => e.id === environmentId) ?? null;
  const contextVariables = context?.collection.variables ?? [];
  const sendDraft = useMemo(() => ({ ...draft, collectionId: sendCollectionId || null }), [draft, sendCollectionId]);
  const effective = useMemo(() => effectiveSpecOf(sendDraft, context), [sendDraft, context]);
  const appRunning = Boolean(targets?.appRuns.some((r) => r.projectId === projectId));

  const variables = useMemo<VariableState[]>(() => {
    const envRows = environment?.variables ?? [];
    return placeholdersIn(effective).map((name) => {
      if (name === 'masked') return { name, resolved: false, hint: 'A value history did not keep: type the real value in its place.' };
      const row = envRows.find((v) => v.key === name && v.enabled !== false);
      if (row?.secret) return secrets[name] ? { name, resolved: true } : { name, resolved: false, hint: `A secret of ${environment?.name ?? 'this environment'} with no value yet: type it in the Environment panel.` };
      if (row) return { name, resolved: true };
      if (contextVariables.some((v) => v.key === name && v.enabled !== false)) return { name, resolved: true };
      if (name === 'appUrl' && appRunning) return { name, resolved: true };
      if (envRows.some((v) => v.key === name)) return { name, resolved: false, hint: `Switched off in ${environment?.name}.` };
      if (name === 'appUrl') return { name, resolved: false, hint: 'Start the upload in Run the upload to give {{appUrl}} a value.' };
      return { name, resolved: false, hint: environment ? `Not defined in ${environment.name} or in this collection.` : 'Not defined in this collection: choose an environment that defines it.' };
    });
  }, [effective, environment, secrets, contextVariables, appRunning]);

  const dirty = savedForm(draft) !== baseline;
  // Unsaved edits to a saved request are not lost to a reload without a word.
  useEffect(() => {
    if (!dirty || !draft.savedRequestId) return;
    const warn = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [dirty, draft.savedRequestId]);

  /** The request was deleted while open: keep the text, unlinked, and say so. */
  const unlink = (message: string) => {
    setDraft((d) => ({ ...d, savedRequestId: null }));
    setParams({ requestId: null });
    setSaveProblem(message);
  };

  async function doSend() {
    if (!projectId || sending || !canSend || !draft.url.trim()) return;
    clearAnswer();
    setSaveProblem('');
    // A body over the API's 2 MB is refused here with the reason: sent, it would only fail as "Failed to fetch".
    const bytes = bodyBytesOf(specOf(draft).body);
    if (bytes > MAX_BODY_BYTES) {
      setSendError(`The body is ${formatBytes(bytes)}; a body can be at most ${formatBytes(MAX_BODY_BYTES)}. Nothing was sent.`);
      return;
    }
    setSending(true);
    try {
      const envLayer = (environment?.variables ?? []).filter((v) => !v.secret);
      const needed = namesNeeded(placeholdersIn(effective), [envLayer, contextVariables]);
      const result = await send({
        projectId,
        request: specOf(draft),
        environmentId: environmentId || null,
        collectionId: sendCollectionId || null,
        savedRequestId: draft.savedRequestId,
        secrets: secretsFor(environment, secrets, needed),
        options: { followRedirects: draft.followRedirects },
        checks: checksOf(draft.checks),
      });
      setResponse(result.response);
      setRun(result.run);
      setChecks(result.checks);
      setHistoryNotice(result.historyError ?? '');
      if (result.refused) {
        setRefusal({ message: result.refused.message, host: result.refused.host ?? undefined, allowed: result.refused.allowed, hop: result.refused.hop, redirects: result.refused.redirects });
      } else if (!result.response && !result.run && result.error) {
        // No answer and no history row to say why: say it here.
        setSendError(`${outcomeHeading(result.outcome ?? 'error')}: ${connectionWords(result.error, specOf(draft).url) ?? result.error}`);
      }
    } catch (e) {
      if (e instanceof ApiClientFailure && e.code === 'TARGET_NOT_AUTHORIZED') {
        setRefusal({ message: e.message, host: typeof e.details.host === 'string' ? e.details.host : undefined, allowed: e.details.allowed as Refusal['allowed'], hop: 0 });
        setRun((e.details.run as RunSummary | undefined) ?? null);
      } else if (e instanceof ApiClientFailure && e.code === 'UNRESOLVED_VARIABLES') {
        setUnresolved(Array.isArray(e.details.unresolved) ? (e.details.unresolved as string[]) : []);
        setSendError(e.message);
      } else if (e instanceof ApiClientFailure && e.code === 'SAVED_REQUEST_NOT_FOUND') {
        unlink('This request was deleted, so it is open as a new, unsaved request. Send it again, or save it.');
      } else if (e instanceof ApiClientFailure && e.code === 'COLLECTION_NOT_FOUND') {
        setDraft((d) => ({ ...d, savedRequestId: null, collectionId: null, folderId: null }));
        setSendError('The collection of this request was deleted. It is open as a new request now; send it again.');
      } else {
        setSendError(e instanceof Error ? e.message : 'The send did not work.');
      }
    } finally {
      setSending(false);
    }
  }

  function startSave() {
    setSaveProblem('');
    if (draft.savedRequestId) {
      void saveExisting();
      return;
    }
    setSaveName(draft.name || `${draft.method} ${draft.url.replace(/^https?:\/\//, '').slice(0, 60)}`);
    setSaveCollection(draft.collectionId || collectionId || collections[0]?.id || '');
    setSaveFolder(draft.folderId || '');
    setSaving(true);
  }

  const afterSave = (request: SavedRequest) => {
    // Follow redirects is a setting of the editor, not of the saved request: saving keeps it as it was.
    const next = { ...draftOfSaved(request), followRedirects: draft.followRedirects };
    setDraft(next);
    setBaseline(savedForm(next));
    setParams({ collectionId: request.collectionId, requestId: request.id });
  };

  async function saveExisting() {
    if (!draft.savedRequestId || saveBusy) return;
    setSaveBusy(true);
    try {
      const { request } = await updateRequest(draft.savedRequestId, { name: draft.name.trim() || undefined, folderId: draft.folderId, ...specOf(draft), checks: checksOf(draft.checks) });
      afterSave(request);
      await refreshDetail();
      await refreshCollections();
    } catch (e) {
      if (e instanceof ApiClientFailure && e.status === 404 && NOT_FOUND.has(e.code)) unlink('This request was deleted, so Save made nothing. Use Save as to keep it again.');
      else setSaveProblem(e instanceof Error ? e.message : 'Could not save.');
    } finally {
      setSaveBusy(false);
    }
  }

  async function saveNew() {
    if (!saveCollection || !saveName.trim() || saveBusy) return;
    setSaveBusy(true);
    setSaveProblem('');
    try {
      const { request } = await createRequest(saveCollection, { name: saveName.trim(), folderId: saveFolders.some((f) => f.id === saveFolder) ? saveFolder : null, ...specOf(draft), checks: checksOf(draft.checks) });
      afterSave(request);
      setSaving(false);
      if (saveCollection !== collectionId) setCollectionId(saveCollection);
      else await refreshDetail();
      await refreshCollections();
    } catch (e) {
      setSaveProblem(e instanceof Error ? e.message : 'Could not save.');
    } finally {
      setSaveBusy(false);
    }
  }

  function openRequest(request: SavedRequest) {
    const next = draftOfSaved(request);
    setDraft(next);
    setBaseline(savedForm(next));
    clearAnswer();
    setSaving(false);
    setSaveProblem('');
    setParams({ collectionId: request.collectionId, requestId: request.id });
    // Opened from far down a long tree: bring the editor back into view.
    requestAnimationFrame(() => {
      const editor = document.querySelector<HTMLElement>('section[aria-label="Request"]');
      const box = editor?.getBoundingClientRect();
      if (box && (box.top < 0 || box.top > window.innerHeight - 80)) window.scrollBy({ top: box.top - 16 });
    });
  }

  const runBusy = runStarting || (Boolean(runJobId) && runStatus === 'running');
  const onRunStatus = useCallback((status: string) => setRunStatus(status), []);

  const startRun = () => {
    if (!collectionId || runBusy) return;
    const name = collections.find((c) => c.id === collectionId)?.name ?? 'collection';
    setRunStarting(true);
    setPageError('');
    // A run sends many requests, so every secret of the environment that is switched on goes with it.
    // Redirects are not followed in a run: the editor's checkbox belongs to the open request, not to the collection.
    startCollectionRun(collectionId, { environmentId: environmentId || null, secrets: secretsFor(environment, secrets, null) })
      .then((r) => {
        setRunJobId(r.job.id);
        setRunCollectionName(name);
        setRunStatus('running');
        setRunsOpen(false);
      })
      .catch((e) => setPageError(e instanceof Error ? e.message : 'The run did not start.'))
      .finally(() => setRunStarting(false));
  };

  const projectName = projects.find((p) => p.id === projectId)?.name;
  const projectMissing = Boolean(projectId) && projectsLoaded && !projects.some((p) => p.id === projectId);
  const saveFolders = folderPaths((saveCollection === detail?.collection.id ? detail?.folders : saveDetail?.collection.id === saveCollection ? saveDetail?.folders : undefined) ?? []);
  const draftFolders = folderPaths(context?.folders ?? []);
  const selectedName = collections.find((c) => c.id === collectionId)?.name ?? 'collection';

  return (
    <div className="page-shell stack-gap">
      <header className="page-head">
        <div>
          <div className="kicker">Overview · requests</div>
          <h1 className="h1">API client</h1>
          <p className="muted" style={{ margin: 0 }}>
            Build a request, send it to this computer or to a host you own, read the whole answer, keep it{projectName ? ` in ${projectName}` : ''}. Every send is recorded as your own test traffic, so Live sees it and nothing gets scored by it.
          </p>
        </div>
        <div className="filter-field" style={{ flexWrap: 'wrap' }}>
          <label className="filter-field">
            <span>Project</span>
            <select value={projectMissing ? '' : projectId} onChange={(e) => setProject(e.target.value)} data-testid="apic-project">
              <option value="">Choose a project</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
        </div>
      </header>

      {pageError && <div className="error apic-wrap">{pageError}</div>}

      {(!projectId || projectMissing) && (
        <div className="panel">
          <div className="empty" data-testid={projectMissing ? 'apic-project-missing' : undefined}>
            <strong>{projectMissing ? 'That project is not in this workspace' : 'Choose a project'}</strong>
            <span>{projectMissing ? 'The address names a project this workspace does not have, or one that was deleted. Pick one of yours above.' : 'Collections, environments and history belong to a project. Pick one above to start.'}</span>
          </div>
        </div>
      )}

      {projectId && !projectMissing && (
        <div className="apic-frame">
          <div className="apic-layout">
            <aside className="panel panel-tight apic-side">
              <CollectionTree
                collections={collections}
                selectedId={collectionId}
                detail={detail}
                activeRequestId={draft.savedRequestId}
                canWrite={canWrite}
                onSelect={selectCollection}
                onCreate={async (name) => {
                  const { collection } = await createCollection({ projectId, name });
                  await refreshCollections();
                  selectCollection(collection.id);
                }}
                onRename={async (id, name) => {
                  await updateCollection(id, { name });
                  await refreshCollections();
                  await refreshDetail();
                }}
                onDelete={async (id) => {
                  await deleteCollection(id);
                  if (draft.collectionId === id) {
                    setDraft((d) => ({ ...d, savedRequestId: null, collectionId: null, folderId: null }));
                    setParams({ requestId: null });
                  }
                  selectCollection('');
                  await refreshCollections();
                }}
                onNewFolder={async (parentId, name) => {
                  if (!collectionId) return;
                  await createFolder(collectionId, { name, parentId });
                  await refreshDetail();
                  await refreshCollections();
                }}
                onRenameFolder={async (id, name) => {
                  await updateFolder(id, { name });
                  await refreshDetail();
                }}
                onDeleteFolder={async (id) => {
                  await deleteFolder(id);
                  await refreshDetail();
                  await refreshCollections();
                }}
                onOpenRequest={openRequest}
                onDeleteRequest={async (id) => {
                  await deleteRequest(id);
                  if (draft.savedRequestId === id) {
                    setDraft((d) => ({ ...d, savedRequestId: null }));
                    setParams({ requestId: null });
                  }
                  await refreshDetail();
                  await refreshCollections();
                }}
                onImport={() => setImportOpen(true)}
                onExport={() => {
                  if (collectionId) void downloadAuthed(exportPath(collectionId), `${safeFileName(selectedName)}.postman_collection.json`).catch((e) => setPageError(e instanceof Error ? e.message : 'Export failed.'));
                }}
                onHistory={() => {
                  setHistoryRunId(null);
                  setHistoryOpen(true);
                }}
                onRun={canSend ? startRun : undefined}
                runBusy={runBusy}
                onShowRuns={() => setRunsOpen((v) => !v)}
                onNewRequest={() => {
                  const fresh = { ...emptyDraft(), collectionId: collectionId || null };
                  setDraft(fresh);
                  setBaseline(savedForm(fresh));
                  clearAnswer();
                  setSaving(false);
                  setSaveProblem('');
                  setParams({ requestId: null });
                }}
              />
            </aside>

            <div className="stack-gap apic-main">
              {!canSend && capabilities.length > 0 && <div className="notice">Your role can read requests and history but not send. Ask an owner for the developer role or above.</div>}
              {runsOpen && collectionId && (
                <RecentRuns
                  collectionId={collectionId}
                  collectionName={selectedName}
                  onClose={() => setRunsOpen(false)}
                  onOpen={(id) => {
                    setRunJobId(id);
                    setRunCollectionName(selectedName);
                    setRunStatus('');
                    setRunsOpen(false);
                  }}
                />
              )}
              {runJobId && (
                <CollectionRunPanel
                  jobId={runJobId}
                  collectionName={runCollectionName || 'collection'}
                  onStatus={onRunStatus}
                  onOpenRun={(id) => {
                    setHistoryRunId(id);
                    setHistoryOpen(true);
                  }}
                  onClose={() => {
                    setRunJobId('');
                    setRunStatus('');
                    void refreshCollections();
                  }}
                />
              )}
              <RequestEditor
                draft={draft}
                onChange={setDraft}
                onSend={() => void doSend()}
                onSave={startSave}
                sending={sending}
                variables={variables}
                unresolved={unresolved}
                canSave={canWrite && !saveBusy}
                canSend={canSend}
                inheritedAuth={describeInherited(sendDraft, context)}
                folders={draftFolders}
                dirty={dirty}
              />
              {saving && (
                <section className="panel stack-gap" aria-label="Save request" data-testid="apic-save-form" style={{ gap: 'var(--space-3)' }}>
                  <div className="metric-label">Save in a collection</div>
                  <div className="apic-fields">
                    <label className="field">
                      <span className="muted">Name</span>
                      <input className="input" value={saveName} onChange={(e) => setSaveName(e.target.value)} data-testid="apic-save-name" autoFocus />
                    </label>
                    <label className="field">
                      <span className="muted">Collection</span>
                      <select className="select" value={saveCollection} onChange={(e) => (setSaveCollection(e.target.value), setSaveFolder(''))} data-testid="apic-save-collection">
                        <option value="">Choose</option>
                        {collections.map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.name}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label className="field">
                      <span className="muted">Folder</span>
                      <select className="select" value={saveFolder} onChange={(e) => setSaveFolder(e.target.value)} disabled={!saveFolders.length} data-testid="apic-save-folder">
                        <option value="">Top level</option>
                        {saveFolders.map((f) => (
                          <option key={f.id} value={f.id}>
                            {f.path}
                          </option>
                        ))}
                      </select>
                    </label>
                  </div>
                  {!collections.length && <div className="notice">No collection yet: create one on the left first.</div>}
                  {saveProblem && <div className="error apic-wrap">{saveProblem}</div>}
                  <div className="apic-toolbar">
                    <button type="button" className="btn btn-primary" onClick={() => void saveNew()} disabled={saveBusy || !saveCollection || !saveName.trim()} data-testid="apic-save-confirm">
                      {saveBusy ? 'Saving…' : 'Save'}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => {
                        setSaving(false);
                        setSaveProblem('');
                      }}
                    >
                      Cancel
                    </button>
                  </div>
                </section>
              )}
              {!saving && saveProblem && (
                <div className="error apic-wrap" data-testid="apic-save-problem">
                  {saveProblem}
                </div>
              )}
              {historyNotice && (
                <div className="notice apic-wrap" data-testid="apic-history-notice">
                  {historyNotice}
                </div>
              )}
              <ResponsePane response={response} run={run} checks={checks} refusal={refusal} error={sendError} sending={sending} />
            </div>

            <div className="stack-gap apic-right">
              <EnvironmentPicker
                environments={environments}
                environmentId={environmentId}
                secrets={secrets}
                canWrite={canWrite}
                onSelect={setEnvironmentId}
                onSecrets={(next) => {
                  setSecrets(next);
                  saveSecrets(environmentId, next);
                }}
                onForget={() => {
                  forgetSecrets(environmentId);
                  setSecrets({});
                }}
                onCreate={async (name) => {
                  const { environment: created } = await createEnvironment({ projectId, name, variables: [] });
                  await refreshEnvironments();
                  setEnvironmentId(created.id);
                }}
                onSave={async (id, rows: EnvironmentVariable[]) => {
                  await updateEnvironment(id, { variables: rows });
                  // A value typed for a variable that is no longer secret, renamed or removed is forgotten.
                  if (id === environmentId) {
                    const names = new Set(rows.filter((v) => v.secret).map((v) => v.key));
                    const kept = Object.fromEntries(Object.entries(secrets).filter(([key]) => names.has(key)));
                    setSecrets(kept);
                    saveSecrets(id, kept);
                  }
                  await refreshEnvironments();
                }}
                onDelete={async (id) => {
                  await deleteEnvironment(id);
                  forgetSecrets(id);
                  setEnvironmentId('');
                  await refreshEnvironments();
                }}
                onExport={(env) => {
                  void downloadAuthed(environmentExportPath(env.id), `${safeFileName(env.name)}.postman_environment.json`).catch((e) => setPageError(e instanceof Error ? e.message : 'Export failed.'));
                }}
              />
              <AppRunPanel
                projectId={projectId}
                canRun={canSend}
                onUseAsTarget={() => setDraft({ ...draft, url: draft.url && !/^https?:\/\//.test(draft.url) ? draft.url : '{{appUrl}}/' })}
                onChange={() => {
                  loadTargets()
                    .then(setTargets)
                    .catch(() => undefined);
                }}
              />
              <TargetsPanel
                targets={targets}
                onAuthorize={async (host, note) => {
                  await authorizeHost({ host, note, confirmOwnership: true });
                  setTargets(await loadTargets());
                }}
                onRevoke={async (id) => {
                  await revokeHost(id);
                  setTargets(await loadTargets());
                }}
              />
            </div>
          </div>
        </div>
      )}

      {historyOpen && projectId && (
        <HistoryDrawer
          projectId={projectId}
          initialRunId={historyRunId}
          onClose={() => setHistoryOpen(false)}
          onLoad={(record: RunRecord) => {
            const next = draftOfRun(record);
            setDraft(next);
            setBaseline(savedForm(next));
            setHistoryOpen(false);
            clearAnswer();
            setSaving(false);
            setSaveProblem('');
            setParams({ requestId: null });
            // The tree follows the collection the send was made from, so the variables shown are the ones it uses.
            if (record.collectionId && record.collectionId !== collectionId && collections.some((c) => c.id === record.collectionId)) selectCollection(record.collectionId);
          }}
        />
      )}
      {importOpen && projectId && (
        <ImportExport
          projectId={projectId}
          onClose={() => setImportOpen(false)}
          onImported={(result) => {
            const importedCollection = result.collection;
            void refreshCollections().then(() => {
              if (importedCollection) selectCollection(importedCollection.id);
            });
            void refreshEnvironments().then(() => {
              if (result.environment) setEnvironmentId(result.environment.id);
            });
          }}
        />
      )}
    </div>
  );
}

export default function ApiClientPage() {
  return (
    <Suspense fallback={<div className="skeleton" style={{ height: 120 }} />}>
      <ApiClientInner />
    </Suspense>
  );
}
