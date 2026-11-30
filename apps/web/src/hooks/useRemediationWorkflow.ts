'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import type { StepKey } from '@/components/remediation/StepIndicator';
import { getToken } from '@/lib/api';
import { downloadAuthed } from '@/lib/download';
import { recall, remember, rememberView } from '@/lib/resume';
import { uploadLabel } from '@/lib/uploads';
import {
  remediationApi,
  remediationDownloads,
  type AnalysisProgress,
  type AnalyzeInput,
  type ChangeSet,
  type DeliveryResult,
  type ProjectOption,
  type RegenerateResult,
  type SessionView,
} from '@/lib/remediationApi';

export const BUSY = {
  load: 'Loading the session…',
  analyze: 'Analyzing code…',
  generate: 'Generating fixes…',
  deliver: 'Creating the fixed file set…',
  download: 'Preparing the download…',
} as const;

const safeFileName = (value: string) => value.replace(/[^\w.-]+/g, '_');

/** How often the console asks how far an analysis has got. The answer comes from API memory, not the database. */
const PROGRESS_POLL_MS = 1000;

export type UploadProgress = { sent: number; total: number };

/** A fresh id for one analysis, so its progress can be read while the request runs. */
function newProgressId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
}

/**
 * Ask for an analysis's progress every second until stopped. A failed ask is ignored: before the
 * API has started the analysis, or when another API instance answers, the page keeps the plain
 * "Analyzing…" line it always had.
 */
function followProgress(progressId: string, onUpdate: (progress: AnalysisProgress) => void): () => void {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const tick = async () => {
    try {
      const progress = await remediationApi.getProgress(progressId);
      if (!stopped) onUpdate(progress);
    } catch {
      // not known yet: try again on the next tick
    }
    if (!stopped) timer = setTimeout(tick, PROGRESS_POLL_MS);
  };
  timer = setTimeout(tick, PROGRESS_POLL_MS);
  return () => {
    stopped = true;
    clearTimeout(timer);
  };
}

/**
 * Keeps the session in the URL so a refresh returns to the same place, and remembers it so opening
 * Remediate from the sidebar after visiting another page does too.
 */
function rememberSession(sessionId: string | null) {
  window.history.replaceState(null, '', sessionId ? `/remediate?session=${encodeURIComponent(sessionId)}` : '/remediate');
  remember(LAST_SESSION, sessionId);
  if (!sessionId) rememberView(REVIEW_VIEW, null);
}

const LAST_SESSION = 'remediate.session';
export const REVIEW_VIEW = 'remediate.view';

/**
 * Application hook for the six-stage remediation workflow: state and HTTP.
 * The page stays presentational, the same split as useProjectUploadReview.
 */
export function useRemediationWorkflow() {
  const router = useRouter();
  const [projects, setProjects] = useState<ProjectOption[]>([]);
  const [session, setSession] = useState<SessionView | null>(null);
  const [changeSet, setChangeSet] = useState<ChangeSet | null>(null);
  const [lastDelivery, setLastDelivery] = useState<DeliveryResult | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [regenerating, setRegenerating] = useState<string | null>(null);
  const [regenResults, setRegenResults] = useState<Record<string, RegenerateResult>>({});
  const [error, setError] = useState('');
  // While an analysis runs: how much of the upload has gone, and which server step is running.
  const [upload, setUpload] = useState<UploadProgress | null>(null);
  const [analysisProgress, setAnalysisProgress] = useState<AnalysisProgress | null>(null);
  // The finished analysis's step times, for the one-line summary above the review.
  const [lastAnalysis, setLastAnalysis] = useState<AnalysisProgress | null>(null);

  const run = useCallback(async (label: string, task: () => Promise<void>) => {
    setBusy(label);
    setError('');
    try {
      await task();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  }, []);

  const refreshProjects = useCallback(() => {
    remediationApi.listProjects().then(setProjects).catch(() => setProjects([]));
  }, []);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    refreshProjects();
    const fromUrl = new URLSearchParams(window.location.search).get('session');
    const sessionId = fromUrl || recall(LAST_SESSION);
    if (!sessionId) return;
    void run(BUSY.load, async () => {
      let loaded: SessionView;
      try {
        loaded = await remediationApi.getSession(sessionId);
      } catch (err) {
        // A remembered session that is gone (deleted, or freed) is forgotten quietly; one in the URL says why.
        if (!fromUrl) {
          rememberSession(null);
          return;
        }
        throw err;
      }
      setSession(loaded);
      rememberSession(loaded.id);
      if (loaded.stage === 'proposed' || loaded.stage === 'delivered') {
        setChangeSet(await remediationApi.getChanges(loaded.id));
      }
    });
  }, [router, run, refreshProjects]);

  const analyze = useCallback(
    (input: AnalyzeInput) =>
      run(input.kind === 'project' ? BUSY.analyze : 'Uploading…', async () => {
        const progressId = newProgressId();
        setUpload(null);
        setAnalysisProgress(null);
        setLastAnalysis(null);
        const stop = followProgress(progressId, setAnalysisProgress);
        try {
          // An upload can be gigabytes: the busy line says how far it has got, then the progress
          // panel shows which analysis step is running.
          const created = await remediationApi.analyze(
            input,
            (sent, total) => {
              setBusy(uploadLabel(sent, total));
              setUpload({ sent, total });
            },
            progressId
          );
          stop();
          setLastAnalysis(await remediationApi.getProgress(progressId).catch(() => null));
          setSession(created);
          setChangeSet(null);
          setLastDelivery(null);
          setRegenResults({});
          rememberSession(created.id);
          refreshProjects();
        } finally {
          stop();
          setUpload(null);
          setAnalysisProgress(null);
        }
      }),
    [run, refreshProjects]
  );

  /** Read the session again, after something outside this page changed it (a proven fix from the search). */
  const reload = useCallback(() => {
    if (!session) return;
    const { id } = session;
    void (async () => {
      try {
        const loaded = await remediationApi.getSession(id);
        setSession(loaded);
        if (loaded.stage === 'proposed' || loaded.stage === 'delivered') setChangeSet(await remediationApi.getChanges(id));
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    })();
  }, [session]);

  /** Approval and generation are separate server steps; this runs them in order after the user's explicit click. */
  const approveAndGenerate = useCallback(() => {
    if (!session) return;
    const { id, stage } = session;
    void run(BUSY.generate, async () => {
      if (stage === 'analyzed') setSession(await remediationApi.approve(id));
      const generated = await remediationApi.generateFixes(id);
      setSession(generated.session);
      setChangeSet(generated.changeSet);
    });
  }, [session, run]);

  const regenerate = useCallback(
    async (findingId: string, feedback: string) => {
      if (!session) return;
      setRegenerating(findingId);
      setError('');
      try {
        const r = await remediationApi.regenerate(session.id, findingId, feedback);
        setSession(r.session);
        setChangeSet(r.changeSet);
        setRegenResults((prev) => ({ ...prev, [findingId]: r.result }));
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setRegenerating(null);
      }
    },
    [session]
  );

  const deliver = useCallback(() => {
    if (!session) return;
    const { id } = session;
    void run(BUSY.deliver, async () => {
      const r = await remediationApi.deliver(id);
      setSession(r.session);
      setLastDelivery(r.delivery);
    });
  }, [session, run]);

  const download = useCallback(
    (path: string, filename: string) => void run(BUSY.download, () => downloadAuthed(path, filename)),
    [run]
  );

  const downloadArchive = useCallback(
    (deliveryId: string) =>
      download(remediationDownloads.archive(deliveryId), `${safeFileName(session?.projectName ?? 'project')}-fixed-files.zip`),
    [download, session]
  );
  const downloadChangelog = useCallback(
    (deliveryId: string) => download(remediationDownloads.changelog(deliveryId), 'CHANGELOG.md'),
    [download]
  );
  const downloadFile = useCallback(
    (deliveryId: string, path: string) =>
      download(remediationDownloads.file(deliveryId, path), path.split('/').pop() || 'fixed-file'),
    [download]
  );

  const reset = useCallback(() => {
    setSession(null);
    setChangeSet(null);
    setLastDelivery(null);
    setLastAnalysis(null);
    setRegenResults({});
    setError('');
    rememberSession(null);
    refreshProjects();
  }, [refreshProjects]);

  const steps = useMemo(() => {
    const done = new Set<StepKey>();
    const reachable = new Set<StepKey>(['analyze']);
    let current: StepKey | null = 'analyze';

    if (session) {
      done.add('analyze');
      reachable.add('review');
      current = 'review';
      if (session.stage !== 'analyzed') {
        done.add('review');
        reachable.add('generate');
        current = 'generate';
      }
      if (session.stage === 'proposed' || session.stage === 'delivered') {
        done.add('generate');
        reachable.add('changes').add('deliver').add('regenerate');
        current = 'changes';
      }
      if (session.stage === 'delivered') {
        done.add('changes').add('deliver');
        current = null;
      }
      if (session.counts.regenerated > 0) done.add('regenerate');
    }

    if (busy === BUSY.analyze) current = 'analyze';
    if (busy === BUSY.generate) current = 'generate';
    if (busy === BUSY.deliver) current = 'deliver';
    if (regenerating) current = 'regenerate';
    return { current, done, reachable };
  }, [session, busy, regenerating]);

  return {
    projects,
    refreshProjects,
    session,
    changeSet,
    lastDelivery,
    busy,
    error,
    regenerating,
    regenResults,
    steps,
    upload,
    analysisProgress,
    lastAnalysis,
    analyze,
    reload,
    approveAndGenerate,
    regenerate,
    deliver,
    downloadArchive,
    downloadFile,
    downloadChangelog,
    reset,
  };
}
