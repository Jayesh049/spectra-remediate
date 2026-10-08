'use client';

import { useCallback, useEffect, useState } from 'react';
import { ApiClientFailure, formatBytes, getAppRun, listAppRuns, planAppRun, startAppRun, stopAppRun, type AppRunPlan, type AppRunSession, type ImagePlan } from '@/lib/apiClientApi';

type Props = {
  projectId: string;
  canRun: boolean;
  /** Put the running copy's address into the editor as {{appUrl}}. */
  onUseAsTarget: (url: string) => void;
  /** Told when a copy starts or stops, so the targets list can be refreshed. */
  onChange?: () => void;
};

const POLL_MS = 1500;

function remaining(ms: number): string {
  const minutes = Math.floor(ms / 60_000);
  if (minutes >= 60) return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
  if (minutes >= 1) return `${minutes} min`;
  return `${Math.max(0, Math.floor(ms / 1000))} s`;
}

/** Start a copy of the upload, open it in the browser through SPECTRA's proxy, and stop it. */
export function AppRunPanel({ projectId, canRun, onUseAsTarget, onChange }: Props) {
  const [plan, setPlan] = useState<AppRunPlan | null>(null);
  const [session, setSession] = useState<AppRunSession | null>(null);
  const [approval, setApproval] = useState<ImagePlan[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');

  const load = useCallback(() => {
    planAppRun(projectId)
      .then((r) => setPlan(r.plan))
      .catch((e) => setProblem(e instanceof Error ? e.message : 'Could not read the run plan.'));
    listAppRuns(projectId)
      .then((r) => setSession(r.sessions.find((s) => s.status === 'starting' || s.status === 'running' || s.status === 'stopping') ?? r.sessions[0] ?? null))
      .catch(() => setSession(null));
  }, [projectId]);

  useEffect(() => {
    setPlan(null);
    setSession(null);
    setApproval(null);
    setProblem('');
    load();
  }, [load]);

  // While a copy is starting or running, follow it.
  useEffect(() => {
    if (!session || !(session.status === 'starting' || session.status === 'running' || session.status === 'stopping')) return;
    const timer = setTimeout(() => {
      getAppRun(session.id)
        .then((r) => {
          setSession(r.session);
          if (r.session.status !== session.status) onChange?.();
        })
        .catch(() => undefined);
    }, POLL_MS);
    return () => clearTimeout(timer);
  }, [session, onChange]);

  const start = (pullApproved: boolean) => {
    setBusy(true);
    setProblem('');
    startAppRun({ projectId, pullApproved })
      .then((r) => {
        setSession(r.session);
        setApproval(null);
        onChange?.();
      })
      .catch((e) => {
        if (e instanceof ApiClientFailure && e.code === 'IMAGE_APPROVAL_REQUIRED') setApproval((e.details.images as ImagePlan[] | undefined) ?? plan?.images ?? []);
        else setProblem(e instanceof Error ? e.message : 'The copy did not start.');
      })
      .finally(() => setBusy(false));
  };

  const stop = () => {
    if (!session) return;
    setBusy(true);
    stopAppRun(session.id)
      .then((r) => {
        setSession(r.session);
        onChange?.();
      })
      .catch((e) => setProblem(e instanceof Error ? e.message : 'The copy did not stop.'))
      .finally(() => setBusy(false));
  };

  const active = session && (session.status === 'starting' || session.status === 'running' || session.status === 'stopping');
  const status = active ? session!.status : plan?.cannotRun.length ? 'cannot' : session?.status === 'failed' ? 'failed' : 'idle';

  return (
    <section className="panel stack-gap" aria-labelledby="apic-app-run-title" data-testid="apic-app-run" data-status={status} style={{ gap: 'var(--space-3)' }}>
      <div className="panel-head">
        <div className="metric-label" id="apic-app-run-title">
          Run the upload
        </div>
        {plan?.stack && <span className="chip">{plan.runner === 'iis-express' ? 'IIS Express' : plan.stack}</span>}
      </div>
      {!plan && !problem && <div className="skeleton" style={{ height: 24 }} />}
      {problem && <div className="error">{problem}</div>}

      {plan && plan.cannotRun.length > 0 && !active && (
        <div className="stack-gap" style={{ gap: 6 }} data-testid="apic-app-run-cannot">
          <div className="notice">This upload cannot be started here.</div>
          <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5 }} className="muted">
            {plan.cannotRun.map((r) => (
              <li key={r}>{r}</li>
            ))}
          </ul>
        </div>
      )}

      {plan && !plan.cannotRun.length && !active && (
        <>
          {plan.notes.length > 0 && (
            <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5 }} className="muted">
              {plan.notes.slice(0, 4).map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          )}
          {plan.needsHostRunOptIn && <div className="notice">An owner or admin must allow running this Windows application on this computer first (Host run, under the project).</div>}
          {(approval ?? plan.images).length > 0 && (
            <table className="table apic-table" data-testid="apic-app-run-images">
              <tbody>
                {(approval ?? plan.images).map((i) => (
                  <tr key={i.image}>
                    {/* One cell per image: the name wraps across the panel instead of a narrow column. */}
                    <td className="mono apic-wrap">
                      {i.image}
                      <div className="muted" style={{ fontSize: 12, fontFamily: 'var(--font-body)' }}>
                        {i.role === 'app' ? 'the app' : 'a service it needs'} · {i.present === true ? 'on this computer' : i.present === false ? `download about ${i.approxBytes ? formatBytes(i.approxBytes) : 'unknown size'}` : 'not known whether it is here'}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {session?.status === 'failed' && (
            <div className="error" data-testid="apic-app-run-problem">
              <strong>Could not start.</strong> {session.problem}
            </div>
          )}
          {canRun && !plan.needsHostRunOptIn && (
            <div className="apic-toolbar">
              {approval || plan.needsApproval ? (
                <button type="button" className="btn btn-primary" disabled={busy} onClick={() => start(true)} data-testid="apic-app-run-start">
                  Approve download and start
                </button>
              ) : (
                <button type="button" className="btn btn-primary" disabled={busy} onClick={() => start(false)} data-testid="apic-app-run-start">
                  Start
                </button>
              )}
              <span className="muted" style={{ fontSize: 12 }}>Stops after {plan.limits.idleMinutes} min without use.</span>
            </div>
          )}
          {!canRun && <p className="muted" style={{ margin: 0, fontSize: 12 }}>Your role cannot start a copy.</p>}
        </>
      )}

      {session && active && (
        <div className="stack-gap" style={{ gap: 'var(--space-2)' }}>
          {session.status === 'starting' && (
            <>
              <div className="notice">Starting…</div>
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5 }} className="muted" data-testid="apic-app-run-steps">
                {(session.notes.steps ?? []).slice(-4).map((s, i) => (
                  <li key={`${i}-${s}`}>{s}</li>
                ))}
              </ul>
            </>
          )}
          {session.status === 'running' && session.proxyUrl && (
            <>
              <div className="apic-meta">
                <a className="mono" href={session.proxyUrl} target="_blank" rel="noreferrer noopener" data-testid="apic-app-run-url">
                  {session.proxyUrl}
                </a>
                {session.idleRemainingMs !== undefined && <span className="muted">idle stop in {remaining(session.idleRemainingMs)}</span>}
              </div>
              <div className="apic-toolbar">
                <a className="btn btn-small btn-primary" href={session.proxyUrl} target="_blank" rel="noreferrer noopener">
                  Open in browser
                </a>
                <button type="button" className="btn btn-small" onClick={() => onUseAsTarget(session.proxyUrl!)} data-testid="apic-app-run-target">
                  Use as target
                </button>
              </div>
              <p className="muted" style={{ margin: 0, fontSize: 12 }}>
                Opened through SPECTRA's proxy: every click is recorded as your own test traffic, so Live shows it and nothing gets scored by it. The copy has an empty database and no outside services.
              </p>
            </>
          )}
          {session.status === 'stopping' && <div className="notice">Stopping…</div>}
          {canRun && session.status !== 'stopping' && (
            <div>
              <button type="button" className="btn btn-small btn-danger" disabled={busy} onClick={stop} data-testid="apic-app-run-stop">
                Stop
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
