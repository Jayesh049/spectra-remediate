'use client';

import { useEffect, useState } from 'react';
import { formatBytes, formatMs, getRun, listHistory, statusClass, type RunRecord, type RunSummary } from '@/lib/apiClientApi';
import { shortWhen, when } from '@/lib/security';
import { outcomeHeading } from './ResponsePane';
import { useDialog } from './useDialog';

const PAGE = 50;

type Props = {
  projectId: string;
  /** Open straight at this send, as a collection run's item does. */
  initialRunId?: string | null;
  onClose: () => void;
  onLoad: (run: RunRecord) => void;
};

/** Every send for the project, newest first, and one of them in full with its masked bodies. */
export function HistoryDrawer({ projectId, initialRunId, onClose, onLoad }: Props) {
  const [runs, setRuns] = useState<RunSummary[] | null>(null);
  const [run, setRun] = useState<RunRecord | null>(null);
  const [problem, setProblem] = useState('');
  const ref = useDialog<HTMLElement>(onClose);

  const [older, setOlder] = useState(false);
  const [loadingOlder, setLoadingOlder] = useState(false);

  useEffect(() => {
    listHistory(projectId, { limit: PAGE })
      .then((r) => {
        setRuns(r.runs);
        setOlder(r.runs.length === PAGE);
      })
      .catch((e) => setProblem(e instanceof Error ? e.message : 'Could not load history.'));
  }, [projectId]);

  // The next page holds the sends made before the oldest one shown.
  const showOlder = () => {
    const last = runs?.[runs.length - 1];
    if (!last || loadingOlder) return;
    setLoadingOlder(true);
    listHistory(projectId, { limit: PAGE, before: last.createdAt })
      .then((r) => {
        setRuns((current) => [...(current ?? []), ...r.runs.filter((x) => !(current ?? []).some((c) => c.id === x.id))]);
        setOlder(r.runs.length === PAGE);
      })
      .catch((e) => setProblem(e instanceof Error ? e.message : 'Could not load older sends.'))
      .finally(() => setLoadingOlder(false));
  };

  const open = (id: string) => {
    getRun(id)
      .then((r) => setRun(r.run))
      .catch((e) => setProblem(e instanceof Error ? e.message : 'Could not load that send.'));
  };

  useEffect(() => {
    if (initialRunId) open(initialRunId);
  }, [initialRunId]);

  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <aside className="drawer apic-drawer" role="dialog" aria-modal="true" aria-labelledby="apic-history-title" data-testid="apic-history" ref={ref} tabIndex={-1}>
        <div className="drawer-head">
          <div>
            <div className="kicker">API client</div>
            <h2 className="h2" style={{ margin: 0 }} id="apic-history-title">
              History
            </h2>
            <p className="muted" style={{ margin: '4px 0 0', fontSize: 12 }}>Every send, with its full request and answer. Credential headers and secret values are masked.</p>
          </div>
          <button type="button" className="ghost-btn" onClick={onClose} aria-label="Close">
            ×
          </button>
        </div>
        <div className="drawer-body">
          {problem && <div className="error apic-wrap">{problem}</div>}
          {run ? (
            <div className="stack-gap" style={{ gap: 'var(--space-3)', minWidth: 0 }}>
              <div className="apic-toolbar">
                <button type="button" className="ghost-btn" onClick={() => setRun(null)}>
                  ← all sends
                </button>
                <button type="button" className="btn btn-small btn-primary" onClick={() => onLoad(run)} data-testid="apic-history-load" title="Opens a copy as a new request; the saved request it came from is not changed">
                  Load into editor
                </button>
              </div>
              <div className="mono apic-wrap" style={{ fontSize: 12.5 }}>
                <span className={`apic-method apic-method-${run.method}`}>{run.method}</span> {run.url}
              </div>
              <div className="apic-meta">
                {run.statusCode !== null ? <span className={`pill apic-status ${statusClass(run.statusCode)}`}>{run.statusCode}</span> : <span className="pill">{outcomeHeading(run.outcome)}</span>}
                {run.durationMs !== null && <span>{formatMs(run.durationMs)}</span>}
                <span>{formatBytes(run.responseBytes)}</span>
                <span className="muted" title={when(run.createdAt)}>
                  {shortWhen(run.createdAt)}
                </span>
                {run.targetKind && <span className="chip">{run.targetKind.replace('_', ' ')}</span>}
                {run.collectionRunId && <span className="chip">from a collection run</span>}
              </div>
              {run.error && <div className="error apic-wrap">{run.error}</div>}
              {[...(run.request.notes ?? []), ...(run.response?.notes ?? [])].length > 0 && (
                <ul className="apic-notes muted" data-testid="apic-history-notes">
                  {[...(run.request.notes ?? []), ...(run.response?.notes ?? [])].map((n) => (
                    <li key={n}>{n}</li>
                  ))}
                </ul>
              )}
              <div className="metric-label">Request headers</div>
              <pre className="pre apic-pre">{run.request.headers.map((h) => `${h.key}: ${h.value}`).join('\n') || '(none)'}</pre>
              {run.request.body.kind !== 'none' && (
                <>
                  <div className="metric-label">Request body</div>
                  <pre className="pre apic-pre" style={{ maxHeight: 200 }}>
                    {run.request.body.kind === 'text' ? run.request.body.text : `${formatBytes(run.request.body.bytes)} of binary data`}
                  </pre>
                </>
              )}
              {run.response && (
                <>
                  <div className="metric-label">Response headers</div>
                  <pre className="pre apic-pre">{run.response.headers.map((h) => `${h.key}: ${h.value}`).join('\n') || '(none)'}</pre>
                  <div className="metric-label">Response body</div>
                  <pre className="pre apic-pre" style={{ maxHeight: 320 }} data-testid="apic-history-body">
                    {run.response.body.kind === 'text' ? run.response.body.text : run.response.body.kind === 'base64' ? `${formatBytes(run.response.body.bytes)} of binary data` : '(no body)'}
                  </pre>
                  {run.response.body.truncated && <div className="notice">{run.response.body.note}</div>}
                </>
              )}
              {run.checks.length > 0 && (
                <>
                  <div className="metric-label">Checks</div>
                  <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5 }}>
                    {run.checks.map((c) => (
                      <li key={c.id} className="apic-wrap">
                        <span className={`pill ${c.status === 'passed' ? 'pill-fixed' : c.status === 'failed' ? 'pill-open' : ''}`}>{c.status}</span> {c.title}: <span className="muted">{c.detail}</span>
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
          ) : runs === null ? (
            <div className="skeleton" style={{ height: 40 }} />
          ) : runs.length === 0 ? (
            <div className="empty">
              <strong>Nothing sent yet</strong>
              <span>Every send lands here, including the ones that were refused.</span>
            </div>
          ) : (
            <ul className="apic-tree" data-testid="apic-history-list">
              {runs.map((r) => (
                <li key={r.id}>
                  <button type="button" className="apic-tree-row" onClick={() => open(r.id)} data-testid="apic-history-item" title={r.url}>
                    <span className={`apic-method apic-method-${r.method}`}>{r.method}</span>
                    <span className="apic-tree-name">{r.url}</span>
                    {r.statusCode !== null ? <span className={`apic-status ${statusClass(r.statusCode)}`}>{r.statusCode}</span> : <span className="notice">{r.outcome}</span>}
                    {r.durationMs !== null && <span className="muted">{formatMs(r.durationMs)}</span>}
                    <span className="muted" title={when(r.createdAt)}>
                      {shortWhen(r.createdAt)}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
          {!run && runs && runs.length > 0 && older && (
            <div>
              <button type="button" className="btn btn-small" onClick={showOlder} disabled={loadingOlder} data-testid="apic-history-older">
                {loadingOlder ? 'Loading…' : 'Show older sends'}
              </button>
            </div>
          )}
        </div>
      </aside>
    </>
  );
}
