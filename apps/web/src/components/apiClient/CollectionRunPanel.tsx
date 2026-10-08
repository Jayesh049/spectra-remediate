'use client';

import { Fragment, useEffect, useState } from 'react';
import { formatMs, getCollectionRun, statusClass, stopCollectionRun, type CollectionRunItem, type CollectionRunView } from '@/lib/apiClientApi';

type Props = {
  jobId: string;
  /** The collection the run was started for, named when it started: the selection may change meanwhile. */
  collectionName: string;
  onClose: () => void;
  onOpenRun?: (runId: string) => void;
  /** Told whenever the run's status changes, so the page can keep Run disabled while it goes. */
  onStatus?: (status: string) => void;
};

const POLL_MS = 1000;

function pill(status: CollectionRunItem['status']): string {
  switch (status) {
    case 'passed':
      return 'pill pill-fixed';
    case 'failed':
    case 'error':
      return 'pill pill-open';
    default:
      return 'pill';
  }
}

function heading(status: string, name: string): string {
  switch (status) {
    case 'running':
      return `Running ${name}`;
    case 'stopped':
      return `Stopped run of ${name}`;
    case 'failed':
      return `Run of ${name} did not finish`;
    default:
      return `Ran ${name}`;
  }
}

/** A whole collection going out, item by item, followed once a second until it is done. */
export function CollectionRunPanel({ jobId, collectionName, onClose, onOpenRun, onStatus }: Props) {
  const [job, setJob] = useState<CollectionRunView | null>(null);
  const [problem, setProblem] = useState('');
  const [stopping, setStopping] = useState(false);

  useEffect(() => {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    setJob(null);
    setStopping(false);
    const poll = async () => {
      try {
        const { job: next } = await getCollectionRun(jobId);
        if (stopped) return;
        setJob(next);
        setProblem('');
        if (next.status === 'running') timer = setTimeout(poll, POLL_MS);
      } catch (e) {
        if (stopped) return;
        setProblem(e instanceof Error ? e.message : 'Could not follow the run.');
        timer = setTimeout(poll, POLL_MS * 3);
      }
    };
    void poll();
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
    };
  }, [jobId]);

  const items = job?.result?.items ?? job?.progress?.items ?? [];
  const totals = job?.result?.totals ?? job?.progress?.totals ?? null;
  const status = job?.result?.status ?? job?.status ?? 'running';
  const done = job?.progress?.done ?? items.filter((i) => i.status !== 'pending' && i.status !== 'running').length;

  useEffect(() => {
    onStatus?.(status);
  }, [status, onStatus]);

  const summary =
    status === 'running'
      ? stopping
        ? `Stopping after the request in flight · ${done} of ${items.length} sent`
        : `${done} of ${items.length} sent${job?.progress?.current ? ` · ${job.progress.current}` : ''}`
      : status === 'stopped'
        ? job?.result?.error ?? 'Stopped: the rest were skipped.'
        : status === 'failed'
          ? `Did not finish: ${job?.error ?? job?.result?.error ?? 'unknown reason'}`
          : `Done in ${formatMs(job?.elapsedMs ?? 0)}.`;

  return (
    <section className="panel stack-gap" aria-label="Collection run" data-testid="apic-collection-run" data-status={status} style={{ gap: 'var(--space-3)' }}>
      <div className="panel-head">
        <div style={{ minWidth: 0 }}>
          <div className="metric-label apic-wrap" data-testid="apic-collection-run-title">
            {heading(status, collectionName)}
          </div>
          <div className="muted apic-wrap" style={{ fontSize: 12 }} aria-live="polite">
            {summary}
          </div>
        </div>
        <div className="apic-toolbar">
          {status === 'running' && (
            <button
              type="button"
              className="btn btn-small"
              disabled={stopping}
              onClick={() => {
                setStopping(true);
                void stopCollectionRun(jobId)
                  .then((r) => setJob(r.job))
                  .catch((e) => {
                    setStopping(false);
                    setProblem(e instanceof Error ? e.message : 'Could not stop.');
                  });
              }}
              data-testid="apic-collection-run-stop"
            >
              {stopping ? 'Stopping…' : 'Stop'}
            </button>
          )}
          <button type="button" className="ghost-btn" onClick={onClose} aria-label="Close">
            ×
          </button>
        </div>
      </div>
      {totals && (
        <div className="apic-chips" data-testid="apic-collection-run-totals">
          <span className="chip chip-on">{totals.passed} passed</span>
          <span className="chip">{totals.failed} failed</span>
          <span className="chip">{totals.errors} errors</span>
          <span className="chip">{totals.skipped} skipped</span>
        </div>
      )}
      {problem && <div className="error apic-wrap">{problem}</div>}
      <div className="table-wrap">
        <table className="table apic-table apic-run-table">
          <thead>
            <tr>
              <th>Request</th>
              <th>Result</th>
              <th>Answer</th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => {
              const failed = item.checks.filter((c) => c.status === 'failed');
              const more = Boolean(item.error || failed.length);
              return (
                <Fragment key={item.savedRequestId}>
                  <tr data-item-status={item.status} className={more ? 'apic-run-has-detail' : undefined}>
                    <td className="apic-wrap">
                      <span className={`apic-method apic-method-${item.method}`}>{item.method}</span> {item.path ? <span className="muted">{item.path} / </span> : null}
                      {item.runId && onOpenRun ? (
                        <button type="button" className="apic-link" onClick={() => onOpenRun(item.runId!)} title="Open this send in History" data-testid="apic-collection-run-open">
                          {item.name}
                        </button>
                      ) : (
                        item.name
                      )}
                    </td>
                    <td>
                      <span className={pill(item.status)}>{item.status}</span>
                      {item.checks.length > 0 && (
                        <div className="muted" style={{ fontSize: 12 }}>
                          {item.checks.filter((c) => c.status === 'passed').length}/{item.checks.length} checks passed
                        </div>
                      )}
                    </td>
                    <td className="mono">
                      {item.statusCode !== null ? <span className={statusClass(item.statusCode)}>{item.statusCode}</span> : ''}
                      {item.durationMs !== null ? <span className="muted"> {formatMs(item.durationMs)}</span> : ''}
                    </td>
                  </tr>
                  {more && (
                    <tr className="apic-run-detail" data-item-detail={item.savedRequestId}>
                      <td colSpan={3} className="muted apic-wrap">
                        {item.error && <div>{item.error}</div>}
                        {failed.map((c) => (
                          <div key={c.id}>
                            {c.title}: {c.detail}
                          </div>
                        ))}
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
