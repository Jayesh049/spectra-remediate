'use client';

import { useCallback, useEffect, useState } from 'react';
import { api } from '@/lib/api';

export type FixPullRequestView = {
  id: string;
  projectId: string;
  sessionId: string;
  deliveryId: string;
  repoFullName: string;
  number: number;
  url: string;
  branch: string;
  state: 'open' | 'merged' | 'closed';
  openedAt: string;
  mergedAt: string | null;
  closedAt: string | null;
};

type Metrics = {
  opened: number;
  open: number;
  merged: number;
  closedUnmerged: number;
  mergeRate: number | null;
  medianHoursToMerge: number | null;
  medianMinutesDetectToPr?: number | null;
  uneditedMergeRate?: number | null;
  pullRequests: FixPullRequestView[];
};

const enc = encodeURIComponent;

const STATE_LABEL: Record<FixPullRequestView['state'], string> = { open: 'open, waiting for review', merged: 'merged', closed: 'closed without merging' };

/** 7.467 minutes reads "7.5 min"; under a minute, in seconds. */
function minutesLabel(minutes: number): string {
  return minutes >= 1 ? `${Math.round(minutes * 10) / 10} min` : `${Math.max(1, Math.round(minutes * 60))} s`;
}

/** Open the delivered fix set as a pull request on GitHub, then follow what happens to it there. */
export function FixPullRequestPanel({ sessionId, deliveryId, busy, onChanged }: { sessionId: string; deliveryId: string; busy: boolean; onChanged?: () => void }) {
  const [pr, setPr] = useState<FixPullRequestView | null>(null);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    let live = true;
    setPr(null);
    setError('');
    api<{ pullRequest: FixPullRequestView | null }>(`/remediation/deliveries/${enc(deliveryId)}/pull-request`)
      .then((r) => live && setPr(r.pullRequest))
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [deliveryId]);

  async function open() {
    setWorking(true);
    setError('');
    try {
      const r = await api<{ pullRequest: FixPullRequestView }>(`/remediation/sessions/${enc(sessionId)}/pull-request`, {
        method: 'POST',
        body: JSON.stringify({ deliveryId }),
      });
      setPr(r.pullRequest);
      onChanged?.();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setWorking(false);
    }
  }

  async function refresh() {
    if (!pr) return;
    setWorking(true);
    setError('');
    try {
      const r = await api<{ pullRequest: FixPullRequestView }>(`/remediation/pull-requests/${enc(pr.id)}/refresh`, { method: 'POST', body: '{}' });
      setPr(r.pullRequest);
      onChanged?.();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setWorking(false);
    }
  }

  return (
    <div className="review-banner" data-testid="fix-pr">
      <div>
        <div className="metric-label">GitHub pull request</div>
        {pr ? (
          <>
            <div className="review-banner-title">
              <a href={pr.url} target="_blank" rel="noreferrer" data-testid="fix-pr-link">
                {pr.repoFullName}#{pr.number}
              </a>{' '}
              is <span data-testid="fix-pr-state">{STATE_LABEL[pr.state]}</span>
            </div>
            <div className="muted">
              Branch {pr.branch}. SPECTRA never merges: a person reviews and merges it on GitHub.
            </div>
          </>
        ) : (
          <div className="muted">Open this fixed file set as a pull request on an aise/fix/ branch. Nothing is pushed to your default branch.</div>
        )}
        {error && (
          <div className="error" role="alert" data-testid="fix-pr-error">
            {error}
          </div>
        )}
      </div>
      <div className="session-banner-actions">
        {pr ? (
          <button type="button" className="ghost-btn" disabled={busy || working} onClick={() => void refresh()} data-testid="fix-pr-refresh">
            {working ? 'Checking...' : 'Check status on GitHub'}
          </button>
        ) : (
          <button type="button" className="btn btn-upload" disabled={busy || working} onClick={() => void open()} data-testid="fix-pr-open">
            {working ? 'Opening...' : 'Open pull request on GitHub'}
          </button>
        )}
      </div>
    </div>
  );
}

/** How many fix pull requests people merged: the measure of whether the fixes were worth opening. */
export function MergeRateCard({ projectId, version = 0 }: { projectId?: string | null; version?: number }) {
  const [m, setM] = useState<Metrics | null>(null);
  const load = useCallback(() => {
    api<Metrics>(`/remediation/metrics/pull-requests${projectId ? `?projectId=${enc(projectId)}` : ''}`)
      .then(setM)
      .catch(() => setM(null));
  }, [projectId]);
  useEffect(load, [load, version]);

  if (!m) return null;
  const rate = m.mergeRate === null ? 'n/a' : `${Math.round(m.mergeRate * 100)}%`;
  return (
    <section className="panel review-panel" aria-labelledby="merge-rate-heading" data-testid="merge-rate">
      <div className="review-section-head">
        <h2 id="merge-rate-heading" className="h2 review-kicker">
          Fix PR merge rate{projectId ? ' (this project)' : ''}
        </h2>
        <span className="muted">Merged divided by every fix pull request that was merged or closed.</span>
      </div>
      <div className="review-banner">
        <div>
          <div className="review-banner-title" data-testid="merge-rate-value">
            {rate}
          </div>
          <div className="muted">
            {m.opened} opened · {m.open} open · {m.merged} merged · {m.closedUnmerged} closed without merging
            {m.medianMinutesDetectToPr !== null && m.medianMinutesDetectToPr !== undefined ? ` · median ${minutesLabel(m.medianMinutesDetectToPr)} detect-to-PR` : ''}
            {m.medianHoursToMerge !== null ? ` · median ${m.medianHoursToMerge} h to merge` : ''}
            {m.uneditedMergeRate !== null && m.uneditedMergeRate !== undefined ? ` · ${Math.round(m.uneditedMergeRate * 100)}% merged unedited` : ''}
          </div>
        </div>
        <div className="session-banner-actions">
          <button type="button" className="ghost-btn" onClick={load}>
            Refresh
          </button>
        </div>
      </div>
      {m.pullRequests.length > 0 && (
        <ul className="delivery-files" aria-label="Fix pull requests">
          {m.pullRequests.slice(0, 10).map((p) => (
            <li key={p.id}>
              <a className="file-path" href={p.url} target="_blank" rel="noreferrer">
                {p.repoFullName}#{p.number}
              </a>
              <span className="muted">{STATE_LABEL[p.state]}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
