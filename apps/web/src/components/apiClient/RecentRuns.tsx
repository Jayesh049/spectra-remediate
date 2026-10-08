'use client';

import { useEffect, useState } from 'react';
import { listCollectionRuns, type CollectionRunResult } from '@/lib/apiClientApi';
import { shortWhen, when } from '@/lib/security';

type Props = {
  collectionId: string;
  collectionName: string;
  onOpen: (runId: string) => void;
  onClose: () => void;
};

/** Earlier runs of a collection, newest first (8 October 2026): any of them reopens in the run panel. */
export function RecentRuns({ collectionId, collectionName, onOpen, onClose }: Props) {
  const [runs, setRuns] = useState<CollectionRunResult[] | null>(null);
  const [problem, setProblem] = useState('');

  useEffect(() => {
    setRuns(null);
    setProblem('');
    listCollectionRuns(collectionId)
      .then((r) => setRuns(r.runs))
      .catch((e) => setProblem(e instanceof Error ? e.message : 'Could not load the runs.'));
  }, [collectionId]);

  return (
    <section className="panel stack-gap" aria-label={`Runs of ${collectionName}`} data-testid="apic-recent-runs" style={{ gap: 'var(--space-3)' }}>
      <div className="panel-head">
        <div className="metric-label apic-wrap">Runs of {collectionName}</div>
        <button type="button" className="ghost-btn" onClick={onClose} aria-label="Close the list of runs">
          ×
        </button>
      </div>
      {problem && <div className="error apic-wrap">{problem}</div>}
      {runs === null && !problem && <div className="skeleton" style={{ height: 32 }} />}
      {runs && runs.length === 0 && <div className="muted">This collection has not been run yet.</div>}
      {runs && runs.length > 0 && (
        <ul className="apic-tree" data-testid="apic-recent-runs-list">
          {runs.map((r) => (
            <li key={r.id}>
              <button type="button" className="apic-tree-row" onClick={() => onOpen(r.id)} data-testid="apic-recent-run">
                <span className="apic-tree-name" title={when(r.startedAt)}>
                  {shortWhen(r.startedAt)}
                </span>
                <span className="pill">{r.status}</span>
                <span className="muted">
                  {r.totals.passed}/{r.totals.items} passed
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
