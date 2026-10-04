'use client';

import { useMemo, useState } from 'react';
import { FindingCard } from './FindingCard';
import { PhaseTabs } from './PhaseTabs';
import type { CodebaseReview, ReviewPhase } from './types';

type Props = {
  review: CodebaseReview;
  selectedFile: string | null;
  onGenerateBundle?: () => void;
};

/** Tasks 3–5 UI — line changes + prioritized report (composes FindingCard). */
export function LineChangesPanel({ review, selectedFile, onGenerateBundle }: Props) {
  const [phaseFilter, setPhaseFilter] = useState<'all' | ReviewPhase>('all');

  const fileReviews = useMemo(() => {
    return review.lineReviews.filter((r) => {
      if (selectedFile && r.file !== selectedFile) return false;
      if (phaseFilter !== 'all' && r.phase !== phaseFilter) return false;
      return true;
    });
  }, [review.lineReviews, selectedFile, phaseFilter]);

  return (
    <section className="panel review-panel review-changes">
      <div className="review-section-head">
        <div>
          <h2 className="h2 review-kicker">Tasks 3–5 · Here we have to change</h2>
          <p className="muted review-flow-note">
            Upload → scan → fixed ZIP flow is unchanged. Review findings, then generate the
            remediated download.
          </p>
        </div>
        <PhaseTabs value={phaseFilter} onChange={setPhaseFilter} />
      </div>

      {review.suggestedOrder.length > 0 && (
        <div className="suggested-order">
          <div className="metric-label">Suggested fix order</div>
          <ol>
            {review.suggestedOrder.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ol>
        </div>
      )}

      <div className="line-review-list">
        {fileReviews.length === 0 && (
          <div className="muted empty-findings">
            No line findings for this filter
            {selectedFile ? ` on ${selectedFile}` : ''}.
          </div>
        )}
        {fileReviews.map((r, idx) => (
          <FindingCard key={`${r.file}:${r.line}:${r.title}:${idx}`} finding={r} />
        ))}
      </div>

      {onGenerateBundle && (
        <div className="review-footer-actions">
          <button type="button" className="btn btn-upload" onClick={onGenerateBundle}>
            Generate fixed ZIP + SECURITY_CHANGES
          </button>
        </div>
      )}
    </section>
  );
}
