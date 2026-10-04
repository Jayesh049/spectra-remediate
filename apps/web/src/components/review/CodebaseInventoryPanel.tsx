'use client';

import type { CodebaseReview } from './types';

type Props = {
  review: CodebaseReview;
  selectedFile: string | null;
  onSelectFile: (path: string | null) => void;
};

/** Task 1 UI — codebase inventory (SRP). */
export function CodebaseInventoryPanel({ review, selectedFile, onSelectFile }: Props) {
  return (
    <section className="panel review-panel">
      <div className="review-section-head">
        <h2 className="h2 review-kicker">Task 1 · This is the codebase</h2>
        <div className="chip-row">
          {review.stackLabels.map((s) => (
            <span key={s} className="badge badge-success stack-chip">
              {s}
            </span>
          ))}
        </div>
      </div>
      <p className="muted review-summary">{review.architecture.summary}</p>
      <div className="file-inventory">
        {review.codebase.files.map((f) => (
          <button
            key={f.path}
            type="button"
            className={`file-row ${selectedFile === f.path ? 'file-row-active' : ''}`}
            onClick={() => onSelectFile(selectedFile === f.path ? null : f.path)}
          >
            <span className="file-path">{f.path}</span>
            <span className="file-role">({f.role})</span>
          </button>
        ))}
      </div>
      {selectedFile && (
        <button type="button" className="linkish" onClick={() => onSelectFile(null)}>
          Clear file filter — show all findings
        </button>
      )}
    </section>
  );
}
