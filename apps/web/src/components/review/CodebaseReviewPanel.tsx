'use client';

import { useState } from 'react';
import { ArchitecturePanel } from './ArchitecturePanel';
import { CodebaseInventoryPanel } from './CodebaseInventoryPanel';
import { LineChangesPanel } from './LineChangesPanel';
import { TaskChecklist } from './TaskChecklist';
import type { CodebaseReview } from './types';

export type { CodebaseReview, ReviewLine, ReviewTask } from './types';

type Props = {
  review: CodebaseReview;
  findingCount?: number;
  onGenerateBundle?: () => void;
};

/**
 * Composition root for review UI — wires task panels only.
 * Does not own upload or remediate HTTP (DIP / SRP).
 */
export function CodebaseReviewPanel({ review, findingCount, onGenerateBundle }: Props) {
  const [selectedFile, setSelectedFile] = useState<string | null>(null);
  const tasks = review.tasks ?? [];

  return (
    <div className="stack-gap review-root">
      <div className="review-banner">
        <div>
          <div className="metric-label">Scan review</div>
          <div className="review-banner-title">
            {review.stackLabels.join(' · ') || 'Detected stack'} · {review.codebase.fileCount} files
            {typeof findingCount === 'number' ? ` · ${findingCount} scan finding(s)` : ''}
          </div>
        </div>
        <span className="badge badge-success review-ready">Completed</span>
      </div>

      {tasks.length > 0 && (
        <section className="panel review-panel">
          <div className="review-section-head">
            <h2 className="h2 review-kicker">Workflow tasks</h2>
            <span className="muted">SOLID-structured pipeline · security before quality</span>
          </div>
          <TaskChecklist tasks={tasks} />
        </section>
      )}

      <div className="review-split">
        <CodebaseInventoryPanel
          review={review}
          selectedFile={selectedFile}
          onSelectFile={setSelectedFile}
        />
        <ArchitecturePanel review={review} />
      </div>

      <LineChangesPanel
        review={review}
        selectedFile={selectedFile}
        onGenerateBundle={onGenerateBundle}
      />
    </div>
  );
}
