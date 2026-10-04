'use client';

import type { ReviewTask } from './types';

type Props = {
  tasks: ReviewTask[];
};

/** Presentational — task checklist only (SRP). */
export function TaskChecklist({ tasks }: Props) {
  return (
    <ol className="task-checklist">
      {tasks.map((t, i) => (
        <li key={t.id} className={`task-item task-${t.status}`}>
          <span className="task-index">{i + 1}</span>
          <div className="task-body">
            <div className="task-title-row">
              <span className="task-title">{t.title}</span>
              <span className={`badge ${t.status === 'completed' ? 'badge-success' : 'badge'}`}>
                {t.status}
              </span>
            </div>
            <div className="muted task-summary">{t.summary}</div>
          </div>
        </li>
      ))}
    </ol>
  );
}
