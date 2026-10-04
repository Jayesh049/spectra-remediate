'use client';

import { useId, useState } from 'react';
import type { FindingView } from '@/lib/remediationApi';
import { sevClass } from '@/lib/severity';
import { CodeViewer } from './CodeViewer';

export const lineRange = (start: number, end: number) => (start === end ? `Line ${start}` : `Lines ${start}–${end}`);

type Props = {
  finding: FindingView;
  index: number;
  defaultOpen?: boolean;
};

/** Stage 2: one finding, collapsed to its headline, expanded to its code and explanation. */
export function FindingCard({ finding: f, index, defaultOpen = false }: Props) {
  const [open, setOpen] = useState(defaultOpen);
  const bodyId = useId();
  const location = `${f.file}:${f.lineStart}${f.lineEnd !== f.lineStart ? `-${f.lineEnd}` : ''}`;

  return (
    <article className={`line-review-card finding-card${open ? ' finding-card-open' : ''}`}>
      <button
        type="button"
        className="finding-card-toggle"
        aria-expanded={open}
        aria-controls={bodyId}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="line-review-head">
          <span className={`badge ${sevClass(f.severity)}`}>{f.severity.toUpperCase()}</span>
          <span className="badge badge-cwe">{f.cweId}</span>
          <span className="badge">{f.attackType}</span>
          {f.fix && (
            <span className={`badge ${f.fix.outcome === 'fix' ? 'badge-success' : 'badge-alert'}`}>
              {f.fix.outcome === 'fix' ? 'Fix proposed' : 'Manual fix needed'}
            </span>
          )}
          <span className="file-path line-loc">{location}</span>
        </span>
        <span className="finding-card-title">
          <span className="finding-card-index">#{index}</span>
          {f.name}
        </span>
        <span className="finding-card-chevron" aria-hidden="true">
          ▾
        </span>
      </button>

      {open && (
        <div id={bodyId} className="finding-card-body">
          <dl className="finding-facts">
            <div>
              <dt>File path</dt>
              <dd className="file-path">{f.file}</dd>
            </div>
            <div>
              <dt>Line range</dt>
              <dd>{lineRange(f.lineStart, f.lineEnd)}</dd>
            </div>
            <div>
              <dt>Vulnerability</dt>
              <dd>{f.name}</dd>
            </div>
            <div>
              <dt>Attack type</dt>
              <dd>{f.attackType}</dd>
            </div>
            <div>
              <dt>Severity</dt>
              <dd>
                <span className={`badge ${sevClass(f.severity)}`}>{f.severity}</span> {f.cweId}
              </dd>
            </div>
          </dl>

          <p className="finding-explanation">{f.explanation}</p>

          {f.sink && (
            <p className="muted">
              The value is rendered as HTML at line {f.sink.line}: <code className="file-path">{f.sink.text}</code>
            </p>
          )}

          {f.codeWindow ? (
            <CodeViewer codeWindow={f.codeWindow} language={f.language} label={`Code at ${location}, read-only`} />
          ) : (
            <p className="error">This file has changed since it was analyzed, so its code can no longer be shown.</p>
          )}

          {f.fix && (
            <div className="finding-fix-status">
              <div className="metric-label">
                {f.fix.outcome === 'fix'
                  ? `Proposed fix · ${f.fix.strategyTitle} · attempt ${f.fix.attempt}`
                  : 'No safe automatic fix'}
              </div>
              <p>{f.fix.summary}</p>
            </div>
          )}
        </div>
      )}
    </article>
  );
}
