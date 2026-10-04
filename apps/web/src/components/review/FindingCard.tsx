'use client';

import { sevClass } from '@/lib/severity';
import type { ReviewLine } from './types';

type Props = {
  finding: ReviewLine;
};

/** Single finding card — ISP: only needs one ReviewLine. */
export function FindingCard({ finding: r }: Props) {
  return (
    <article className="line-review-card">
      <header className="line-review-head">
        <span className={`badge ${sevClass(r.severity)}`}>{r.severity.toUpperCase()}</span>
        <span className="badge badge-phase">Phase {r.phase}</span>
        <span className="badge">{r.type}</span>
        {r.cweId && <span className="badge badge-cwe">{r.cweId}</span>}
        <span className="file-path line-loc">
          {r.file}:{r.line}
        </span>
      </header>
      <h3 className="line-review-title">{r.title}</h3>
      <div className="line-review-grid">
        <div className="line-col">
          <div className="metric-label">What is wrong</div>
          <p>{r.whatIsWrong}</p>
        </div>
        <div className="line-col">
          <div className="metric-label">Fix required</div>
          <p>{r.fixRequired}</p>
        </div>
      </div>
      <pre className="pre line-snippet">{r.snippet}</pre>
    </article>
  );
}
