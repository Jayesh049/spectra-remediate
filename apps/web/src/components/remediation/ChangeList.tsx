'use client';

import type { FileChangeView, FindingView, RegenerateResult, UnfixedEntry } from '@/lib/remediationApi';
import { sevClass } from '@/lib/severity';
import { lineRange } from './FindingCard';
import { RegenerateControl } from './RegenerateControl';

type RegenProps = {
  findings: ReadonlyMap<string, FindingView>;
  regenerating: string | null;
  results: Readonly<Record<string, RegenerateResult>>;
  disabled: boolean;
  onRegenerate: (findingId: string, feedback: string) => void;
};

/** Stage 4: what each change in a file does and why it is safer, with Regenerate per finding. */
export function ChangeList({ file, ...regen }: RegenProps & { file: FileChangeView }) {
  return (
    <ul className="change-list" aria-label={`Changes in ${file.path}`}>
      {file.changes.map((c) => (
        <li key={c.findingId} className="change-item">
          <div className="line-review-head">
            <span className={`badge ${sevClass(c.severity)}`}>{c.severity.toUpperCase()}</span>
            <span className="badge badge-phase">{c.strategyTitle}</span>
            <span className="badge">Attempt {c.attempt}</span>
            <span className="file-path line-loc">{lineRange(c.lineStart, c.lineEnd)}</span>
          </div>
          <h3 className="line-review-title">{c.name}</h3>
          <div className="line-review-grid">
            <div className="line-col">
              <div className="metric-label">What changes</div>
              <p>{c.summary}</p>
            </div>
            <div className="line-col">
              <div className="metric-label">Why it is safer</div>
              <p>{c.whySafer}</p>
            </div>
          </div>
          {c.feedback && <p className="muted">Your feedback: “{c.feedback}”</p>}
          <Regen findingId={c.findingId} {...regen} />
        </li>
      ))}
    </ul>
  );
}

/** Findings with no safe automatic fix: shown honestly, never silently skipped. */
export function UnfixedList({ items, ...regen }: RegenProps & { items: UnfixedEntry[] }) {
  if (!items.length) return null;
  return (
    <div className="stack-gap">
      <div className="metric-label">Needs a manual fix</div>
      <ul className="change-list">
        {items.map((u) => (
          <li key={u.findingId} className="change-item">
            <div className="line-review-head">
              <span className={`badge ${sevClass(u.severity)}`}>{u.severity.toUpperCase()}</span>
              <span className="badge badge-alert">No safe automatic fix</span>
              <span className="file-path line-loc">
                {u.file} · {lineRange(u.lineStart, u.lineEnd)}
              </span>
            </div>
            <h3 className="line-review-title">{u.name}</h3>
            <p className="muted">{u.reason}</p>
            <Regen findingId={u.findingId} {...regen} />
          </li>
        ))}
      </ul>
    </div>
  );
}

function Regen({ findingId, findings, regenerating, results, disabled, onRegenerate }: RegenProps & { findingId: string }) {
  return (
    <RegenerateControl
      findingId={findingId}
      alternativesLeft={findings.get(findingId)?.fix?.alternativesLeft ?? 0}
      busy={regenerating === findingId}
      disabled={disabled || (regenerating !== null && regenerating !== findingId)}
      result={results[findingId]}
      onRegenerate={onRegenerate}
    />
  );
}
