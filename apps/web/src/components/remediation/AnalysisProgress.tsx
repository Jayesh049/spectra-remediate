'use client';

import type { UploadProgress } from '@/hooks/useRemediationWorkflow';
import type { AnalysisProgress } from '@/lib/remediationApi';
import { formatBytes } from '@/lib/uploads';

type Props = {
  upload: UploadProgress | null;
  progress: AnalysisProgress | null;
};

/** "0.4 s", "12 s", "7 min 51 s" */
export function formatDuration(ms: number): string {
  const seconds = ms / 1000;
  if (seconds < 10) return `${seconds.toFixed(1)} s`;
  if (seconds < 60) return `${Math.round(seconds)} s`;
  const whole = Math.round(seconds);
  return `${Math.floor(whole / 60)} min ${whole % 60} s`;
}

/** "Analysis took 42 s. Longest step: Saving scan findings (17 s)." */
export function analysisSummary(progress: AnalysisProgress): string {
  const longest = progress.steps
    .filter((s) => s.status === 'done' && s.ms !== null)
    .reduce<AnalysisProgress['steps'][number] | null>((best, s) => (!best || s.ms! > best.ms! ? s : best), null);
  const total = `Analysis took ${formatDuration(progress.elapsedMs)}.`;
  return longest ? `${total} Longest step: ${longest.label} (${formatDuration(longest.ms!)}).` : total;
}

const MARK = { done: '✓', running: '●', waiting: '○', skipped: '–' } as const;

/**
 * What an analysis is doing while the page waits: the upload, each server step with its time, an
 * overall percentage, and why the current step takes as long as it does.
 */
export function AnalysisProgressPanel({ upload, progress }: Props) {
  const uploading = upload !== null && upload.total > 0 && upload.sent < upload.total;
  const uploadPercent = upload && upload.total ? Math.floor((upload.sent / upload.total) * 100) : 0;
  const current = progress?.steps.find((s) => s.key === progress.current) ?? null;
  // Steps a run does not have (no upload to unpack for an existing project) are left out.
  const steps = progress?.steps.filter((s) => s.status !== 'skipped') ?? [];

  return (
    <div className="analysis-progress" data-testid="analysis-progress" data-status={progress?.status ?? 'starting'}>
      {upload && upload.total > 0 && (
        <div className="analysis-progress-row">
          <div className="analysis-progress-head">
            <span>{uploading ? 'Uploading' : 'Uploaded'}</span>
            <span className="muted">
              {uploading ? `${uploadPercent}% · ${formatBytes(upload.sent)} of ${formatBytes(upload.total)}` : formatBytes(upload.total)}
            </span>
          </div>
          <Bar percent={uploading ? uploadPercent : 100} label="Upload" />
        </div>
      )}

      {progress ? (
        <>
          <div className="analysis-progress-row">
            <div className="analysis-progress-head">
              <span>Analysis</span>
              <span className="muted" data-testid="analysis-percent">
                {progress.percent}% · {formatDuration(progress.elapsedMs)}
              </span>
            </div>
            <Bar percent={progress.percent} label="Analysis" />
          </div>

          <ol className="analysis-steps">
            {steps.map((s) => (
              <li key={s.key} className={`analysis-step analysis-step-${s.status}`} aria-current={s.status === 'running' ? 'step' : undefined}>
                <span className="analysis-step-mark" aria-hidden="true">
                  {MARK[s.status]}
                </span>
                <span className="analysis-step-label">{s.label}</span>
                <span className="analysis-step-meta muted">
                  {s.status === 'running' && s.total !== null ? `${(s.done ?? 0).toLocaleString()} of ${s.total.toLocaleString()} · ` : ''}
                  {s.status !== 'waiting' && s.ms !== null ? formatDuration(s.ms) : ''}
                </span>
              </li>
            ))}
          </ol>

          {current && (
            <p className="analysis-why" data-testid="analysis-why">
              {current.why}
              {progress.roundTripMs !== null &&
                ` Each database call takes about ${progress.roundTripMs.toLocaleString()} ms from this server, so the steps that save many rows take the longest.`}
            </p>
          )}
        </>
      ) : (
        !uploading && <p className="muted analysis-why">Starting the analysis…</p>
      )}
    </div>
  );
}

function Bar({ percent, label }: { percent: number; label: string }) {
  const value = Math.max(0, Math.min(100, Math.round(percent)));
  return (
    <div className="analysis-bar" role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={value}>
      <div className="analysis-bar-fill" style={{ width: `${value}%` }} />
    </div>
  );
}
