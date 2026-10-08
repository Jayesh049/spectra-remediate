'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { downloadAuthed } from '@/lib/download';
import { fixAllApi, type FixAllItem, type FixAllJob, type FixAllStatus, type FixOptions, type HostRun } from '@/lib/remediationApi';
import { sevClass } from '@/lib/severity';

type Props = {
  sessionId: string;
  projectId: string;
  projectName: string;
  busy: boolean;
};

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
const DEFAULT_ON = new Set(['critical', 'high', 'medium', 'low']);

const STATUS_LABEL: Record<FixAllStatus, string> = {
  fixed_retested: 'Fixed and retested on the running application',
  fixed_not_retested: 'Fixed, proven by the checks (not retested on a running copy)',
  no_proven_fix: 'Not fixed: no fix passed every check',
  skipped: 'Not fixed automatically',
};

const VERDICT: Record<FixAllItem['retest'][number]['verdict'], string> = {
  closed: 'shown fixed',
  not_reproduced: 'not reproduced on this copy',
  still_open: 'still there',
  broke: 'broke',
  kept: 'still works',
  not_run: 'not run',
};

const OPTION_FIELDS: Array<{ key: keyof FixOptions; label: string; placeholder: string }> = [
  { key: 'csp', label: 'Content-Security-Policy', placeholder: "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'" },
  { key: 'hsts', label: 'Strict-Transport-Security', placeholder: 'max-age=31536000 (the site must serve HTTPS)' },
  { key: 'frameOptions', label: 'X-Frame-Options', placeholder: 'SAMEORIGIN, or DENY when no page is framed' },
  { key: 'corsOrigins', label: 'Origins allowed to call the application (CORS)', placeholder: 'https://app.example.org, https://admin.example.org' },
];

/**
 * Fix every finding of the chosen severities (5 Oct 2026): one set of fixed files, each fix proven,
 * then retested on the running application where that can be done here. What cannot be fixed
 * safely is listed with the reason, never counted as fixed.
 */
export function FixAllPanel({ sessionId, projectId, projectName, busy }: Props) {
  const [chosen, setChosen] = useState<Set<string>>(new Set(DEFAULT_ON));
  const [options, setOptions] = useState<FixOptions>({});
  const [confirming, setConfirming] = useState(false);
  const [job, setJob] = useState<FixAllJob | null>(null);
  const [hostRun, setHostRun] = useState<HostRun | null>(null);
  const [problem, setProblem] = useState('');
  const polling = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  useEffect(() => () => clearTimeout(polling.current), []);
  useEffect(() => {
    fixAllApi.hostRun(projectId).then(setHostRun).catch(() => setHostRun(null));
  }, [projectId]);

  const follow = useCallback((jobId: string) => {
    const tick = async () => {
      try {
        const next = await fixAllApi.get(jobId);
        setJob(next);
        if (next.status === 'running') polling.current = setTimeout(tick, 1000);
      } catch {
        polling.current = setTimeout(tick, 2000);
      }
    };
    polling.current = setTimeout(tick, 500);
  }, []);

  async function start() {
    setProblem('');
    setConfirming(false);
    try {
      const chosenOptions = Object.fromEntries(Object.entries(options).filter(([, v]) => v?.trim())) as FixOptions;
      const started = await fixAllApi.start(sessionId, [...chosen], Object.keys(chosenOptions).length ? chosenOptions : undefined);
      setJob(started);
      follow(started.id);
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    }
  }

  async function allowHostRun(allow: boolean) {
    setProblem('');
    try {
      setHostRun(await fixAllApi.setHostRun(projectId, allow));
    } catch (err) {
      setProblem(err instanceof Error ? err.message : String(err));
    }
  }

  const running = job?.status === 'running';
  const result = job?.result ?? null;

  return (
    <section className="panel fixall" aria-labelledby="fixall-heading" data-testid="fix-all">
      <div className="review-section-head">
        <h2 id="fixall-heading" className="h2 review-kicker">
          Fix all
        </h2>
        <span className="muted">Every finding of the severities you choose, in one set of fixed files.</span>
      </div>

      <div className="fixall-severities" role="group" aria-label="Severities to fix">
        {SEVERITIES.map((s) => (
          <label key={s} className="fixall-check">
            <input
              type="checkbox"
              checked={chosen.has(s)}
              disabled={running}
              onChange={(e) => {
                const next = new Set(chosen);
                if (e.target.checked) next.add(s);
                else next.delete(s);
                setChosen(next);
              }}
            />
            <span className={`badge ${sevClass(s)}`}>{s.toUpperCase()}</span>
          </label>
        ))}
      </div>

      <details className="fixall-options">
        <summary>Choices some fixes need (optional)</summary>
        <p className="muted">Left empty, the security headers fix uses safe defaults, and a CORS fix waits until you name the allowed origins.</p>
        {OPTION_FIELDS.map((f) => (
          <label key={f.key} className="upload-field">
            <span className="upload-label">{f.label}</span>
            <input className="input" value={options[f.key] ?? ''} placeholder={f.placeholder} onChange={(e) => setOptions({ ...options, [f.key]: e.target.value })} />
          </label>
        ))}
      </details>

      {hostRun?.applies && (
        <div className="fixall-hostrun" data-testid="host-run">
          {hostRun.allowed ? (
            <p>
              This Windows application is retested under IIS Express on this computer: a copy, with its database connections pointed at nothing, on localhost
              only.{' '}
              <button type="button" className="link-btn" onClick={() => void allowHostRun(false)}>
                Stop running it here
              </button>
            </p>
          ) : (
            <p>
              This is a Windows (.NET Framework) application. To retest fixes on the running application, allow SPECTRA to run a copy here under IIS Express
              (owners and admins).{' '}
              <button type="button" className="link-btn" onClick={() => void allowHostRun(true)} data-testid="host-run-allow">
                Allow it for {projectName}
              </button>
            </p>
          )}
          {hostRun.tools && hostRun.tools.missing.length > 0 && <p className="muted">Not found here: {hostRun.tools.missing.join(' ')}</p>}
        </div>
      )}

      {!confirming && (
        <button type="button" className="btn btn-upload" disabled={busy || running || chosen.size === 0} onClick={() => setConfirming(true)} data-testid="fix-all-button">
          {running ? 'Fixing…' : `Fix all ${[...chosen].join(', ')} findings`}
        </button>
      )}
      {confirming && (
        <div className="cleanup-confirm" data-testid="fix-all-confirm">
          <p>
            Every {[...chosen].join(', ')} finding SPECTRA can fix safely is fixed into a set of fixed files, each one proven{hostRun?.allowed ? ' and retested' : ''}.
            Your uploaded files stay as they were. Anything that cannot be fixed safely is listed with the reason.
          </p>
          <div className="cleanup-actions">
            <button type="button" className="btn btn-primary btn-small" onClick={() => void start()} data-testid="fix-all-start">
              Fix them
            </button>
            <button type="button" className="ghost-btn btn-small" onClick={() => setConfirming(false)}>
              Cancel
            </button>
          </div>
        </div>
      )}

      {problem && (
        <div className="error" role="alert">
          {problem}
        </div>
      )}

      {running && job?.progress && (
        <p className="muted" data-testid="fix-all-progress">
          {job.progress.detail}
          {job.progress.total > 1 ? ` (${job.progress.done} of ${job.progress.total})` : ''}
        </p>
      )}
      {job?.status === 'failed' && (
        <div className="error" role="alert">
          {job.error}
        </div>
      )}

      {result && (
        <div className="fixall-result" data-testid="fix-all-result">
          <p className="fixall-counts">
            {result.counts.fixed_retested} fixed and retested · {result.counts.fixed_not_retested} fixed, not retested · {result.counts.no_proven_fix} not fixed ·{' '}
            {result.counts.skipped} left for a person · {(job!.elapsedMs / 1000).toFixed(1)} s
          </p>
          {result.fixSet && (
            <p>
              <button
                type="button"
                className="btn btn-small btn-primary"
                onClick={() => void downloadAuthed(fixAllApi.archivePath(sessionId, result.fixSet!.id), `${projectName.replace(/[^\w.-]+/g, '_')}-security-fixes.zip`)}
                data-testid="fix-all-download"
              >
                Download the fixed files ({result.fixSet.files.length})
              </button>{' '}
              <span className="muted">{result.fixSet.files.map((f) => `${f.path}${f.added ? ' (new)' : ''}`).join(', ')}</span>
            </p>
          )}
          {(['fixed_retested', 'fixed_not_retested', 'no_proven_fix', 'skipped'] as FixAllStatus[]).map((status) => {
            const group = result.items.filter((i) => i.status === status);
            if (!group.length) return null;
            return (
              <details key={status} className="fixall-group" open={status !== 'skipped'}>
                <summary>
                  {STATUS_LABEL[status]} ({group.length})
                </summary>
                <ul className="evidence-facts">
                  {group.map((i) => (
                    <li key={i.ref.id} data-testid={`fix-all-item-${status}`}>
                      <span className={`badge ${sevClass(i.severity)}`}>{i.severity.toUpperCase()}</span> <strong>{i.title}</strong>
                      <span className="muted">
                        {' '}
                        · {i.file ?? 'the project'}
                        {i.line ? `:${i.line}` : ''}
                      </span>
                      {i.summary && <div>{i.summary}{i.fixedIn && i.fixedIn !== i.file ? ` (in ${i.fixedIn})` : ''}</div>}
                      {i.retest.map((r) => (
                        <div key={r.id} className="muted">
                          Retest: {r.title}: {VERDICT[r.verdict]}
                        </div>
                      ))}
                      {i.reason && <div className="muted">{i.reason}</div>}
                    </li>
                  ))}
                </ul>
              </details>
            );
          })}
          {result.runtime.length > 0 && (
            <p className="muted" data-testid="fix-all-runtime">
              {result.runtime.find((e) => e.check === 'app-answers')?.detail}
            </p>
          )}
        </div>
      )}
    </section>
  );
}
