'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import { recallView, rememberView } from '@/lib/resume';
import { analysisSummary } from '@/components/remediation/AnalysisProgress';
import { AnalyzePanel } from '@/components/remediation/AnalyzePanel';
import { ApprovalGate } from '@/components/remediation/ApprovalGate';
import { ChangeList, UnfixedList } from '@/components/remediation/ChangeList';
import { DeliveryPanel } from '@/components/remediation/DeliveryPanel';
import { DiffViewer } from '@/components/remediation/DiffViewer';
import { FindingCard } from '@/components/remediation/FindingCard';
import { ReportOnlyPanel } from '@/components/remediation/ReportOnlyPanel';
import { StepIndicator } from '@/components/remediation/StepIndicator';
import { VulnerabilitySearch } from '@/components/remediation/VulnerabilitySearch';
import { FixAllPanel } from '@/components/remediation/FixAllPanel';
import { MergeRateCard } from '@/components/remediation/FixPullRequest';
import { BUSY, REVIEW_VIEW, useRemediationWorkflow } from '@/hooks/useRemediationWorkflow';
import type { FindingView, Severity } from '@/lib/remediationApi';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];
const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

type ReviewSort = 'severity' | 'file' | 'line';
interface ReviewView {
  sessionId: string;
  q: string;
  severities: Severity[];
  attackType: string;
  sort: ReviewSort;
  changesQ: string;
  scrollY: number;
}

const blankView = (sessionId: string): ReviewView => ({ sessionId, q: '', severities: [], attackType: '', sort: 'severity', changesQ: '', scrollY: 0 });

/** Presentational page for the six-stage workflow; state and HTTP live in the hook. */
export default function RemediatePage() {
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const wf = useRemediationWorkflow();
  const { session, changeSet } = wf;
  const [prVersion, setPrVersion] = useState(0);
  const busy = wf.busy !== null;
  const [view, setView] = useState<ReviewView | null>(null);
  const restoredScroll = useRef<string | null>(null);

  // The review's filters and scroll position come back with the session they were set on.
  useEffect(() => {
    if (!session) {
      setView(null);
      return;
    }
    setView((current) => {
      if (current?.sessionId === session.id) return current;
      const saved = recallView<ReviewView>(REVIEW_VIEW);
      return saved?.sessionId === session.id ? { ...blankView(session.id), ...saved } : blankView(session.id);
    });
  }, [session]);

  useEffect(() => {
    if (view) rememberView(REVIEW_VIEW, view);
  }, [view]);

  useEffect(() => {
    if (!view || restoredScroll.current === view.sessionId) return;
    if (session && (session.stage === 'analyzed' || changeSet)) {
      restoredScroll.current = view.sessionId;
      const y = view.scrollY;
      if (y > 0) requestAnimationFrame(() => window.scrollTo({ top: y }));
    }
  }, [view, session, changeSet]);

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | null = null;
    const onScroll = () => {
      if (timer) return;
      timer = setTimeout(() => {
        timer = null;
        setView((v) => (v && restoredScroll.current === v.sessionId ? { ...v, scrollY: Math.round(window.scrollY) } : v));
      }, 250);
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => {
      window.removeEventListener('scroll', onScroll);
      if (timer) clearTimeout(timer);
    };
  }, []);

  const patchView = (patch: Partial<ReviewView>) => setView((v) => (v ? { ...v, ...patch } : v));

  const findingsById = useMemo(
    () => new Map<string, FindingView>((session?.findings ?? []).map((f) => [f.id, f])),
    [session]
  );

  const attackTypes = useMemo(() => [...new Set((session?.findings ?? []).map((f) => f.attackType))].sort(), [session]);

  const shownFindings = useMemo(() => {
    const all = session?.findings ?? [];
    if (!view) return all;
    const needle = view.q.trim().toLowerCase();
    const list = all.filter(
      (f) =>
        (!view.severities.length || view.severities.includes(f.severity)) &&
        (!view.attackType || f.attackType === view.attackType) &&
        (!needle || [f.name, f.file, f.attackType, f.cweId, ...f.ruleIds].some((v) => v?.toLowerCase().includes(needle)))
    );
    const byPlace = (a: FindingView, b: FindingView) => a.file.localeCompare(b.file) || a.lineStart - b.lineStart;
    return [...list].sort((a, b) =>
      view.sort === 'severity'
        ? (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) || byPlace(a, b)
        : view.sort === 'line'
          ? a.lineStart - b.lineStart || a.file.localeCompare(b.file)
          : byPlace(a, b)
    );
  }, [session, view]);

  const shownChangeFiles = useMemo(() => {
    const files = changeSet?.files ?? [];
    const needle = view?.changesQ.trim().toLowerCase();
    return needle ? files.filter((f) => f.path.toLowerCase().includes(needle)) : files;
  }, [changeSet, view?.changesQ]);

  const severitySummary = session
    ? SEVERITIES.filter((s) => session.counts.bySeverity[s] > 0)
        .map((s) => `${session.counts.bySeverity[s]} ${s}`)
        .join(', ')
    : '';

  const regenProps = {
    findings: findingsById,
    regenerating: wf.regenerating,
    results: wf.regenResults,
    disabled: busy,
    onRegenerate: wf.regenerate,
  };

  return (
    <div className="page-shell stack-gap remediate-page">
      <div className="row upload-hero-head" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">Remediate</h1>
          <p className="muted">
            Analyze a codebase, review each finding, approve, then preview and download targeted fixes. Your original
            files are never changed.
          </p>
        </div>
        <PhaseManualHelpButton onClick={openHelp} testId="remediate-help" />
      </div>

      <PhaseManual
        content={MANUALS.remediate}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="remediate"
      />

      <StepIndicator current={wf.steps.current} done={wf.steps.done} reachable={wf.steps.reachable} />

      {wf.error && (
        <div className="error" role="alert">
          {wf.error}
        </div>
      )}
      <div className="upload-status" role="status" aria-live="polite">
        {wf.busy}
      </div>

      {!session && (
        <AnalyzePanel
          projects={wf.projects}
          busy={busy}
          onAnalyze={wf.analyze}
          analyzing={wf.busy !== null && wf.busy !== BUSY.load ? { upload: wf.upload, progress: wf.analysisProgress } : null}
          onProjectsChanged={wf.refreshProjects}
        />
      )}

      {session && (
        <>
          <div className="review-banner">
            <div>
              <div className="metric-label">Analyzed codebase</div>
              <div className="review-banner-title">
                {session.projectName} · {session.counts.findings} finding{session.counts.findings === 1 ? '' : 's'}
                {severitySummary ? ` (${severitySummary})` : ''}
              </div>
              {session.approvedBy && <div className="muted">Approved for fixing by {session.approvedBy}</div>}
              {wf.lastAnalysis && (
                <div className="muted" data-testid="analysis-summary">
                  {analysisSummary(wf.lastAnalysis)}
                </div>
              )}
            </div>
            <div className="session-banner-actions">
              <button type="button" className="ghost-btn" disabled={busy || wf.regenerating !== null} onClick={wf.reset}>
                Analyze another codebase
              </button>
            </div>
          </div>

          {session.sourceChanged && (
            <p className="error" role="alert">
              The uploaded source changed after it was analyzed, so these findings may no longer match the code.
              Analyze it again before generating or delivering fixes.
            </p>
          )}

          <VulnerabilitySearch sessionId={session.id} busy={busy} onFixProven={wf.reload} />

          <FixAllPanel sessionId={session.id} projectId={session.projectId} projectName={session.projectName} busy={busy} />

          <section className="panel review-panel" aria-labelledby="review-heading">
            <div className="review-section-head">
              <h2 id="review-heading" className="h2 review-kicker">
                2 · Review findings
              </h2>
              <span className="muted">Read-only. Expand a finding to see its code and why it is exposed.</span>
            </div>

            {session.findings.length > 0 && view && (
              <div className="filter-field" data-testid="review-toolbar" style={{ marginBottom: 12 }}>
                <input
                  className="input"
                  style={{ flex: 1, minWidth: 200 }}
                  value={view.q}
                  onChange={(e) => patchView({ q: e.target.value })}
                  placeholder="Search name, file, rule or CWE"
                  data-testid="review-search"
                />
                {SEVERITIES.filter((s) => session.counts.bySeverity[s] > 0).map((s) => {
                  const on = view.severities.includes(s);
                  return (
                    <button
                      key={s}
                      type="button"
                      className="chip"
                      aria-pressed={on}
                      onClick={() => patchView({ severities: on ? view.severities.filter((x) => x !== s) : [...view.severities, s] })}
                    >
                      <span className={`sev sev-${s}`}>{s}</span> <span className="mono">{session.counts.bySeverity[s]}</span>
                    </button>
                  );
                })}
                {attackTypes.length > 1 && (
                  <label className="filter-field">
                    <span>Type</span>
                    <select value={view.attackType} onChange={(e) => patchView({ attackType: e.target.value })} data-testid="review-type">
                      <option value="">All</option>
                      {attackTypes.map((t) => (
                        <option key={t} value={t}>
                          {t}
                        </option>
                      ))}
                    </select>
                  </label>
                )}
                <label className="filter-field">
                  <span>Sort</span>
                  <select value={view.sort} onChange={(e) => patchView({ sort: e.target.value as ReviewSort })} data-testid="review-sort">
                    <option value="severity">Severity</option>
                    <option value="file">File</option>
                    <option value="line">Line</option>
                  </select>
                </label>
                <span className="muted" data-testid="review-count">
                  {shownFindings.length} of {session.findings.length} shown
                </span>
              </div>
            )}

            {session.findings.length === 0 ? (
              <div className="muted empty-findings">No vulnerable code was found in this codebase.</div>
            ) : shownFindings.length === 0 ? (
              <div className="muted empty-findings">No finding matches these filters.</div>
            ) : (
              <div className="line-review-list">
                {shownFindings.map((f, i) => (
                  <FindingCard key={f.id} finding={f} index={i + 1} defaultOpen={i === 0} />
                ))}
              </div>
            )}

            <ApprovalGate session={session} busy={busy} onApprove={wf.approveAndGenerate} />
          </section>

          <ReportOnlyPanel session={session} />

          {changeSet && (
            <section className="panel review-panel" aria-labelledby="changes-heading">
              <div className="review-section-head">
                <div>
                  <h2 id="changes-heading" className="h2 review-kicker">
                    4 · Proposed changes
                  </h2>
                  <p className="muted review-flow-note">
                    {changeSet.totals.files} file{changeSet.totals.files === 1 ? '' : 's'} · {changeSet.totals.fixed} fix
                    {changeSet.totals.fixed === 1 ? '' : 'es'} · +{changeSet.totals.additions} / -
                    {changeSet.totals.deletions} lines. Nothing has been applied. Use Regenerate on any single fix
                    without redoing the rest.
                  </p>
                </div>
              </div>

              {changeSet.files.length > 1 && view && (
                <div className="filter-field" style={{ marginBottom: 12 }}>
                  <input
                    className="input"
                    style={{ flex: 1, minWidth: 200 }}
                    value={view.changesQ}
                    onChange={(e) => patchView({ changesQ: e.target.value })}
                    placeholder="Filter changed files by path"
                    data-testid="changes-filter"
                  />
                  <span className="muted">
                    {shownChangeFiles.length} of {changeSet.files.length} files
                  </span>
                </div>
              )}

              {shownChangeFiles.map((file) => (
                <div key={file.path} className="change-file">
                  <DiffViewer file={file} />
                  <ChangeList file={file} {...regenProps} />
                </div>
              ))}

              <UnfixedList items={changeSet.unfixed} {...regenProps} />
            </section>
          )}

          {changeSet && (
            <DeliveryPanel
              session={session}
              changeSet={changeSet}
              lastDelivery={wf.lastDelivery}
              busy={busy || wf.regenerating !== null}
              onDeliver={wf.deliver}
              onDownloadArchive={wf.downloadArchive}
              onDownloadFile={wf.downloadFile}
              onDownloadChangelog={wf.downloadChangelog}
              onPullRequestChanged={() => setPrVersion((v) => v + 1)}
            />
          )}
        </>
      )}

      <MergeRateCard projectId={session?.isGithubProject ? session.projectId : null} version={prVersion} />
    </div>
  );
}
