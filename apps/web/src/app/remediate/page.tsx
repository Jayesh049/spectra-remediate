'use client';

import { useMemo, useState } from 'react';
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
import { BUSY, useRemediationWorkflow } from '@/hooks/useRemediationWorkflow';
import type { FindingView, Severity } from '@/lib/remediationApi';

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];

/** Presentational page for the six-stage workflow; state and HTTP live in the hook. */
export default function RemediatePage() {
  const wf = useRemediationWorkflow();
  const { session, changeSet } = wf;
  const [prVersion, setPrVersion] = useState(0);
  const busy = wf.busy !== null;

  const findingsById = useMemo(
    () => new Map<string, FindingView>((session?.findings ?? []).map((f) => [f.id, f])),
    [session]
  );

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
    <div className="stack-gap remediate-page">
      <div className="upload-hero-head">
        <h1 className="h1">Remediate</h1>
        <p className="muted">
          Analyze a codebase, review each finding, approve, then preview and download targeted fixes. Your original
          files are never changed.
        </p>
      </div>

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

            {session.findings.length === 0 ? (
              <div className="muted empty-findings">No vulnerable code was found in this codebase.</div>
            ) : (
              <div className="line-review-list">
                {session.findings.map((f, i) => (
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

              {changeSet.files.map((file) => (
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
