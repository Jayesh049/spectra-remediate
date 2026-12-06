'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import Link from 'next/link';
import { api, getToken } from '@/lib/api';
import { downloadAuthed } from '@/lib/download';
import { RemediationGraph, type FileChange } from '@/components/RemediationGraph';
import { AiConfidenceChips } from '@/components/AiConfidenceChips';
import { VariantSolutionsPanel } from '@/components/VariantSolutionsPanel';
import { OwnershipPanel } from '@/components/security/OwnershipPanel';
import { RiskDetailSection } from '@/components/security/RiskPanel';
import { TriagePanel } from '@/components/security/TriagePanel';
import { VerdictSuggestion, type AppliedSuggestion } from '@/components/security/VerdictSuggestion';
import { type Status } from '@/lib/security';

type Descriptor = { findingId: string; branch: string; title: string; body: string; diff: string; file: string };
type PullRequestResult =
  | { mode: 'descriptor'; descriptor: Descriptor; reason: string }
  | { mode: 'pull_request'; descriptor: Descriptor; pullRequest: { url: string; number: number; branch: string; state: string }; reused: boolean };
type Decision = { decision: 'not_a_problem' | 'accepted_risk'; reason: string; decidedBy: string | null; decidedAt: string | null };

const MIN_REASON = 10;
const DECISION_LABEL: Record<Decision['decision'], string> = { not_a_problem: 'Not a problem', accepted_risk: 'Risk accepted' };

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="ghost-btn btn-small"
      onClick={() =>
        void navigator.clipboard.writeText(text).then(() => {
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        })
      }
    >
      {copied ? 'Copied' : label}
    </button>
  );
}

export default function FindingDetailPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [finding, setFinding] = useState<any>(null);
  const [project, setProject] = useState<any>(null);
  const [bundle, setBundle] = useState<any>(null);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [verifyUrl, setVerifyUrl] = useState('');
  const [verifyResult, setVerifyResult] = useState<any>(null);
  const [pr, setPr] = useState<PullRequestResult | null>(null);
  const [busy, setBusy] = useState<'' | 'bundle' | 'pr' | 'verify' | 'decide' | 'download'>('');
  const [msg, setMsg] = useState('');
  const [actionError, setActionError] = useState('');
  const [error, setError] = useState('');
  const [deciding, setDeciding] = useState<null | 'decide' | 'reopen'>(null);
  const [decision, setDecision] = useState<Decision['decision']>('not_a_problem');
  const [reason, setReason] = useState('');

  const load = useCallback(async () => {
    const r = await api(`/findings/${id}`);
    setFinding(r.finding);
    try {
      const proj = await api(`/projects/${r.finding.projectId}`);
      setProject(proj.project);
      if (proj.project?.stagingUrl) setVerifyUrl((v) => v || proj.project.stagingUrl);
    } catch {
      /* project optional */
    }
    if (r.finding.bundleId) {
      const b = await api(`/bundles/${r.finding.bundleId}`).catch(() => null);
      if (b) {
        setBundle(b.bundle);
        const files: FileChange[] = b.bundle.filesChanged || [];
        const match = files.find((f) => f.findingIds?.includes(r.finding.id)) || files.find((f) => f.path === r.finding.file) || files[0];
        if (match) setSelectedPath(match.path);
        return;
      }
    }
    if (r.finding.file) setSelectedPath(r.finding.file);
  }, [id]);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load().catch((e) => setError(e.message));
  }, [load, router]);

  /** Every action shows that it is working, and says in place what went wrong. */
  async function act(kind: typeof busy, task: () => Promise<void>) {
    setBusy(kind);
    setMsg('');
    setActionError('');
    try {
      await task();
    } catch (e: any) {
      setActionError(e?.message || 'Something went wrong.');
    } finally {
      setBusy('');
    }
  }

  const remediateBundle = () =>
    act('bundle', async () => {
      const r = await api(`/projects/${finding.projectId}/remediate/bundle`, {
        method: 'POST',
        body: JSON.stringify({ findingIds: [finding.id] }),
      });
      setBundle(r.bundle);
      const files: FileChange[] = r.bundle.filesChanged || [];
      const match = files.find((f) => f.findingIds?.includes(finding.id)) || files[0];
      if (match) setSelectedPath(match.path);
      setMsg(`Fix bundle ready: ${files.length} file${files.length === 1 ? '' : 's'} changed. Review the map and the diff below, or download it.`);
      await load();
    });

  const openPr = () =>
    act('pr', async () => {
      const r = await api<PullRequestResult>(`/findings/${finding.id}/pull-request`, { method: 'POST', body: JSON.stringify({}) });
      setPr(r);
      if (r.mode === 'pull_request') {
        setMsg(r.reused ? `Pull request #${r.pullRequest.number} was already open.` : `Opened pull request #${r.pullRequest.number} on ${r.pullRequest.branch}.`);
        await load();
      }
    });

  const download = (part: 'fixed' | 'changelog') =>
    act('download', () =>
      downloadAuthed(
        `/bundles/${bundle.id}/download${part === 'changelog' ? '?part=changelog' : ''}`,
        part === 'changelog' ? 'SECURITY_CHANGES.md' : `${(project?.name || 'project').replace(/[^\w.-]+/g, '_')}-fixed.zip`
      )
    );

  const verify = () => {
    if (!verifyUrl.trim()) {
      setActionError('Set a preview/staging URL before running verification.');
      return;
    }
    void act('verify', async () => {
      const r = await api('/verify', {
        method: 'POST',
        body: JSON.stringify({ projectId: finding.projectId, findingId: finding.id, previewUrl: verifyUrl.trim() }),
      });
      setVerifyResult(r);
      await load();
    });
  };

  const submitDecision = () =>
    act('decide', async () => {
      const path = deciding === 'reopen' ? 'reopen' : 'decision';
      const body = deciding === 'reopen' ? { reason: reason.trim() } : { decision, reason: reason.trim() };
      const r = await api(`/findings/${finding.id}/${path}`, { method: 'POST', body: JSON.stringify(body) });
      setFinding(r.finding);
      setMsg(deciding === 'reopen' ? 'Reopened. The reason is in the audit log.' : 'Decision recorded, with its reason, in the audit log.');
      setDeciding(null);
      setReason('');
    });

  /** Same PATCH as /security/findings/[id] so remembered verdicts apply with suggestionId. */
  const applySuggestion = (applying: AppliedSuggestion) =>
    act('decide', async () => {
      const next = applying.status;
      const body: Record<string, unknown> = { status: next, suggestionId: applying.id };
      if (next === 'false_positive' || next === 'accepted_risk') body.reason = applying.reason ?? 'Remembered verdict';
      if (next === 'accepted_risk' && applying.acceptedUntil) body.acceptedUntil = applying.acceptedUntil;
      await api(`/security/findings/${encodeURIComponent(finding.id)}/status`, {
        method: 'PATCH',
        body: JSON.stringify(body),
      });
      setMsg(`Marked as ${next.replace(/_/g, ' ')}, as decided before.`);
      await load();
    });

  const fileChanges: FileChange[] = useMemo(() => {
    if (!bundle?.filesChanged) return [];
    const all = bundle.filesChanged as FileChange[];
    const linked = all.filter((f) => f.findingIds?.includes(finding?.id));
    return linked.length ? linked : all;
  }, [bundle, finding?.id]);

  const fileChange = fileChanges.find((f) => f.path === selectedPath) || fileChanges[0] || null;

  if (error) return <div className="error">{error}</div>;
  if (!finding) return <div className="muted">Loading finding…</div>;

  const isGithub = Boolean(project?.githubRepoFullName && project?.githubInstallationId);
  const dismissed = finding.status === 'dismissed';
  const closed = dismissed || finding.status === 'verified_fixed';
  const decided: Decision | null = finding.decision ?? null;

  return (
    <div className="stack-gap">
      <div>
        <Link href={`/findings?projectId=${encodeURIComponent(finding.projectId)}`} className="muted">
          ← {project?.name ?? 'Findings'}
        </Link>
        <h1 className="h1">Diff Experience</h1>
        <p className="muted">
          {finding.type.toUpperCase()} · {finding.cweId} · {finding.status.replace(/_/g, ' ')}: connected files show where this vulnerability is, and where its fix changes the code
        </p>
      </div>

      <div className="panel">
        <RemediationGraph
          finding={{
            id: finding.id,
            type: finding.type,
            cweId: finding.cweId,
            severity: finding.severity,
            status: finding.status,
            title: finding.title,
            file: finding.file,
          }}
          fileChanges={fileChanges}
          selectedPath={selectedPath}
          onSelectFile={setSelectedPath}
        />
      </div>

      <div className="grid grid-2">
        <div className="panel stack-gap">
          <div className="metric-label">What was wrong</div>
          <p>{finding.description}</p>
          <div className="muted" style={{ overflowWrap: 'anywhere' }}>
            {finding.file}
            {finding.line ? `:${finding.line}` : ''}
          </div>
          {finding.needsExtraReview && <span className="badge badge-alert">needs extra review</span>}
          {finding.ai && (
            <div className="stack-gap">
              <div className="metric-label">AI triage (scan-time)</div>
              <AiConfidenceChips ai={finding.ai} />
              {finding.ai.rationale && <p className="muted">{finding.ai.rationale}</p>}
            </div>
          )}
          <TriagePanel findingId={finding.id} />
          {finding.projectId && <RiskDetailSection findingId={finding.id} projectId={finding.projectId} />}
          <OwnershipPanel findingId={finding.id} />
          <VerdictSuggestion
            findingId={finding.id}
            status={
              (['open', 'confirmed', 'false_positive', 'accepted_risk', 'fixed', 'fixed_pending_verification'].includes(
                finding.status,
              )
                ? finding.status
                : 'open') as Status
            }
            saving={busy === 'decide'}
            onApply={applySuggestion}
          />
          {finding.prUrl && /^https:\/\//.test(finding.prUrl) && (
            <a href={finding.prUrl} target="_blank" rel="noreferrer">
              Pull request: {finding.prUrl}
            </a>
          )}
          {decided && (
            <div className="notice" data-testid="finding-decision">
              <strong>{DECISION_LABEL[decided.decision]}</strong>
              {decided.decidedAt ? ` · ${new Date(decided.decidedAt).toLocaleString()}` : ''}
              <div>Reason: {decided.reason}</div>
            </div>
          )}
        </div>

        <div className="panel stack-gap">
          <div className="metric-label">Actions</div>
          <button className="btn" onClick={remediateBundle} disabled={Boolean(busy) || closed} data-testid="generate-bundle">
            {busy === 'bundle' ? 'Generating the fix…' : bundle ? 'Generate the fix bundle again' : 'Generate fix bundle'}
          </button>
          {bundle && (
            <div className="filter-field">
              <button type="button" className="ghost-btn btn-small" onClick={() => download('fixed')} disabled={Boolean(busy)}>
                Download fixed project (ZIP)
              </button>
              <button type="button" className="ghost-btn btn-small" onClick={() => download('changelog')} disabled={Boolean(busy)}>
                Download SECURITY_CHANGES.md
              </button>
            </div>
          )}
          <button
            className="ghost-btn"
            onClick={openPr}
            disabled={Boolean(busy) || closed}
            data-testid="open-pr"
            title={isGithub ? 'Opens a pull request on an aise/fix branch for review. Never merges.' : 'Uploaded projects have no repository: shows the pull request to copy.'}
          >
            {busy === 'pr' ? (isGithub ? 'Opening the pull request…' : 'Preparing…') : isGithub ? 'Open pull request' : 'Show PR descriptor'}
          </button>

          {!deciding && !dismissed && (
            <button type="button" className="ghost-btn" onClick={() => setDeciding('decide')} disabled={Boolean(busy)} data-testid="not-a-problem">
              Not a problem…
            </button>
          )}
          {!deciding && dismissed && (
            <button type="button" className="ghost-btn" onClick={() => setDeciding('reopen')} disabled={Boolean(busy)} data-testid="reopen">
              Reopen…
            </button>
          )}
          {deciding && (
            <div className="panel stack-gap" data-testid="reason-prompt">
              {deciding === 'decide' && (
                <label className="filter-field">
                  <span>Decision</span>
                  <select value={decision} onChange={(e) => setDecision(e.target.value as Decision['decision'])}>
                    <option value="not_a_problem">Not a problem (false positive)</option>
                    <option value="accepted_risk">Risk accepted</option>
                  </select>
                </label>
              )}
              <label className="stack-gap">
                <span className="muted">{deciding === 'reopen' ? 'Why reopen it?' : 'Why? What did you check, and what did you conclude?'} (required, written to the audit log)</span>
                <textarea className="input" rows={3} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={2000} autoFocus data-testid="reason-input" />
              </label>
              <div className="filter-field">
                <button type="button" className="btn btn-small" onClick={submitDecision} disabled={busy === 'decide' || reason.trim().length < MIN_REASON} data-testid="reason-submit">
                  {busy === 'decide' ? 'Saving…' : deciding === 'reopen' ? 'Reopen' : 'Record decision'}
                </button>
                <button
                  type="button"
                  className="ghost-btn btn-small"
                  onClick={() => {
                    setDeciding(null);
                    setReason('');
                  }}
                >
                  Cancel
                </button>
                {reason.trim().length < MIN_REASON && <span className="muted">At least {MIN_REASON} characters.</span>}
              </div>
            </div>
          )}

          <label className="stack-gap">
            <span className="muted">Preview URL (verification)</span>
            <input className="input" value={verifyUrl} onChange={(e) => setVerifyUrl(e.target.value)} placeholder="https://your-staging-host/preview" />
          </label>
          <button className="ghost-btn" onClick={verify} disabled={!verifyUrl.trim() || Boolean(busy)}>
            {busy === 'verify' ? 'Verifying…' : 'Run verification'}
          </button>
          {actionError && (
            <div className="error" role="alert" data-testid="finding-action-error">
              {actionError}
            </div>
          )}
          {msg && (
            <div className="muted" role="status">
              {msg}
            </div>
          )}
          {verifyResult && (
            <div className="panel stack-gap" data-testid="verify-result">
              <div className="row" style={{ gap: 8, alignItems: 'center' }}>
                <span className="metric-label">Verification</span>
                <span
                  className={
                    verifyResult.status === 'verified_fixed' ? 'badge badge-success' : 'badge badge-warn'
                  }
                >
                  {verifyResult.status === 'verified_fixed' ? 'Verified fixed' : 'Verification failed'}
                </span>
              </div>
              <div className="row" style={{ gap: 16, flexWrap: 'wrap' }}>
                <div className="stack-gap">
                  <div className="metric-label">DAST</div>
                  <p style={{ margin: 0 }}>{verifyResult.dastPassed ? 'Pass' : 'Fail'}</p>
                </div>
                <div className="stack-gap">
                  <div className="metric-label">Functional smoke</div>
                  <p style={{ margin: 0 }}>{verifyResult.functionalPassed ? 'Pass' : 'Fail'}</p>
                </div>
                {verifyResult.id ? (
                  <div className="stack-gap">
                    <div className="metric-label">Run id</div>
                    <p style={{ margin: 0 }}>
                      <code>{verifyResult.id}</code>
                    </p>
                  </div>
                ) : null}
              </div>
              {verifyResult.details && typeof verifyResult.details === 'object' ? (
                <dl className="stack-gap" style={{ margin: 0 }}>
                  {Object.entries(verifyResult.details as Record<string, unknown>).map(([k, v]) => (
                    <div key={k}>
                      <dt className="muted" style={{ margin: 0 }}>
                        {k}
                      </dt>
                      <dd style={{ margin: '4px 0 0' }}>{typeof v === 'string' ? v : JSON.stringify(v)}</dd>
                    </div>
                  ))}
                </dl>
              ) : null}
            </div>
          )}
        </div>
      </div>

      {pr && (
        <div className="panel stack-gap" data-testid="pr-descriptor">
          <div className="metric-label">{pr.mode === 'pull_request' ? 'Pull request' : 'Pull request descriptor'}</div>
          {pr.mode === 'pull_request' ? (
            <a href={pr.pullRequest.url} target="_blank" rel="noreferrer">
              #{pr.pullRequest.number} on {pr.pullRequest.branch} ({pr.pullRequest.state}) · open on GitHub
            </a>
          ) : (
            <p className="muted">{pr.reason}</p>
          )}
          <div className="filter-field">
            <span className="muted">Branch</span> <code>{pr.descriptor.branch}</code> <CopyButton text={pr.descriptor.branch} label="Copy branch" />
          </div>
          <div className="filter-field">
            <strong>{pr.descriptor.title}</strong> <CopyButton text={pr.descriptor.title} label="Copy title" />
          </div>
          <div className="filter-field">
            <span className="muted">Description</span> <CopyButton text={pr.descriptor.body} label="Copy description" />
          </div>
          <pre className="pre">{pr.descriptor.body}</pre>
          <div className="filter-field">
            <span className="muted">Diff · {pr.descriptor.file}</span> <CopyButton text={pr.descriptor.diff} label="Copy diff" />
          </div>
          <pre className="pre">{pr.descriptor.diff}</pre>
        </div>
      )}

      {fileChange && (
        <div className="panel stack-gap">
          <div className="metric-label">What we changed · {fileChange.path}</div>
          <p className="muted">{fileChange.summary || 'Select a file node on the map'}</p>
          {fileChange.unifiedDiff ? <pre className="pre">{fileChange.unifiedDiff}</pre> : <p className="muted">Generate a fix bundle to see the code diff for this file.</p>}
        </div>
      )}

      {!fileChange && <div className="panel muted">Generate a fix bundle to connect this vulnerability to remediated files on the map.</div>}

      {finding.projectId && <VariantSolutionsPanel projectId={finding.projectId} findingIds={[finding.id]} />}
    </div>
  );
}
