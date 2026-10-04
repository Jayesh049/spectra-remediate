'use client';

import { useEffect, useMemo, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { RemediationGraph, type FileChange } from '@/components/RemediationGraph';
import { AiConfidenceChips } from '@/components/AiConfidenceChips';
import { VariantSolutionsPanel } from '@/components/VariantSolutionsPanel';

export default function FindingDetailPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [finding, setFinding] = useState<any>(null);
  const [bundle, setBundle] = useState<any>(null);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [verifyUrl, setVerifyUrl] = useState('');
  const [verifyResult, setVerifyResult] = useState<any>(null);
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');

  async function load() {
    const r = await api(`/findings/${id}`);
    setFinding(r.finding);
    try {
      const proj = await api(`/projects/${r.finding.projectId}`);
      if (proj.project?.stagingUrl) {
        setVerifyUrl(proj.project.stagingUrl);
      }
    } catch {
      /* project optional */
    }
    if (r.finding.bundleId) {
      const b = await api(`/bundles/${r.finding.bundleId}`);
      setBundle(b.bundle);
      const files: FileChange[] = b.bundle.filesChanged || [];
      const match =
        files.find((f) => f.findingIds?.includes(r.finding.id)) ||
        files.find((f) => f.path === r.finding.file) ||
        files[0];
      if (match) setSelectedPath(match.path);
    } else if (r.finding.file) {
      setSelectedPath(r.finding.file);
    }
  }

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load().catch((e) => setError(e.message));
  }, [id, router]);

  async function remediateBundle() {
    setMsg('');
    const r = await api(`/projects/${finding.projectId}/remediate/bundle`, {
      method: 'POST',
      body: JSON.stringify({ findingIds: [finding.id] }),
    });
    setBundle(r.bundle);
    const files: FileChange[] = r.bundle.filesChanged || [];
    const match = files.find((f) => f.findingIds?.includes(finding.id)) || files[0];
    if (match) setSelectedPath(match.path);
    setMsg('Fix bundle ready — review the remediation map and file diffs below.');
    await load();
  }

  async function remediatePr() {
    setMsg('');
    const r = await api(`/projects/${finding.projectId}/remediate/prs`, {
      method: 'POST',
      body: JSON.stringify({ findingIds: [finding.id] }),
    });
    setMsg(r.prs[0] ? `PR descriptor: ${r.prs[0].prUrl}` : 'No PR produced (pattern not matched).');
    await load();
  }

  async function verify() {
    if (!verifyUrl.trim()) {
      setMsg('Set a preview/staging URL before running verification.');
      return;
    }
    const r = await api('/verify', {
      method: 'POST',
      body: JSON.stringify({
        projectId: finding.projectId,
        findingId: finding.id,
        previewUrl: verifyUrl.trim(),
      }),
    });
    setVerifyResult(r);
    await load();
  }

  const fileChanges: FileChange[] = useMemo(() => {
    if (!bundle?.filesChanged) return [];
    const all = bundle.filesChanged as FileChange[];
    const linked = all.filter((f) => f.findingIds?.includes(finding?.id));
    return linked.length ? linked : all;
  }, [bundle, finding?.id]);

  const fileChange =
    fileChanges.find((f) => f.path === selectedPath) ||
    fileChanges[0] ||
    null;

  if (error) return <div className="error">{error}</div>;
  if (!finding) return <div className="muted">Loading finding…</div>;

  return (
    <div className="stack-gap">
      <div>
        <h1 className="h1">Diff Experience</h1>
        <p className="muted">
          {finding.type.toUpperCase()} · {finding.cweId} · {finding.status} — connected files show
          where this vulnerability was fixed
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
          <div className="muted">
            {finding.file}
            {finding.line ? `:${finding.line}` : ''}
          </div>
          {finding.needsExtraReview && (
            <span className="badge badge-alert">needs extra review</span>
          )}
          {finding.ai && (
            <div className="stack-gap">
              <div className="metric-label">AI triage (advisory)</div>
              <AiConfidenceChips ai={finding.ai} />
              {finding.ai.rationale && <p className="muted">{finding.ai.rationale}</p>}
            </div>
          )}
          {finding.prUrl && (
            <a href={finding.prUrl} target="_blank" rel="noreferrer" className="muted">
              PR: {finding.prUrl}
            </a>
          )}
        </div>
        <div className="panel stack-gap">
          <div className="metric-label">Actions</div>
          <button className="btn" onClick={remediateBundle}>
            Generate fix bundle
          </button>
          <button className="ghost-btn" onClick={remediatePr}>
            Open PR descriptor
          </button>
          <label className="stack-gap">
            <span className="muted">Preview URL (verification)</span>
            <input
              className="input"
              value={verifyUrl}
              onChange={(e) => setVerifyUrl(e.target.value)}
              placeholder="https://your-staging-host/preview"
            />
          </label>
          <button className="ghost-btn" onClick={verify} disabled={!verifyUrl.trim()}>
            Run verification
          </button>
          {msg && <div className="muted">{msg}</div>}
          {verifyResult && <pre className="pre">{JSON.stringify(verifyResult, null, 2)}</pre>}
        </div>
      </div>

      {fileChange && (
        <div className="panel stack-gap">
          <div className="metric-label">What we changed · {fileChange.path}</div>
          <p className="muted">{fileChange.summary || 'Select a file node on the map'}</p>
          {fileChange.unifiedDiff ? (
            <pre className="pre">{fileChange.unifiedDiff}</pre>
          ) : (
            <p className="muted">Generate a fix bundle to see the code diff for this file.</p>
          )}
        </div>
      )}

      {!fileChange && (
        <div className="panel muted">
          Generate a fix bundle to connect this vulnerability to remediated files on the map.
        </div>
      )}

      {finding.projectId && (
        <VariantSolutionsPanel projectId={finding.projectId} findingIds={[finding.id]} />
      )}
    </div>
  );
}
