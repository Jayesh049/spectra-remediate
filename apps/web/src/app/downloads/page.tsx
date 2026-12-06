'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { API_URL, api, getToken } from '@/lib/api';
import { RemediationGraph, type FileChange } from '@/components/RemediationGraph';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';

function isVariantSet(bundle: any): boolean {
  const files = bundle?.filesChanged || [];
  return Array.isArray(files) && files.length > 0 && Boolean(files[0]?.strategyId);
}

export default function DownloadsPage() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const [bundles, setBundles] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [activeFindingId, setActiveFindingId] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [status, setStatus] = useState('');
  const [verifyReport, setVerifyReport] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  const refreshBundles = () => {
    setLoading(true);
    api('/bundles')
      .then((r) => setBundles(r.bundles))
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    refreshBundles();
  }, [router]);

  async function openBundle(id: string) {
    setVerifyReport(null);
    setStatus('');
    const r = await api(`/bundles/${id}`);
    setSelected(r.bundle);
    const files = r.bundle.filesChanged || [];
    if (!isVariantSet(r.bundle)) {
      setSelectedPath(files[0]?.path || null);
      const fids = new Set<string>();
      for (const f of files) for (const fid of f.findingIds || []) fids.add(fid);
      const allFindings = await api(`/findings?projectId=${r.bundle.projectId}`);
      const related = allFindings.findings.filter((f: any) => fids.has(f.id) || f.bundleId === id);
      setFindings(related.length ? related : allFindings.findings);
      setActiveFindingId(related[0]?.id || allFindings.findings[0]?.id || null);
    } else {
      setFindings([]);
      setActiveFindingId(null);
      setSelectedPath(null);
    }
  }

  async function downloadAuth(id: string, part?: string) {
    const q = part ? `?part=${part}` : '';
    const res = await fetch(`${API_URL}/bundles/${id}/download${q}`, {
      headers: { Authorization: `Bearer ${getToken()}` },
    });
    if (!res.ok) {
      setError('Download failed');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = part === 'changelog' ? 'SECURITY_CHANGES.md' : 'remediated-project.zip';
    a.click();
    URL.revokeObjectURL(url);
  }

  async function downloadProjectSbom(projectId: string) {
    setError('');
    const res = await fetch(`${API_URL}/security/projects/${encodeURIComponent(projectId)}/sbom`, {
      headers: { Authorization: `Bearer ${getToken()}` },
    });
    if (!res.ok) {
      const body = await res.json().catch(() => null);
      setError(body?.error || 'SBOM download failed');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `project-${projectId.slice(0, 8)}-sbom.cdx.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function downloadVariant(zipKey: string, strategyId: string) {
    const res = await fetch(`${API_URL}/variants/download?key=${encodeURIComponent(zipKey)}`, {
      headers: { Authorization: `Bearer ${getToken()}` },
    });
    if (!res.ok) {
      setError('Variant download failed');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${strategyId}.zip`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function verifyVariant(strategyId: string) {
    if (!selected) return;
    setBusy(true);
    setError('');
    setStatus(`Running Newman + ZAP for ${strategyId}…`);
    try {
      const r = await api(`/projects/${selected.projectId}/variants/${selected.id}/verify-local`, {
        method: 'POST',
        body: JSON.stringify({ strategyId, baseUrl: 'http://127.0.0.1:5050' }),
      });
      setVerifyReport(r.report);
      setStatus('Local verify finished. Burp Community: proxy 127.0.0.1:8080 (manual).');
    } catch (e: any) {
      setError(e.message);
      setStatus('');
    } finally {
      setBusy(false);
    }
  }

  const activeFinding = findings.find((f) => f.id === activeFindingId) || findings[0];
  const fileChanges: FileChange[] = !selected || isVariantSet(selected) ? [] : selected.filesChanged || [];
  const fileChange = fileChanges.find((f) => f.path === selectedPath) || fileChanges[0];
  const variants = selected && isVariantSet(selected) ? selected.filesChanged : [];

  if (loading && bundles.length === 0 && !error) {
    return <RouteSkeleton rows={5} />;
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">Download Center</h1>
          <p className="muted">
            Fixed ZIP · variant solutions · Newman+ZAP verify · SECURITY_CHANGES · audited downloads
          </p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseManualHelpButton onClick={openHelp} testId="downloads-help" />
          <button type="button" className="ghost-btn btn-small" onClick={refreshBundles}>
            Refresh
          </button>
        </div>
      </div>

      <PhaseManual
        content={MANUALS.downloads}
        tip={{ showWhen: !loading && bundles.length === 0, dismissKey: 'empty', variant: 'first-run' }}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="downloads"
      />
      {error && <div className="error">{error}</div>}
      {status && <div className="muted">{status}</div>}
      <div className="grid grid-2">
        <div className="panel">
          <table className="table">
            <thead>
              <tr>
                <th>Bundle</th>
                <th>Type</th>
                <th>Expires</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {bundles.map((b) => {
                const variant = isVariantSet(b);
                return (
                  <tr key={b.id}>
                    <td>
                      <button className="ghost-btn" onClick={() => openBundle(b.id)}>
                        {b.id.slice(0, 10)}…
                      </button>
                    </td>
                    <td className="muted">{variant ? 'variants (3–5)' : 'single ZIP'}</td>
                    <td className="muted">{new Date(b.expiresAt).toLocaleString()}</td>
                    <td>
                      {!variant && (
                        <>
                          <button className="btn" onClick={() => downloadAuth(b.id)}>
                            ZIP
                          </button>{' '}
                          <button className="ghost-btn" onClick={() => downloadAuth(b.id, 'changelog')}>
                            Changelog
                          </button>
                        </>
                      )}
                      {variant && (
                        <button className="btn" onClick={() => openBundle(b.id)}>
                          Open verify
                        </button>
                      )}{' '}
                      <button
                        className="ghost-btn"
                        type="button"
                        onClick={() => downloadProjectSbom(b.projectId)}
                        data-testid={`download-sbom-${b.id}`}
                      >
                        CycloneDX SBOM
                      </button>
                    </td>
                  </tr>
                );
              })}
              {!bundles.length && (
                <tr>
                  <td colSpan={4} className="muted">
                    No bundles yet — upload a sample, then Generate variant ZIPs.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="panel stack-gap">
          <div className="metric-label">Diff preview</div>
          {!selected && <p className="muted">Select a bundle to inspect connected file changes.</p>}
          {selected && isVariantSet(selected) && (
            <p className="muted">This is a multi-variant set — use the cards below to download &amp; verify.</p>
          )}
          {fileChange && (
            <>
              <div className="muted">{fileChange.path}</div>
              <p className="muted">{fileChange.summary}</p>
              <pre className="pre">{fileChange.unifiedDiff}</pre>
            </>
          )}
        </div>
      </div>

      {variants.length > 0 && (
        <div className="panel stack-gap">
          <h2 className="h2 review-kicker">Verification here — Newman + ZAP (free)</h2>
          <p className="muted">
            Click <strong>Verify local</strong> on a variant. Optional Burp Community: set proxy to
            127.0.0.1:8080 and hit the same URLs.
          </p>
          <div className="variant-grid">
            {variants.map((v: any) => (
              <article key={v.id || v.strategyId} className="variant-card">
                <header className="line-review-head">
                  <span className="badge badge-ai">#{v.mlRank}</span>
                  <span className="badge">AI {Math.round((v.confidence || 0) * 100)}%</span>
                </header>
                <h3 className="line-review-title">{v.title}</h3>
                <p className="muted">{v.summary}</p>
                <code className="file-path">{v.strategyId}</code>
                <div className="upload-actions" style={{ marginTop: 10 }}>
                  <button className="btn" type="button" onClick={() => downloadVariant(v.zipKey, v.strategyId)}>
                    Download ZIP
                  </button>
                  <button
                    className="ghost-btn"
                    type="button"
                    disabled={busy}
                    onClick={() => verifyVariant(v.strategyId)}
                  >
                    Verify local (Newman+ZAP)
                  </button>
                </div>
              </article>
            ))}
          </div>
          {verifyReport && (
            <div className="stack-gap" data-testid="verify-report">
              <div className="metric-label">Verify report</div>
              <div className="row" style={{ gap: 24, flexWrap: 'wrap' }}>
                <div className="stack-gap">
                  <div className="metric-label">Result</div>
                  <p style={{ margin: 0 }}>
                    {String(verifyReport.ok ?? verifyReport.passed ?? verifyReport.status ?? '—')}
                  </p>
                </div>
                {verifyReport.tool || verifyReport.runner ? (
                  <div className="stack-gap">
                    <div className="metric-label">Tool</div>
                    <p style={{ margin: 0 }}>{String(verifyReport.tool ?? verifyReport.runner)}</p>
                  </div>
                ) : null}
                {verifyReport.summary ? (
                  <div className="stack-gap" style={{ flex: 1, minWidth: 200 }}>
                    <div className="metric-label">Summary</div>
                    <p style={{ margin: 0 }}>{String(verifyReport.summary)}</p>
                  </div>
                ) : null}
              </div>
              {Array.isArray(verifyReport.failures) && verifyReport.failures.length > 0 ? (
                <ul className="muted">
                  {verifyReport.failures.map((f: unknown, i: number) => (
                    <li key={i}>{typeof f === 'string' ? f : JSON.stringify(f)}</li>
                  ))}
                </ul>
              ) : null}
              <details>
                <summary className="muted" style={{ cursor: 'pointer' }}>
                  Raw report
                </summary>
                <pre className="pre">{JSON.stringify(verifyReport, null, 2)}</pre>
              </details>
            </div>
          )}
        </div>
      )}

      {selected && activeFinding && !isVariantSet(selected) && (
        <div className="panel">
          {findings.length > 1 && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 12 }}>
              {findings.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  className={activeFindingId === f.id ? 'btn' : 'ghost-btn'}
                  onClick={() => {
                    setActiveFindingId(f.id);
                    const match = fileChanges.find((c) => c.findingIds?.includes(f.id));
                    if (match) setSelectedPath(match.path);
                  }}
                >
                  {f.type} · {f.cweId}
                </button>
              ))}
            </div>
          )}
          <RemediationGraph
            finding={{
              id: activeFinding.id,
              type: activeFinding.type,
              cweId: activeFinding.cweId,
              severity: activeFinding.severity,
              status: activeFinding.status,
              title: activeFinding.title,
              file: activeFinding.file,
            }}
            fileChanges={
              fileChanges.filter((c) => c.findingIds?.includes(activeFinding.id)).length
                ? fileChanges.filter((c) => c.findingIds?.includes(activeFinding.id))
                : fileChanges
            }
            selectedPath={selectedPath}
            onSelectFile={setSelectedPath}
          />
          <p className="muted" style={{ marginTop: 12 }}>
            Staging URL check: open the finding → <strong>Run verification</strong>. For Newman+ZAP
            variants, use <Link href="/upload">Upload</Link> → Generate variant ZIPs first.
          </p>
        </div>
      )}
    </div>
  );
}
