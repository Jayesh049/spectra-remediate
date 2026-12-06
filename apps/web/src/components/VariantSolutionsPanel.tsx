'use client';

import { useState } from 'react';
import { API_URL, api, getToken } from '@/lib/api';

type Variant = {
  id: string;
  strategyId: string;
  title: string;
  summary: string;
  mlRank: number;
  confidence: number;
  appliedCount: number;
  zipKey: string;
};

type Props = {
  projectId: string;
  findingIds?: string[];
};

export function VariantSolutionsPanel({ projectId, findingIds }: Props) {
  const [variants, setVariants] = useState<Variant[]>([]);
  const [setId, setSetId] = useState<string | null>(null);
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const [verifyReport, setVerifyReport] = useState<any>(null);
  const [busy, setBusy] = useState(false);

  async function generate() {
    setBusy(true);
    setError('');
    setVerifyReport(null);
    setStatus('Generating 3–5 fix variant ZIPs…');
    try {
      const r = await api(`/projects/${projectId}/remediate/variants`, {
        method: 'POST',
        body: JSON.stringify({ findingIds }),
      });
      setSetId(r.setId);
      setVariants(r.variants || []);
      setStatus(`Created ${r.variants?.length || 0} variant ZIP(s). Download each and/or run free local verify.`);
    } catch (e: any) {
      setError(e.message);
      setStatus('');
    } finally {
      setBusy(false);
    }
  }

  async function downloadVariant(v: Variant) {
    const res = await fetch(
      `${API_URL}/variants/download?key=${encodeURIComponent(v.zipKey)}`,
      { headers: { Authorization: `Bearer ${getToken()}` } }
    );
    if (!res.ok) {
      setError('Download failed');
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${v.strategyId}.zip`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function verifyLocal(v: Variant) {
    if (!setId) return;
    setBusy(true);
    setStatus(`Running Newman + ZAP (free) for ${v.strategyId}…`);
    try {
      const r = await api(`/projects/${projectId}/variants/${setId}/verify-local`, {
        method: 'POST',
        body: JSON.stringify({ strategyId: v.strategyId, baseUrl: 'http://127.0.0.1:5050' }),
      });
      setVerifyReport(r.report);
      setStatus('Local verify finished — see Newman/ZAP results below. Burp Community is manual proxy.');
    } catch (e: any) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="panel stack-gap">
      <div className="review-section-head">
        <h2 className="h2 review-kicker">3–5 fix solutions (variants)</h2>
        <button className="btn" type="button" disabled={busy} onClick={generate}>
          Generate variant ZIPs
        </button>
      </div>
      <p className="muted">
        Each option is a separate fixed project ZIP (stack-safe templates + AI/ML rank). Free verify:
        Newman (Postman) + OWASP ZAP. Burp Community = manual proxy on :8080.
      </p>
      {error && <div className="error">{error}</div>}
      {status && <div className="muted">{status}</div>}
      <div className="variant-grid">
        {variants.map((v) => (
          <article key={v.id} className="variant-card">
            <header className="line-review-head">
              <span className="badge badge-ai">#{v.mlRank}</span>
              <span className="badge">AI {(v.confidence * 100).toFixed(0)}%</span>
              <span className="badge badge-success">{v.appliedCount} fix(es)</span>
            </header>
            <h3 className="line-review-title">{v.title}</h3>
            <p className="muted">{v.summary}</p>
            <code className="file-path">{v.strategyId}</code>
            <div className="upload-actions" style={{ marginTop: 10 }}>
              <button className="btn" type="button" onClick={() => downloadVariant(v)}>
                Download ZIP
              </button>
              <button className="ghost-btn" type="button" disabled={busy} onClick={() => verifyLocal(v)}>
                Verify local (Newman+ZAP)
              </button>
            </div>
          </article>
        ))}
      </div>
      {verifyReport && (
        <div className="stack-gap" data-testid="variant-verify-report">
          <div className="metric-label">Local verify report</div>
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
  );
}
