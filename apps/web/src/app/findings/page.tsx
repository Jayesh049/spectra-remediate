'use client';

import { useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import Link from 'next/link';
import { api, getToken } from '@/lib/api';
import { Suspense } from 'react';
import { AiConfidenceChips } from '@/components/AiConfidenceChips';

function FindingsInner() {
  const router = useRouter();
  const search = useSearchParams();
  const projectId = search.get('projectId') || undefined;
  const [findings, setFindings] = useState<any[]>([]);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    const q = projectId ? `?projectId=${projectId}` : '';
    api(`/findings${q}`)
      .then((r) => setFindings(r.findings))
      .catch((e) => setError(e.message));
  }, [router, projectId]);

  return (
    <div className="stack-gap">
      <div>
        <h1 className="h1">Findings Queue</h1>
        <p className="muted">Normalized SAST/DAST tickets · click for Diff Experience</p>
      </div>
      {error && <div className="error">{error}</div>}
      <div className="panel">
        <table className="table">
          <thead>
            <tr>
              <th>Type</th>
              <th>Severity</th>
              <th>AI</th>
              <th>Title</th>
              <th>File</th>
              <th>Status</th>
              <th>Source</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((f) => (
              <tr
                key={f.id}
                style={{ cursor: 'pointer' }}
                onClick={() => router.push(`/findings/${f.id}`)}
              >
                <td>
                  <Link
                    href={`/findings/${f.id}`}
                    onClick={(e) => e.stopPropagation()}
                    className="finding-link"
                  >
                    {f.type}
                  </Link>
                </td>
                <td>
                  <span className={`badge badge-${f.severity === 'critical' ? 'critical' : 'high'}`}>
                    {f.severity}
                  </span>
                </td>
                <td onClick={(e) => e.stopPropagation()}>
                  <AiConfidenceChips ai={f.ai} compact />
                </td>
                <td>
                  <Link
                    href={`/findings/${f.id}`}
                    onClick={(e) => e.stopPropagation()}
                    className="finding-link"
                  >
                    {f.title}
                  </Link>
                </td>
                <td className="muted">
                  {f.file}
                  {f.line ? `:${f.line}` : ''}
                </td>
                <td>
                  <span className="badge">{f.status}</span>
                </td>
                <td className="muted">{f.source}</td>
              </tr>
            ))}
            {!findings.length && (
              <tr>
                <td colSpan={7} className="muted">
                  No findings — upload a project and run scan.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default function FindingsPage() {
  return (
    <Suspense fallback={<div className="muted">Loading…</div>}>
      <FindingsInner />
    </Suspense>
  );
}
