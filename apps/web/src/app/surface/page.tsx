'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { api, getToken } from '@/lib/api';
import { ProjectRemediationMap } from '@/components/RemediationGraph';

export default function SurfacePage() {
  const router = useRouter();
  const [data, setData] = useState<any>(null);
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);
  const [graph, setGraph] = useState<any>(null);
  const [selected, setSelected] = useState<{ findingId: string; path: string } | null>(null);
  const [diffPreview, setDiffPreview] = useState<any>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    api('/posture')
      .then((p) => {
        setData(p);
        if (p.projects?.[0]) setSelectedProjectId(p.projects[0].id);
      })
      .catch((e) => setError(e.message));
  }, [router]);

  useEffect(() => {
    if (!selectedProjectId || !getToken()) return;
    setGraph(null);
    setSelected(null);
    setDiffPreview(null);
    api(`/projects/${selectedProjectId}/remediation-graph`)
      .then(setGraph)
      .catch((e) => setError(e.message));
  }, [selectedProjectId]);

  function onSelectFindingFile(findingId: string, path: string) {
    setSelected({ findingId, path });
    const hub = graph?.hubs?.find((h: any) => h.finding.id === findingId);
    const change = hub?.fileChanges?.find((f: any) => f.path === path);
    setDiffPreview(change || graph?.diffsByFile?.[path] || null);
  }

  if (error) return <div className="error">{error}</div>;
  if (!data) return <div className="muted">Loading surface…</div>;

  return (
    <div className="stack-gap">
      <div>
        <h1 className="h1">Attack Surface Map</h1>
        <p className="muted">
          Projects → vulnerabilities → files · click a file node to see the fix
        </p>
      </div>

      <div className="panel" style={{ minHeight: 160 }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 28, alignItems: 'flex-start', padding: 12 }}>
          <div className="node">
            <div className="metric-label">Tenant</div>
            <div>{data.tenant?.name || 'Tenant'}</div>
            <div className="ring">{data.postureScore}</div>
          </div>
          <div style={{ alignSelf: 'center', color: 'var(--spectra-text-muted)' }}>—</div>
          {data.projects.map((p: any) => (
            <button
              key={p.id}
              type="button"
              onClick={() => setSelectedProjectId(p.id)}
              className={
                p.openFindings
                  ? `node node-alert${selectedProjectId === p.id ? ' rem-file-selected' : ''}`
                  : `node${selectedProjectId === p.id ? ' rem-file-selected' : ''}`
              }
              style={{ cursor: 'pointer', fontFamily: 'inherit', color: 'inherit' }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 12 }}>
                <span>{p.name}</span>
                {p.openFindings > 0 && <span className="badge badge-alert">{p.openFindings}</span>}
              </div>
              <div className="muted">
                {p.stack.backend} / {p.stack.frontend}
              </div>
              <div className="ring">{Math.max(0, 100 - p.openFindings * 12)}</div>
            </button>
          ))}
          {!data.projects.length && (
            <div className="muted">
              Connect or upload a project to populate the map. <Link href="/upload">Upload</Link>
            </div>
          )}
        </div>
      </div>

      {selectedProjectId && (
        <div className="grid grid-2">
          <div className="stack-gap">
            <div className="metric-label">Vulnerability ↔ files</div>
            {!graph && <div className="muted">Loading remediation graph…</div>}
            {graph && (
              <ProjectRemediationMap
                hubs={graph.hubs.map((h: any) => ({
                  finding: {
                    id: h.finding.id,
                    type: h.finding.type,
                    cweId: h.finding.cweId,
                    severity: h.finding.severity,
                    status: h.finding.status,
                    title: h.finding.title,
                    file: h.finding.file,
                  },
                  fileChanges: h.fileChanges,
                }))}
                selected={selected}
                onSelectFindingFile={onSelectFindingFile}
              />
            )}
          </div>
          <div className="panel stack-gap">
            <div className="metric-label">Selected file change</div>
            {!diffPreview && (
              <p className="muted">Click a file node connected to a vulnerability to inspect the fix.</p>
            )}
            {diffPreview && (
              <>
                <div className="muted">{selected?.path}</div>
                <p>{diffPreview.summary}</p>
                {diffPreview.unifiedDiff ? (
                  <pre className="pre">{diffPreview.unifiedDiff}</pre>
                ) : (
                  <p className="muted">No diff yet — generate a fix bundle for this finding.</p>
                )}
                {selected?.findingId && (
                  <Link className="btn" href={`/findings/${selected.findingId}`}>
                    Open Diff Experience
                  </Link>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
