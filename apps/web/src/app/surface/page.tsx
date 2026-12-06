'use client';

import { useEffect, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import Link from 'next/link';
import { Suspense } from 'react';
import { api, getToken } from '@/lib/api';
import { ProjectRemediationMap } from '@/components/RemediationGraph';

type ExposureCounts = {
  hosts: number;
  applications: number;
  routes: number;
  endpoints: number;
  parameters: number;
  anonymous: number;
  unobserved: number;
};

type ExposureTree = {
  domains: Array<{
    host: string;
    applications: Array<{
      applicationId: string;
      routes: Array<{
        routeTemplate: string;
        endpoints: Array<{
          method: string;
          routeTemplate: string;
          authentication?: string;
          hitCount?: number;
          discoveredBy?: string;
          parameters?: Array<{ name: string; location: string }>;
        }>;
      }>;
    }>;
  }>;
  counts: ExposureCounts;
};

type RecentTraffic = {
  events: Array<{
    id?: string;
    request?: {
      method?: string;
      path?: string;
      host?: string;
      testTraffic?: boolean;
      observedAt?: string;
    };
    response?: { statusCode?: number };
  }>;
};

function SurfacePageInner() {
  const router = useRouter();
  const search = useSearchParams();
  const [data, setData] = useState<any>(null);
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(search.get('projectId'));
  const [graph, setGraph] = useState<any>(null);
  const [selected, setSelected] = useState<{ findingId: string; path: string } | null>(null);
  const [diffPreview, setDiffPreview] = useState<any>(null);
  const [exposure, setExposure] = useState<ExposureTree | null>(null);
  const [recent, setRecent] = useState<RecentTraffic['events']>([]);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    api('/posture')
      .then((p) => {
        setData(p);
        const fromQuery = search.get('projectId');
        if (fromQuery && p.projects?.some((x: any) => x.id === fromQuery)) {
          setSelectedProjectId(fromQuery);
        } else if (!selectedProjectId && p.projects?.[0]) {
          setSelectedProjectId(p.projects[0].id);
        }
      })
      .catch((e) => setError(e.message));
    // selectedProjectId intentionally omitted — only seed once from posture / query
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [router, search]);

  useEffect(() => {
    if (!selectedProjectId || !getToken()) return;
    setGraph(null);
    setSelected(null);
    setDiffPreview(null);
    setExposure(null);
    setRecent([]);
    const q = `?projectId=${encodeURIComponent(selectedProjectId)}`;
    Promise.all([
      api(`/projects/${selectedProjectId}/remediation-graph`).then(setGraph),
      api<ExposureTree>(`/traffic/endpoints${q}`).then(setExposure),
      api<RecentTraffic>(`/traffic/recent${q}&limit=25`).then((r) => setRecent(r.events ?? [])),
    ]).catch((e) => setError(e.message));
  }, [selectedProjectId]);

  function pickProject(id: string) {
    setSelectedProjectId(id);
    const params = new URLSearchParams(search.toString());
    params.set('projectId', id);
    router.replace(`/surface?${params}`);
  }

  function onSelectFindingFile(findingId: string, path: string) {
    setSelected({ findingId, path });
    const hub = graph?.hubs?.find((h: any) => h.finding.id === findingId);
    const change = hub?.fileChanges?.find((f: any) => f.path === path);
    setDiffPreview(change || graph?.diffsByFile?.[path] || null);
  }

  if (error) return <div className="error">{error}</div>;
  if (!data) return <div className="muted">Loading surface…</div>;

  const counts = exposure?.counts;

  return (
    <div className="page-shell stack-gap">
      <div>
        <h1 className="h1">Attack Surface Map</h1>
        <p className="muted">
          Observer exposure (hosts → routes → parameters) plus remediation graph · open from Live counters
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
              onClick={() => pickProject(p.id)}
              className={
                p.openFindings
                  ? `node node-alert${selectedProjectId === p.id ? ' rem-file-selected' : ''}`
                  : `node${selectedProjectId === p.id ? ' rem-file-selected' : ''}`
              }
              style={{ cursor: 'pointer', fontFamily: 'inherit', color: 'inherit' }}
              data-testid={`surface-project-${p.id}`}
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
        <div className="panel stack-gap" data-testid="surface-exposure">
          <div className="metric-label">Observed exposure</div>
          {!exposure && <div className="muted">Loading endpoints…</div>}
          {counts && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16 }}>
              <span className="muted">hosts {counts.hosts}</span>
              <span className="muted">routes {counts.routes}</span>
              <span className="muted">endpoints {counts.endpoints}</span>
              <span className="muted">parameters {counts.parameters}</span>
              <span className="muted">anonymous {counts.anonymous}</span>
              <span className="muted">source-only {counts.unobserved}</span>
            </div>
          )}
          {exposure && exposure.domains.length === 0 && (
            <p className="muted">
              No observer traffic yet. Start a proxy on <Link href={`/live?projectId=${encodeURIComponent(selectedProjectId)}`}>Live</Link> to
              discover hosts and routes.
            </p>
          )}
          {exposure?.domains.map((d) => (
            <div key={d.host} className="stack-gap" style={{ gap: 8 }}>
              <div style={{ fontWeight: 600 }}>{d.host || '(no host)'}</div>
              {d.applications.map((app) =>
                app.routes.map((route) =>
                  route.endpoints.map((ep) => (
                    <div key={`${ep.method}:${route.routeTemplate}:${app.applicationId}`} className="muted" style={{ paddingLeft: 12 }}>
                      <code>
                        {ep.method} {route.routeTemplate}
                      </code>
                      {' · '}
                      {ep.authentication ?? 'auth unknown'}
                      {' · '}
                      hits {ep.hitCount ?? 0}
                      {ep.discoveredBy ? ` · ${ep.discoveredBy}` : ''}
                      {(ep.parameters?.length ?? 0) > 0 && (
                        <div style={{ paddingLeft: 12 }}>
                          params:{' '}
                          {ep.parameters!.map((p) => `${p.location}:${p.name}`).join(', ')}
                        </div>
                      )}
                    </div>
                  ))
                )
              )}
            </div>
          ))}
          {recent.length > 0 && (
            <div className="stack-gap" style={{ gap: 6 }}>
              <div className="metric-label">Recent exchanges</div>
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {recent.slice(0, 15).map((e, i) => {
                  const req = e.request;
                  return (
                    <li key={e.id ?? i} className="muted">
                      <code>
                        {req?.method ?? '?'} {req?.host ?? ''}
                        {req?.path ?? ''}
                      </code>
                      {e.response?.statusCode != null ? ` → ${e.response.statusCode}` : ''}
                      {req?.testTraffic ? ' · test' : ''}
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
        </div>
      )}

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

export default function SurfacePage() {
  return (
    <Suspense fallback={<div className="muted">Loading surface…</div>}>
      <SurfacePageInner />
    </Suspense>
  );
}
