'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';
import { SeverityBarChart } from '@/components/charts/SimpleCharts';

interface Verdict {
  id?: string;
  endpoint_id?: string;
  exposure_kind?: string;
  verdict?: string;
  confidence?: number;
  finding_id?: string | null;
}

interface DriftRow {
  id?: string;
  kind?: string;
  detail?: { method?: string; path?: string; detail?: string } | string;
  created_at?: string;
}

interface ProjectRow {
  id: string;
  name?: string;
}

export default function EdgemapPage() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const [projectId, setProjectId] = useState('');
  const [projects, setProjects] = useState<ProjectRow[]>([]);
  const [verdicts, setVerdicts] = useState<Verdict[]>([]);
  const [drift, setDrift] = useState<DriftRow[]>([]);
  const [initialLoading, setInitialLoading] = useState(true);
  const [byPath, setByPath] = useState<Array<{ path: string; count: number }>>([]);
  const [openapiText, setOpenapiText] = useState(
    '{\n  "openapi": "3.0.0",\n  "info": { "title": "demo", "version": "1.0.0" },\n  "paths": {}\n}',
  );
  const [error, setError] = useState('');
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);
  const [ingestKeys, setIngestKeys] = useState<Array<{ id?: string; label?: string; environment?: string; created_at?: string }>>([]);
  const [mintedRaw, setMintedRaw] = useState('');
  const [pulseCount, setPulseCount] = useState(0);
  const [trafficSummary, setTrafficSummary] = useState<{ accepted?: number; paths?: number } | null>(null);
  const [openapiSpecs, setOpenapiSpecs] = useState<Array<{ id?: string; source?: string; version?: string; created_at?: string }>>([]);

  const loadKeys = useCallback(() => {
    api<{ keys: Array<{ id?: string; label?: string; environment?: string; created_at?: string }> }>('/platform/ingest-keys')
      .then((r) => setIngestKeys(r.keys ?? []))
      .catch(() => setIngestKeys([]));
  }, []);

  const loadProjects = useCallback(() => {
    return api<{ projects: ProjectRow[] }>('/projects')
      .then((r) => {
        const list = r.projects ?? [];
        setProjects(list);
        setProjectId((prev) => prev || list[0]?.id || '');
      })
      .catch(() => setProjects([]));
  }, []);

  const load = useCallback(() => {
    if (!projectId.trim()) {
      setVerdicts([]);
      setDrift([]);
      setPulseCount(0);
      setTrafficSummary(null);
      setByPath([]);
      setOpenapiSpecs([]);
      return;
    }
    const pid = encodeURIComponent(projectId.trim());
    api<{ verdicts: Verdict[] }>(`/platform/edgemap?projectId=${pid}`)
      .then((r) => {
        setVerdicts(r.verdicts ?? []);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load edgemap'));
    api<{ drift: DriftRow[] }>(`/platform/edgemap/drift?projectId=${pid}`)
      .then((r) => setDrift(r.drift ?? []))
      .catch(() => setDrift([]));
    api<{ baselines?: unknown[] }>(`/platform/pulse?projectId=${pid}`)
      .then((r) => setPulseCount(Array.isArray(r.baselines) ? r.baselines.length : 0))
      .catch(() => setPulseCount(0));
    api<{ accepted?: number; probedPaths?: string[]; byPath?: Array<{ path: string; count: number }> }>(
      `/platform/traffic/summary?projectId=${pid}&limit=50`,
    )
      .then((r) => {
        const paths = Array.isArray(r.byPath) ? r.byPath : [];
        setByPath(paths.map((row) => ({ path: row.path, count: row.count })));
        setTrafficSummary({
          accepted: r.accepted ?? 0,
          paths: paths.length || (r.probedPaths?.length ?? 0),
        });
      })
      .catch(() => {
        setTrafficSummary(null);
        setByPath([]);
      });
    api<{ specs?: Array<{ id?: string; source?: string; version?: string; created_at?: string }> }>(
      `/platform/openapi?projectId=${pid}`,
    )
      .then((r) => setOpenapiSpecs(r.specs ?? []))
      .catch(() => setOpenapiSpecs([]));
  }, [projectId]);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    loadKeys();
    loadProjects()
      .finally(() => setInitialLoading(false));
  }, [router, loadKeys, loadProjects]);

  useEffect(() => {
    load();
  }, [load]);

  async function compute() {
    if (!projectId.trim()) return;
    setBusy(true);
    setMsg('');
    try {
      let openapi: unknown = null;
      try {
        openapi = JSON.parse(openapiText);
      } catch {
        openapi = null;
      }
      const result = await api<{ driftPersisted?: number; drift?: unknown[] }>('/platform/edgemap/compute', {
        method: 'POST',
        body: JSON.stringify({
          projectId: projectId.trim(),
          files: {},
          openapi,
        }),
      });
      setMsg(
        result.driftPersisted
          ? `Verdict computed · ${result.driftPersisted} drift event(s) persisted.`
          : 'Verdict computed.',
      );
      load();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function uploadOpenapi() {
    if (!projectId.trim()) return;
    setBusy(true);
    setMsg('');
    try {
      const document = JSON.parse(openapiText);
      await api('/platform/openapi', {
        method: 'POST',
        body: JSON.stringify({
          projectId: projectId.trim(),
          source: 'upload',
          document,
        }),
      });
      setMsg('OpenAPI uploaded.');
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'OpenAPI upload failed');
    } finally {
      setBusy(false);
    }
  }

  const pathChartData = useMemo(
    () => byPath.slice(0, 12).map((row) => ({ name: row.path.length > 24 ? `${row.path.slice(0, 22)}…` : row.path, value: row.count })),
    [byPath],
  );

  function driftDetail(row: DriftRow): string {
    if (!row.detail) return '—';
    if (typeof row.detail === 'string') return row.detail;
    const method = row.detail.method ?? '';
    const path = row.detail.path ?? '';
    const detail = row.detail.detail ?? '';
    return [method, path, detail].filter(Boolean).join(' · ');
  }

  if (initialLoading && projects.length === 0 && !error) {
    return <RouteSkeleton rows={5} />;
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">EDGEMAP</h1>
          <p className="muted">Which endpoints exist, which are exposed, and which OpenAPI specs drift from reality.</p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseManualHelpButton onClick={openHelp} testId="edgemap-help" />
          <button type="button" className="ghost-btn btn-small" onClick={load} disabled={!projectId.trim()}>
            Refresh
          </button>
        </div>
      </div>

      <PhaseManual
        content={MANUALS.edgemap}
        tip={{ showWhen: !busy && verdicts.length === 0, dismissKey: 'empty', variant: 'first-run' }}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="edgemap"
      />

      <div
        className="panel row"
        style={{ gap: 24, flexWrap: 'wrap' }}
        data-testid="edgemap-pulse-traffic"
      >
        <div className="stack-gap">
          <div className="metric-label">Pulse baselines</div>
          <p style={{ margin: 0 }} data-testid="edgemap-pulse-count">
            {projectId ? pulseCount : '—'}
          </p>
        </div>
        <div className="stack-gap">
          <div className="metric-label">Traffic summary</div>
          <p style={{ margin: 0 }} data-testid="edgemap-traffic-summary">
            {projectId
              ? trafficSummary
                ? `${trafficSummary.accepted ?? 0} accepted · ${trafficSummary.paths ?? 0} paths`
                : 'unavailable'
              : '—'}
          </p>
        </div>
        <div className="stack-gap">
          <div className="metric-label">OpenAPI specs</div>
          <p style={{ margin: 0 }} data-testid="edgemap-openapi-count">
            {projectId ? openapiSpecs.length : '—'}
          </p>
          {openapiSpecs.length > 0 && (
            <p className="muted" style={{ margin: 0, fontSize: 12 }}>
              {openapiSpecs
                .slice(0, 3)
                .map((s) => s.source ?? s.version ?? s.id?.slice(0, 8) ?? 'spec')
                .join(' · ')}
            </p>
          )}
        </div>
        <button
          type="button"
          className="ghost-btn btn-small"
          disabled={busy || !projectId.trim()}
          data-testid="edgemap-pulse-refresh"
          onClick={async () => {
            if (!projectId.trim()) return;
            setBusy(true);
            setMsg('');
            try {
              await api('/platform/pulse/refresh', {
                method: 'POST',
                body: JSON.stringify({ projectId: projectId.trim() }),
              });
              setMsg('Pulse baselines refreshed.');
              load();
            } catch (e) {
              setMsg(e instanceof Error ? e.message : 'Pulse refresh failed');
            } finally {
              setBusy(false);
            }
          }}
        >
          Refresh pulse
        </button>
      </div>

      {pathChartData.length > 0 && <SeverityBarChart data={pathChartData} />}

      <div className="panel row" style={{ gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
        <label className="muted" htmlFor="edgemap-project">
          Project
        </label>
        <select
          id="edgemap-project"
          className="input"
          value={projectId}
          onChange={(e) => setProjectId(e.target.value)}
          style={{ minWidth: 240 }}
          data-testid="edgemap-project"
        >
          <option value="">Select a project…</option>
          {projects.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name ? `${p.name} (${p.id.slice(0, 8)}…)` : p.id}
            </option>
          ))}
        </select>
        <input
          className="input"
          value={projectId}
          onChange={(e) => setProjectId(e.target.value)}
          placeholder="or paste project uuid"
          style={{ minWidth: 220 }}
          data-testid="edgemap-project-id"
          aria-label="Project id"
        />
        <button
          type="button"
          className="primary-btn btn-small"
          disabled={busy || !projectId.trim()}
          onClick={compute}
          data-testid="edgemap-compute"
        >
          Compute
        </button>
        {msg && <span className="muted">{msg}</span>}
      </div>

      {error && <div className="error">{error}</div>}

      <div className="panel stack-gap">
        <div className="metric-label">Verdicts</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Endpoint</th>
                <th>Verdict</th>
                <th>Exposure</th>
                <th>Confidence</th>
              </tr>
            </thead>
            <tbody>
              {verdicts.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    {projectId.trim() ? 'No verdicts for this project.' : 'Enter a project id and compute.'}
                  </td>
                </tr>
              ) : (
                verdicts.map((v, i) => (
                  <tr key={v.id ?? `${v.endpoint_id}-${i}`}>
                    <td>{v.endpoint_id ?? '—'}</td>
                    <td>
                      <span className="badge">{v.verdict ?? '—'}</span>
                    </td>
                    <td className="muted">{v.exposure_kind ?? '—'}</td>
                    <td>{v.confidence != null ? Math.round(Number(v.confidence) * 100) + '%' : '—'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="edgemap-drift-panel">
        <div className="metric-label">OpenAPI drift events</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Kind</th>
                <th>Detail</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {drift.length === 0 ? (
                <tr>
                  <td colSpan={3} className="muted">
                    No drift rows yet — compute with OpenAPI paths to persist events.
                  </td>
                </tr>
              ) : (
                drift.map((d, i) => (
                  <tr key={d.id ?? i}>
                    <td>
                      <span className="badge" data-testid="drift-kind">
                        {d.kind ?? '—'}
                      </span>
                    </td>
                    <td className="muted">{driftDetail(d)}</td>
                    <td className="muted">{d.created_at ?? '—'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap">
        <div className="metric-label">OpenAPI upload</div>
        <textarea
          className="input"
          value={openapiText}
          onChange={(e) => setOpenapiText(e.target.value)}
          rows={8}
          style={{ width: '100%', fontFamily: 'monospace', fontSize: 12 }}
          data-testid="edgemap-openapi"
        />
        <button type="button" className="ghost-btn btn-small" disabled={busy || !projectId.trim()} onClick={uploadOpenapi}>
          Upload OpenAPI JSON
        </button>
      </div>

      <div className="panel stack-gap" data-testid="edgemap-ingest-keys">
        <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
          <div className="metric-label">Ingest keys (stripped telemetry)</div>
          <button
            type="button"
            className="primary-btn btn-small"
            disabled={busy}
            data-testid="mint-ingest-key"
            onClick={async () => {
              setBusy(true);
              setMintedRaw('');
              try {
                const r = await api<{ rawKey?: string }>('/platform/ingest-keys', {
                  method: 'POST',
                  body: JSON.stringify({ label: 'console', environment: 'dev' }),
                });
                setMintedRaw(r.rawKey ?? '');
                setMsg(r.rawKey ? 'Ingest key minted — copy now; it is shown once.' : 'Key minted.');
                loadKeys();
              } catch (e) {
                setError(e instanceof Error ? e.message : 'Mint failed');
              } finally {
                setBusy(false);
              }
            }}
          >
            Mint key
          </button>
        </div>
        {mintedRaw && (
          <p className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }} data-testid="ingest-raw-key">
            {mintedRaw}
          </p>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Label</th>
                <th>Environment</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {ingestKeys.length === 0 ? (
                <tr>
                  <td colSpan={3} className="muted">
                    No ingest keys yet.
                  </td>
                </tr>
              ) : (
                ingestKeys.map((k, i) => (
                  <tr key={k.id ?? i}>
                    <td>{k.label ?? '—'}</td>
                    <td className="muted">{k.environment ?? '—'}</td>
                    <td className="muted">{k.created_at ?? '—'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
