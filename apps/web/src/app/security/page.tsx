'use client';

/**
 * The security findings screen (Phase 1, WP-1.10; scan control and coverage, Phase 1b).
 *
 * One list, ordered by what to look at first, with the filters people actually reach for: what it
 * is, how bad, and whether anyone has decided about it yet. A project can be scanned from here, and
 * the scan says what it read and what it left out, so an empty list is never mistaken for a clean one.
 *
 * Everything from a scan is text, never markup: a finding's title, path and snippet come from a
 * customer repository, so they are rendered as text and nothing in them can run here.
 */

import { Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { API_URL, api, getToken } from '@/lib/api';
import {
  BUCKET_LABEL,
  BUCKET_MEANING,
  BUCKETS,
  CRITICALITY_LABEL,
  KIND_LABEL,
  KINDS,
  SEVERITIES,
  STATUS_LABEL,
  detailOf,
  reasonLine,
  riskClass,
  scoreText,
  shortWhen,
  when,
  type BucketName,
  type Coverage,
  type Criticality,
  type Finding,
  type Project,
  type ScanRecord,
} from '@/lib/security';
import { CoveragePanel } from '@/components/security/CoveragePanel';
import { FindingDrawer } from '@/components/security/FindingDrawer';
import { ChecksPanel } from '@/components/security/ChecksPanel';
import { SanitizersPanel } from '@/components/security/SanitizersPanel';
import { BucketPill } from '@/components/security/RiskPanel';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';
import { SeverityBarChart } from '@/components/charts/SimpleCharts';

const DEFAULT_STATUS = 'open,confirmed';
const ALL_STATUSES = 'open,confirmed,false_positive,accepted_risk,fixed';

function listParam(value: string | null): string[] {
  return (value || '').split(',').map((s) => s.trim()).filter(Boolean);
}

const STATUS_FILTERS = [
  { value: 'open,confirmed', label: 'Needs a decision' },
  { value: 'open', label: 'Open' },
  { value: 'confirmed', label: 'Confirmed' },
  { value: 'false_positive', label: 'Not a problem' },
  { value: 'accepted_risk', label: 'Accepted' },
  { value: 'fixed', label: 'Fixed' },
  { value: 'open,confirmed,false_positive,accepted_risk,fixed', label: 'Everything' },
];

interface ScanResult {
  scan: ScanRecord;
  counts: { total: number; new: number; reopened: number; bySeverity: Record<string, number> };
  coverage: Coverage;
}

function SecurityInner() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const search = useSearchParams();
  const projectId = search.get('projectId') || '';

  const [projects, setProjects] = useState<Project[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [reachEnabled, setReachEnabled] = useState<boolean | undefined>(undefined);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(true);
  const [initialLoading, setInitialLoading] = useState(true);
  // The filters start from the address, so a bar or counter elsewhere can link straight to its findings.
  const [severity, setSeverity] = useState<string[]>(() => listParam(search.get('severity')).filter((s) => (SEVERITIES as readonly string[]).includes(s)));
  const [kind, setKind] = useState(() => search.get('kind') || '');
  const [lifecycle, setLifecycle] = useState(() => search.get('lifecycle') || '');
  const [status, setStatus] = useState(() => search.get('status') || (search.get('lifecycle') ? ALL_STATUSES : DEFAULT_STATUS));
  const [bucket, setBucket] = useState<BucketName[]>(() =>
    listParam(search.get('bucket')).filter((b): b is BucketName => (BUCKETS as readonly string[]).includes(b))
  );
  const [selected, setSelected] = useState<Finding | null>(null);
  const [criticalityNotice, setCriticalityNotice] = useState('');
  const [savingCriticality, setSavingCriticality] = useState(false);

  const [lastScan, setLastScan] = useState<ScanRecord | null>(null);
  const [recentScans, setRecentScans] = useState<ScanRecord[]>([]);
  const [scanDetail, setScanDetail] = useState<{ id: string; findingCount: number; status: string } | null>(null);
  const [scanDetailBusy, setScanDetailBusy] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [downloadingSbom, setDownloadingSbom] = useState(false);
  const [scanNotice, setScanNotice] = useState('');
  const [previewFiles, setPreviewFiles] = useState(
    '{\n  "app.js": "app.get(\'/u\', (req, res) => res.send(req.query.q));\\n"\n}',
  );
  const [previewBusy, setPreviewBusy] = useState(false);
  const [previewResult, setPreviewResult] = useState('');

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const put = (key: string, value: string) => (value ? params.set(key, value) : params.delete(key));
    put('severity', severity.join(','));
    put('kind', kind);
    put('status', status === DEFAULT_STATUS ? '' : status);
    put('bucket', bucket.join(','));
    put('lifecycle', lifecycle);
    const next = params.toString();
    if (next !== window.location.search.replace(/^\?/, '')) window.history.replaceState(null, '', `/security${next ? `?${next}` : ''}`);
  }, [severity, kind, status, bucket, lifecycle]);

  const setProject = (id: string) => {
    const params = new URLSearchParams(window.location.search);
    if (id) params.set('projectId', id);
    else params.delete('projectId');
    setScanNotice('');
    router.replace(`/security${params.toString() ? `?${params}` : ''}`);
  };

  const load = useCallback(() => {
    const params = new URLSearchParams();
    if (projectId) params.set('projectId', projectId);
    if (status) params.set('status', status);
    if (severity.length) params.set('severity', severity.join(','));
    if (kind) params.set('kind', kind);
    if (bucket.length) params.set('bucket', bucket.join(','));
    if (lifecycle) params.set('lifecycle', lifecycle);
    // Phase 2: bucket first, then score; findings not scored yet come last.
    params.set('sort', 'risk');

    setBusy(true);
    api<{ findings: Finding[]; reachEnabled?: boolean }>(`/security/findings?${params.toString()}`)
      .then((r) => {
        setFindings(r.findings);
        if (typeof r.reachEnabled === 'boolean') setReachEnabled(r.reachEnabled);
        setError('');
      })
      .catch((e) => setError(e.message))
      .finally(() => {
        setBusy(false);
        setInitialLoading(false);
      });
  }, [projectId, status, severity, kind, bucket, lifecycle]);

  const loadProjects = useCallback(() => {
    api<{ projects: Project[] }>('/projects')
      .then((r) => setProjects(r.projects))
      .catch(() => setProjects([]));
  }, []);

  const loadLastScan = useCallback(() => {
    if (!projectId) {
      setLastScan(null);
      setRecentScans([]);
      setScanDetail(null);
      return;
    }
    api<{ scans: ScanRecord[] }>(`/security/scans?projectId=${encodeURIComponent(projectId)}&limit=5`)
      .then((r) => {
        setRecentScans(r.scans);
        setLastScan(r.scans[0] ?? null);
      })
      .catch(() => {
        setRecentScans([]);
        setLastScan(null);
      });
  }, [projectId]);

  async function openScanDetail(scanId: string) {
    setScanDetailBusy(true);
    try {
      const r = await api<{ scan: ScanRecord; findings: Finding[] }>(`/security/scans/${encodeURIComponent(scanId)}`);
      setScanDetail({ id: r.scan.id, findingCount: r.findings.length, status: r.scan.status });
      setLastScan(r.scan);
    } catch (e) {
      setScanNotice(e instanceof Error ? e.message : 'Could not load that scan.');
    } finally {
      setScanDetailBusy(false);
    }
  }

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
  }, [router, load]);

  useEffect(() => {
    if (getToken()) loadProjects();
  }, [loadProjects]);

  useEffect(() => {
    if (getToken()) loadLastScan();
  }, [loadLastScan]);

  async function scanProject() {
    if (!projectId) return;
    setScanning(true);
    setScanNotice('');
    try {
      const result = await api<ScanResult>(`/security/projects/${projectId}/scan`, { method: 'POST', body: JSON.stringify({}) });
      const { total, new: fresh, reopened } = result.counts;
      setScanNotice(
        `Scan finished: ${total} finding${total === 1 ? '' : 's'}, ${fresh} new${reopened ? `, ${reopened} back after a fix` : ''}.`
      );
      setLastScan({ ...result.scan, stats: { ...result.scan.stats, coverage: result.coverage } });
      load();
    } catch (e) {
      setScanNotice(e instanceof Error ? e.message : 'The scan did not run.');
    } finally {
      setScanning(false);
    }
  }

  async function downloadSbom() {
    if (!projectId) return;
    setDownloadingSbom(true);
    setError('');
    try {
      const path = lastScan ? `/security/scans/${encodeURIComponent(lastScan.id)}/sbom` : `/security/projects/${encodeURIComponent(projectId)}/sbom`;
      const res = await fetch(`${API_URL}${path}`, { headers: { Authorization: `Bearer ${getToken()}` } });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        throw new Error(body?.error || 'Could not download CycloneDX SBOM');
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      const slug = (projectName || 'project').toLowerCase().replace(/[^a-z0-9._-]+/g, '-');
      a.download = `${slug}-sbom.cdx.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not download CycloneDX SBOM');
    } finally {
      setDownloadingSbom(false);
    }
  }

  /**
   * How much the project matters. It scales every score in the project and never changes a bucket,
   * so the list re-orders within each bucket.
   */
  async function changeCriticality(next: Criticality) {
    if (!projectId) return;
    setSavingCriticality(true);
    setCriticalityNotice('');
    try {
      const result = await api<{ project: Project; rescored: { findings: number; bucketsChanged: number } }>(`/projects/${projectId}/criticality`, {
        method: 'PUT',
        body: JSON.stringify({ criticality: next }),
      });
      const n = result.rescored.findings;
      setCriticalityNotice(
        `Criticality set to ${CRITICALITY_LABEL[next]}: ${n} finding${n === 1 ? '' : 's'} re-scored; the order within each bucket changed, the buckets did not.`
      );
      loadProjects();
      load();
    } catch (e) {
      const message = e instanceof Error ? e.message : '';
      setCriticalityNotice(message === 'Forbidden' ? 'Only owners, admins and developers can change criticality.' : message || 'Criticality was not changed.');
    } finally {
      setSavingCriticality(false);
    }
  }

  const counts = useMemo(() => {
    const out: Record<string, number> = {};
    for (const f of findings) out[f.severity] = (out[f.severity] ?? 0) + 1;
    return out;
  }, [findings]);

  const bucketCounts = useMemo(() => {
    const out: Partial<Record<BucketName, number>> = {};
    for (const f of findings) if (f.riskV2) out[f.riskV2.bucket] = (out[f.riskV2.bucket] ?? 0) + 1;
    return out;
  }, [findings]);

  const project = projects.find((p) => p.id === projectId);
  const projectName = project?.name;
  const coverage = lastScan?.stats?.coverage;
  const severityChartData = SEVERITIES.filter((s) => counts[s])
    .map((s) => ({ name: s, value: counts[s] }));

  if (initialLoading && findings.length === 0 && !error) {
    return <RouteSkeleton rows={6} />;
  }

  return (
    <div className="page-shell stack-gap">
      <header className="page-head">
        <div>
          <div className="kicker">Detect</div>
          <h1 className="h1">Security findings</h1>
          <p className="muted" style={{ margin: 0 }}>
            Code, secrets and dependencies{projectName ? ` in ${projectName}` : ''}, in the order worth looking at.{' '}
            <span data-testid="finding-count">{findings.length}</span> shown
            {Object.keys(counts).length ? `: ${SEVERITIES.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`).join(', ')}` : ''}.
          </p>
        </div>

        <div className="filter-field" style={{ flexWrap: 'wrap', alignItems: 'center', gap: 8 }} role="group" aria-label="Scan a project">
          <PhaseManualHelpButton onClick={openHelp} testId="security-help" />
          <label className="filter-field">
            <span>Project</span>
            <select value={projectId} onChange={(e) => setProject(e.target.value)} data-testid="project-select">
              <option value="">All projects</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          {projectId && (
            <label className="filter-field" title="How important this project is to the business. It raises or lowers every score in the project, never the bucket.">
              <span>Criticality</span>
              <select
                value={project?.criticality ?? 2}
                onChange={(e) => changeCriticality(Number(e.target.value) as Criticality)}
                disabled={savingCriticality}
                data-testid="criticality-select"
              >
                {([1, 2, 3] as Criticality[]).map((c) => (
                  <option key={c} value={c}>
                    {CRITICALITY_LABEL[c]}
                  </option>
                ))}
              </select>
            </label>
          )}
          <button
            type="button"
            className="btn btn-primary"
            onClick={scanProject}
            disabled={!projectId || scanning}
            title={projectId ? 'Scan the uploaded source of this project' : 'Choose a project to scan'}
            data-testid="scan-button"
          >
            {scanning ? 'Scanning…' : 'Scan project'}
          </button>
          <button
            type="button"
            className="ghost-btn"
            onClick={downloadSbom}
            disabled={!projectId || downloadingSbom}
            title={projectId ? 'Download CycloneDX 1.5 JSON SBOM with linked dependency vulnerabilities' : 'Choose a project first'}
            data-testid="download-sbom-button"
          >
            {downloadingSbom ? 'Exporting SBOM…' : 'Download CycloneDX SBOM'}
          </button>
        </div>
      </header>

      {scanNotice && (
        <p className="notice" role="status" data-testid="scan-notice" style={{ margin: 0 }}>
          {scanNotice}
        </p>
      )}
      {criticalityNotice && (
        <p className="notice" role="status" data-testid="criticality-notice" style={{ margin: 0 }}>
          {criticalityNotice}
        </p>
      )}
      {error && <div className="error">{error}</div>}

      <PhaseManual
        content={MANUALS.security}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="security"
      />

      {severityChartData.length > 0 && <SeverityBarChart data={severityChartData} />}

      {coverage && <CoveragePanel coverage={coverage} summary={lastScan?.stats?.coverageSummary} scannedAt={when(lastScan?.finishedAt ?? lastScan?.createdAt)} />}

      {projectId && recentScans.length > 0 && (
        <div className="panel stack-gap" data-testid="scan-history">
          <div className="metric-label">Recent scans</div>
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {recentScans.map((s) => (
              <li key={s.id} className="muted">
                <button
                  type="button"
                  className="ghost-btn btn-small"
                  data-testid={`scan-history-${s.id}`}
                  disabled={scanDetailBusy}
                  onClick={() => void openScanDetail(s.id)}
                  title="Load this scan’s findings count via GET /security/scans/:id"
                >
                  {s.status} · {shortWhen(s.finishedAt ?? s.createdAt)} · {s.trigger}
                </button>
              </li>
            ))}
          </ul>
          {scanDetail && (
            <p className="muted" style={{ margin: 0 }} data-testid="scan-detail">
              Scan {scanDetail.id.slice(0, 8)}… · {scanDetail.status} · {scanDetail.findingCount} finding
              {scanDetail.findingCount === 1 ? '' : 's'} in that run
            </p>
          )}
        </div>
      )}

      <div className="panel stack-gap" data-testid="preview-pr">
        <div className="metric-label">Preview PR feedback</div>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          Dry-run pull-request analysis against the project baseline (pasted path→contents map).
        </p>
        <textarea
          className="input"
          rows={5}
          value={previewFiles}
          onChange={(e) => setPreviewFiles(e.target.value)}
          data-testid="preview-pr-files"
          style={{ fontFamily: 'monospace', fontSize: 12, width: '100%' }}
        />
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <button
            type="button"
            className="ghost-btn btn-small"
            disabled={!projectId || previewBusy}
            data-testid="preview-pr-run"
            onClick={async () => {
              if (!projectId) return;
              setPreviewBusy(true);
              setPreviewResult('');
              try {
                const files = JSON.parse(previewFiles) as Record<string, string>;
                if (!files || typeof files !== 'object' || Array.isArray(files)) {
                  throw new Error('files must be a JSON object of path → contents');
                }
                const r = await api<{ feedback?: { summary?: string; newFindings?: unknown[]; findings?: unknown[] } }>(
                  `/security/projects/${encodeURIComponent(projectId)}/preview-pr`,
                  { method: 'POST', body: JSON.stringify({ files }) },
                );
                const fb = r.feedback ?? {};
                const n = Array.isArray(fb.newFindings)
                  ? fb.newFindings.length
                  : Array.isArray(fb.findings)
                    ? fb.findings.length
                    : 0;
                setPreviewResult(fb.summary ?? `Preview done · ${n} finding(s) in feedback.`);
              } catch (e) {
                setPreviewResult(e instanceof Error ? e.message : 'Preview failed');
              } finally {
                setPreviewBusy(false);
              }
            }}
          >
            Run preview-PR
          </button>
          {previewResult && (
            <span className="muted" data-testid="preview-pr-result">
              {previewResult}
            </span>
          )}
        </div>
      </div>

      <ChecksPanel />

      <SanitizersPanel projectId={projectId} />

      <section className="panel panel-tight">
        <div className="filters" style={{ borderBottom: '1px solid var(--spectra-border)' }}>
          <div className="filter-field">
            <span>Kind</span>
            <div className="segmented" role="group" aria-label="Kind">
              {KINDS.map((k) => (
                <button key={k.value || 'all'} type="button" aria-pressed={kind === k.value} onClick={() => setKind(k.value)}>
                  {k.label}
                </button>
              ))}
            </div>
          </div>

          <label className="filter-field">
            <span>Status</span>
            <select value={status} onChange={(e) => setStatus(e.target.value)}>
              {!STATUS_FILTERS.some((s) => s.value === status) && <option value={status}>{status.split(',').map((s) => STATUS_LABEL[s as keyof typeof STATUS_LABEL] ?? s).join(', ')}</option>}
              {STATUS_FILTERS.map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label}
                </option>
              ))}
            </select>
          </label>

          <div className="filter-field" role="group" aria-label="Priority" data-testid="bucket-filter">
            <span>Priority</span>
            {BUCKETS.map((b) => {
              const on = bucket.includes(b);
              return (
                <button
                  key={b}
                  type="button"
                  className="chip"
                  aria-pressed={on}
                  title={BUCKET_MEANING[b]}
                  data-bucket={b}
                  onClick={() => setBucket(on ? bucket.filter((x) => x !== b) : [...bucket, b])}
                >
                  <span>{BUCKET_LABEL[b]}</span>
                  {bucketCounts[b] ? <span className="mono">{bucketCounts[b]}</span> : null}
                </button>
              );
            })}
          </div>

          <div className="filter-field">
            <span>Severity</span>
            {SEVERITIES.map((s) => {
              const on = severity.includes(s);
              return (
                <button
                  key={s}
                  type="button"
                  className="chip"
                  aria-pressed={on}
                  onClick={() => setSeverity(on ? severity.filter((x) => x !== s) : [...severity, s])}
                >
                  <span className={`sev sev-${s}`}>{s}</span>
                  {counts[s] ? <span className="mono">{counts[s]}</span> : null}
                </button>
              );
            })}
          </div>

          {lifecycle && (
            <button type="button" className="chip chip-on" onClick={() => setLifecycle('')} title="Clear this filter" data-testid="lifecycle-filter">
              Lifecycle: {listParam(lifecycle).map((s) => s.replace(/_/g, ' ')).join(', ')} ×
            </button>
          )}

          <button type="button" className="btn btn-small" onClick={load} disabled={busy} style={{ marginLeft: 'auto' }}>
            {busy ? 'Loading' : 'Refresh'}
          </button>
        </div>

        <div className="table-wrap">
          <table className="table" data-testid="findings-table">
            <thead>
              <tr>
                <th>Priority</th>
                <th>Severity</th>
                <th>Finding</th>
                <th>Where</th>
                <th>Status</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {busy && !findings.length &&
                [0, 1, 2].map((row) => (
                  <tr key={`loading-${row}`} aria-hidden="true" data-loading="true">
                    <td colSpan={6}>
                      <div className="skeleton" style={{ width: `${70 - row * 15}%` }} />
                    </td>
                  </tr>
                ))}
              {findings.map((f) => (
                <tr
                  key={f.id}
                  onClick={() => setSelected(f)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelected(f);
                    }
                  }}
                  tabIndex={0}
                  data-selected={selected?.id === f.id}
                  style={{ cursor: 'pointer' }}
                >
                  <td title={reasonLine(f)}>
                    {f.riskV2 ? (
                      <div className="priority-cell">
                        <BucketPill bucket={f.riskV2.bucket} />
                        <span className="priority-score">{scoreText(f.riskV2.score)}</span>
                      </div>
                    ) : (
                      <div className={`risk ${riskClass(f)}`}>
                        <span className="risk-value">{f.risk?.score ?? '-'}</span>
                        <span className="risk-bar">
                          <span style={{ width: `${Math.max(0, Math.min(100, f.risk?.score ?? 0))}%` }} />
                        </span>
                      </div>
                    )}
                  </td>
                  <td>
                    <span className={`sev sev-${f.severity}`}>{f.severity}</span>
                  </td>
                  <td>
                    <div className="row-title">{f.title}</div>
                    <div className="muted" style={{ fontSize: 12 }}>
                      {KIND_LABEL[f.kind] ?? f.kind} · <span className="mono">{detailOf(f)}</span>
                    </div>
                    {f.riskV2 && f.riskV2.reasons.length > 0 && (
                      <div className="muted" style={{ fontSize: 12 }} data-testid="risk-reasons">
                        {f.riskV2.reasons.join('; ')}
                      </div>
                    )}
                  </td>
                  <td className="mono">
                    {f.occurrence?.path ?? '-'}
                    {f.occurrence?.startLine ? `:${f.occurrence.startLine}` : ''}
                  </td>
                  <td>
                    <span className={`pill pill-${f.status}`}>{STATUS_LABEL[f.status]}</span>
                  </td>
                  <td className="muted" style={{ whiteSpace: 'nowrap' }} title={when(f.lastSeenAt)}>
                    {shortWhen(f.lastSeenAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!findings.length && !busy && (
            <div className="empty">
              <strong>Nothing here</strong>
              <span>
                {projectId && !lastScan
                  ? 'This project has not been scanned yet. Scan it with the button above.'
                  : 'Either the filters are narrow, or the scan found nothing to report in them.'}
              </span>
            </div>
          )}
        </div>
      </section>

      {selected && (
        <FindingDrawer
          finding={selected}
          reachEnabled={reachEnabled}
          onClose={() => setSelected(null)}
          onChanged={(finding) => {
            setSelected(finding);
            load();
          }}
        />
      )}
    </div>
  );
}

export default function SecurityPage() {
  return (
    <Suspense fallback={<div className="muted">Loading</div>}>
      <SecurityInner />
    </Suspense>
  );
}
