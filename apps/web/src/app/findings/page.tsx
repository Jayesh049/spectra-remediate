'use client';

import { Suspense, useEffect, useMemo, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import Link from 'next/link';
import { api, getToken } from '@/lib/api';
import { AiConfidenceChips } from '@/components/AiConfidenceChips';
import { SEVERITIES } from '@/lib/security';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';

type QueueFinding = {
  id: string;
  projectId: string;
  type: string;
  severity: string;
  title: string;
  file: string | null;
  line: number | null;
  status: string;
  source: string;
  ai?: unknown;
};
type ProjectRow = { id: string; name: string };

const SEVERITY_RANK: Record<string, number> = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
const STATUSES = ['open', 'verification_failed', 'bundle_ready', 'pr_opened', 'verified_fixed', 'dismissed'];

function bySeverityThenPlace(a: QueueFinding, b: QueueFinding): number {
  return (
    (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
    (a.file ?? '').localeCompare(b.file ?? '') ||
    (a.line ?? 0) - (b.line ?? 0)
  );
}

function severitySummary(rows: QueueFinding[]): string {
  return SEVERITIES.map((s) => [s, rows.filter((f) => f.severity === s).length] as const)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${n} ${s}`)
    .join(' · ');
}

function FindingsInner() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const search = useSearchParams();
  const projectId = search.get('projectId') || '';
  const severity = search.get('severity') || '';
  const status = search.get('status') || '';
  const q = search.get('q') || '';
  const [text, setText] = useState(q);
  const [findings, setFindings] = useState<QueueFinding[]>([]);
  const [projects, setProjects] = useState<ProjectRow[]>([]);
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const setParam = (key: string, value: string) => {
    const params = new URLSearchParams(search.toString());
    if (value) params.set(key, value);
    else params.delete(key);
    router.replace(`/findings${params.toString() ? `?${params}` : ''}`);
  };

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    api<{ projects: ProjectRow[] }>('/projects')
      .then((r) => setProjects(r.projects))
      .catch(() => setProjects([]));
  }, [router]);

  useEffect(() => {
    if (!getToken()) return;
    const params = new URLSearchParams();
    if (projectId) params.set('projectId', projectId);
    if (severity) params.set('severity', severity);
    if (status) params.set('status', status);
    setLoading(true);
    api<{ findings: QueueFinding[] }>(`/findings${params.toString() ? `?${params}` : ''}`)
      .then((r) => {
        setFindings(r.findings);
        setError('');
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, [projectId, severity, status]);

  useEffect(() => {
    const timer = setTimeout(() => {
      if (text.trim() !== q) setParam('q', text.trim());
    }, 250);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);

  const groups = useMemo(() => {
    const needle = q.toLowerCase();
    const shown = needle
      ? findings.filter((f) => [f.title, f.type, f.file ?? '', f.status].some((v) => v.toLowerCase().includes(needle)))
      : findings;
    const names = new Map(projects.map((p) => [p.id, p.name]));
    const byProject = new Map<string, QueueFinding[]>();
    for (const f of shown) byProject.set(f.projectId, [...(byProject.get(f.projectId) ?? []), f]);
    return [...byProject.entries()]
      .map(([id, rows]) => {
        const byType = new Map<string, QueueFinding[]>();
        for (const f of rows) byType.set(f.type, [...(byType.get(f.type) ?? []), f]);
        return {
          id,
          name: names.get(id) ?? id,
          rows,
          types: [...byType.entries()]
            .map(([type, list]) => ({ type, rows: list.sort(bySeverityThenPlace) }))
            .sort((a, b) => bySeverityThenPlace(a.rows[0], b.rows[0]) || a.type.localeCompare(b.type)),
        };
      })
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [findings, projects, q]);

  const shownCount = groups.reduce((n, g) => n + g.rows.length, 0);
  const toggle = (key: string) => setCollapsed((c) => ({ ...c, [key]: !c[key] }));

  if (loading && findings.length === 0 && !error) {
    return <RouteSkeleton rows={6} />;
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">Findings Queue</h1>
          <p className="muted">By project, then by kind of vulnerability. Click a finding for its remediation map and diff.</p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseManualHelpButton onClick={openHelp} testId="findings-help" />
        </div>
      </div>

      <PhaseManual
        content={MANUALS.findings}
        tip={{ showWhen: !loading && findings.length === 0, dismissKey: 'empty', variant: 'first-run' }}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="findings"
      />

      {error && <div className="error">{error}</div>}

      <div className="panel filter-field" data-testid="findings-filters">
        <label className="filter-field">
          <span>Project</span>
          <select value={projectId} onChange={(e) => setParam('projectId', e.target.value)} data-testid="findings-project">
            <option value="">All projects</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
        <label className="filter-field">
          <span>Severity</span>
          <select value={severity} onChange={(e) => setParam('severity', e.target.value)} data-testid="findings-severity">
            <option value="">Any</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label className="filter-field">
          <span>Status</span>
          <select value={status} onChange={(e) => setParam('status', e.target.value)} data-testid="findings-status">
            <option value="">Any</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {s.replace(/_/g, ' ')}
              </option>
            ))}
          </select>
        </label>
        <input
          className="input"
          style={{ flex: 1, minWidth: 200 }}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Search title, kind, file or status"
          data-testid="findings-search"
        />
        <span className="muted">
          {loading ? 'Loading…' : `${shownCount} finding${shownCount === 1 ? '' : 's'} in ${groups.length} project${groups.length === 1 ? '' : 's'}`}
        </span>
      </div>

      {!loading && !groups.length && (
        <div className="panel muted">
          {findings.length ? 'Nothing matches these filters.' : 'No findings. Upload a project and run a scan.'}
        </div>
      )}

      {groups.map((g) => (
        <section className="panel stack-gap" key={g.id} data-testid="findings-project-group">
          <button type="button" className="ghost-btn" style={{ textAlign: 'left' }} onClick={() => toggle(g.id)} aria-expanded={!collapsed[g.id]}>
            <strong>{collapsed[g.id] ? '▸' : '▾'} {g.name}</strong>{' '}
            <span className="muted">
              {g.rows.length} finding{g.rows.length === 1 ? '' : 's'} · {severitySummary(g.rows)}
            </span>
          </button>
          {!collapsed[g.id] &&
            g.types.map((t) => {
              const key = `${g.id}:${t.type}`;
              return (
                <div key={key} className="stack-gap" data-testid="findings-type-group">
                  <button type="button" className="ghost-btn" style={{ textAlign: 'left' }} onClick={() => toggle(key)} aria-expanded={!collapsed[key]}>
                    {collapsed[key] ? '▸' : '▾'} <span className="mono">{t.type}</span>{' '}
                    <span className="muted">
                      {t.rows.length} · {severitySummary(t.rows)}
                    </span>
                  </button>
                  {!collapsed[key] && (
                    <table className="table">
                      <thead>
                        <tr>
                          <th>Severity</th>
                          <th>AI</th>
                          <th>Title</th>
                          <th>File</th>
                          <th>Status</th>
                          <th>Source</th>
                        </tr>
                      </thead>
                      <tbody>
                        {t.rows.map((f) => (
                          <tr key={f.id} style={{ cursor: 'pointer' }} onClick={() => router.push(`/findings/${f.id}`)}>
                            <td>
                              <span className={`sev sev-${f.severity}`}>{f.severity}</span>
                            </td>
                            <td onClick={(e) => e.stopPropagation()}>
                              <AiConfidenceChips ai={f.ai as any} compact />
                            </td>
                            <td>
                              <Link href={`/findings/${f.id}`} onClick={(e) => e.stopPropagation()} className="finding-link">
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
                      </tbody>
                    </table>
                  )}
                </div>
              );
            })}
        </section>
      ))}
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
