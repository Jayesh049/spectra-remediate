'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';
import { DonutChart, TimelineChart } from '@/components/charts/SimpleCharts';

interface Alert {
  id: string;
  title?: string;
  rule_id?: string;
  severity?: string;
  created_at?: string;
  suppressed?: boolean;
}

export default function AlertsPage() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [title, setTitle] = useState('Suspicious probe');
  const [severity, setSeverity] = useState('high');
  const [filterSeverity, setFilterSeverity] = useState('all');
  const [error, setError] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [detectJson, setDetectJson] = useState(
    JSON.stringify(
      [
        { method: 'GET', path: "/search?q=1' union select", status: 200 },
        { method: 'GET', path: '/', status: 200, ua: 'sqlmap/1.0' },
      ],
      null,
      2,
    ),
  );
  const [detectPersist, setDetectPersist] = useState(true);
  const [detectResult, setDetectResult] = useState('');

  const load = useCallback(() => {
    setLoading(true);
    api<{ alerts: Alert[] }>('/platform/alerts')
      .then((r) => {
        setAlerts(r.alerts ?? []);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load alerts'))
      .finally(() => setLoading(false));
  }, []);

  const severityChart = useMemo(() => {
    const counts = new Map<string, number>();
    for (const a of alerts) {
      const s = (a.severity ?? 'unknown').toLowerCase();
      counts.set(s, (counts.get(s) ?? 0) + 1);
    }
    return [...counts.entries()].map(([name, value]) => ({ name, value }));
  }, [alerts]);

  const timelineChart = useMemo(() => {
    const byDay = new Map<string, number>();
    for (const a of alerts) {
      if (!a.created_at) continue;
      const day = a.created_at.slice(0, 10);
      byDay.set(day, (byDay.get(day) ?? 0) + 1);
    }
    return [...byDay.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, value]) => ({ name, value }));
  }, [alerts]);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
  }, [router, load]);

  async function raiseAlert() {
    setBusy(true);
    setNote('');
    try {
      await api('/platform/alerts', {
        method: 'POST',
        body: JSON.stringify({
          ruleId: 'manual.probe',
          severity,
          title,
        }),
      });
      setNote('Alert recorded.');
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function openIncidentFromSelected() {
    const alertIds = Object.entries(selected)
      .filter(([, on]) => on)
      .map(([id]) => id);
    if (!alertIds.length) return;
    setBusy(true);
    setNote('');
    try {
      const r = await api<{ id?: string; incident?: { id: string } }>('/platform/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title: `From ${alertIds.length} alert${alertIds.length === 1 ? '' : 's'}`,
          alertIds,
        }),
      });
      const id = r.id ?? r.incident?.id;
      setNote(id ? `Incident ${id.slice(0, 12)}… opened.` : 'Incident opened.');
      setSelected({});
      if (id) router.push(`/incidents/${encodeURIComponent(id)}`);
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed to open incident');
    } finally {
      setBusy(false);
    }
  }

  if (loading && alerts.length === 0 && !error) {
    return <RouteSkeleton rows={5} />;
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">Runtime alerts</h1>
          <p className="muted">
            ROUTE-PULSE and ingest-backed signals. High-volume HTTP stays in ClickHouse; this is the control plane.
          </p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseManualHelpButton onClick={openHelp} testId="alerts-help" />
          <button type="button" className="ghost-btn btn-small" onClick={load}>
            Refresh
          </button>
        </div>
      </div>

      <PhaseManual
        content={MANUALS.alerts}
        tip={{ showWhen: !loading && alerts.length === 0, dismissKey: 'empty', variant: 'first-run' }}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="alerts"
      />

      {alerts.length > 0 && (
        <div className="grid grid-2">
          <DonutChart data={severityChart} title="Alerts by severity" />
          <TimelineChart data={timelineChart} title="Alerts by day" />
        </div>
      )}

      <div className="panel stack-gap">
        <div className="metric-label">Raise alert</div>
        <div className="row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <input className="input" value={title} onChange={(e) => setTitle(e.target.value)} style={{ minWidth: 240 }} />
          <select className="input" value={severity} onChange={(e) => setSeverity(e.target.value)} style={{ maxWidth: 140 }}>
            <option value="critical">critical</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
          </select>
          <button type="button" className="primary-btn btn-small" disabled={busy || !title.trim()} onClick={raiseAlert}>
            Raise alert
          </button>
          {note && <span className="muted">{note}</span>}
        </div>
      </div>

      <div className="panel stack-gap" data-testid="alerts-detect">
        <div className="metric-label">Run detect</div>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          Paste privacy-safe runtime events (method / path / status / optional ip / ua) and run runtime detectors.
        </p>
        <textarea
          className="input"
          value={detectJson}
          onChange={(e) => setDetectJson(e.target.value)}
          data-testid="alerts-detect-json"
          rows={6}
          style={{ fontFamily: 'monospace', fontSize: 12, width: '100%' }}
        />
        <div className="row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <label className="row" style={{ gap: 6, alignItems: 'center' }}>
            <input
              type="checkbox"
              checked={detectPersist}
              onChange={(e) => setDetectPersist(e.target.checked)}
              data-testid="alerts-detect-persist"
            />
            <span className="muted" style={{ fontSize: 12 }}>
              Persist hits as alerts
            </span>
          </label>
          <button
            type="button"
            className="primary-btn btn-small"
            disabled={busy}
            data-testid="alerts-detect-run"
            onClick={async () => {
              setBusy(true);
              setNote('');
              setDetectResult('');
              try {
                const events = JSON.parse(detectJson) as unknown;
                if (!Array.isArray(events)) throw new Error('events must be a JSON array');
                const r = await api<{ hits?: unknown[]; created?: unknown[] }>('/platform/alerts/detect', {
                  method: 'POST',
                  body: JSON.stringify({ events, persist: detectPersist }),
                });
                const hitCount = Array.isArray(r.hits) ? r.hits.length : 0;
                const createdCount = Array.isArray(r.created) ? r.created.length : 0;
                setDetectResult(`${hitCount} hit${hitCount === 1 ? '' : 's'} · ${createdCount} created`);
                setNote('Detect finished.');
                if (detectPersist) load();
              } catch (e) {
                setNote(e instanceof Error ? e.message : 'Detect failed');
              } finally {
                setBusy(false);
              }
            }}
          >
            Run detect
          </button>
          {detectResult && (
            <span className="muted" data-testid="alerts-detect-result">
              {detectResult}
            </span>
          )}
        </div>
      </div>

      {error && <div className="error">{error}</div>}

      <div className="panel stack-gap">
        <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <div className="row" style={{ gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
            <div className="metric-label">Alerts</div>
            <label className="row" style={{ gap: 8, alignItems: 'center' }}>
              <span className="muted" style={{ fontSize: 12 }}>
                Severity
              </span>
              <select
                className="input"
                value={filterSeverity}
                onChange={(e) => setFilterSeverity(e.target.value)}
                style={{ maxWidth: 140 }}
                data-testid="alerts-filter-severity"
              >
                <option value="all">all</option>
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
              </select>
            </label>
          </div>
          <button
            type="button"
            className="primary-btn btn-small"
            disabled={busy || !Object.values(selected).some(Boolean)}
            data-testid="alerts-open-incident"
            onClick={openIncidentFromSelected}
          >
            Open incident from selected
          </button>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th />
                <th>Title</th>
                <th>Rule</th>
                <th>Severity</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {alerts.filter((a) => filterSeverity === 'all' || (a.severity ?? '').toLowerCase() === filterSeverity)
                .length === 0 ? (
                <tr>
                  <td colSpan={6} className="muted">
                    No alerts{filterSeverity !== 'all' ? ` at severity ${filterSeverity}` : ''}.
                  </td>
                </tr>
              ) : (
                alerts
                  .filter((a) => filterSeverity === 'all' || (a.severity ?? '').toLowerCase() === filterSeverity)
                  .map((a) => (
                  <tr key={a.id}>
                    <td>
                      <input
                        type="checkbox"
                        checked={Boolean(selected[a.id])}
                        data-testid={`alert-select-${a.id}`}
                        onChange={(e) => setSelected((prev) => ({ ...prev, [a.id]: e.target.checked }))}
                      />
                    </td>
                    <td>{a.title ?? '—'}</td>
                    <td className="muted">{a.rule_id ?? '—'}</td>
                    <td>
                      <span className="badge">{a.severity ?? '—'}</span>
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {a.created_at ?? '—'}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="ghost-btn btn-small"
                        disabled={busy}
                        data-testid={`alert-suppress-${a.id}`}
                        onClick={async () => {
                          setBusy(true);
                          setNote('');
                          try {
                            await api(`/platform/alerts/${encodeURIComponent(a.id)}`, {
                              method: 'PATCH',
                              body: JSON.stringify({ suppressed: true }),
                            });
                            setNote('Alert suppressed.');
                            setSelected((prev) => {
                              const next = { ...prev };
                              delete next[a.id];
                              return next;
                            });
                            load();
                          } catch (e) {
                            setNote(e instanceof Error ? e.message : 'Suppress failed');
                          } finally {
                            setBusy(false);
                          }
                        }}
                      >
                        Suppress
                      </button>
                    </td>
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
