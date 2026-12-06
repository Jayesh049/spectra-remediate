'use client';

import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { PhaseStatusBadge } from '@/components/platform/PhaseStatusBadge';
import { PartnerBlockersPanel } from '@/components/platform/PartnerBlockersPanel';
import {
  PartnerGatesPanel,
  type PartnerGatesPayload,
} from '@/components/platform/PartnerGatesPanel';

interface Incident {
  id: string;
  title: string;
  status: string;
  chain_score?: number | null;
  chainScore?: number | null;
  created_at?: string;
  createdAt?: string;
  updated_at?: string;
  narrative?: string | null;
}

interface AlertRow {
  id: string;
  title?: string;
  rule_id?: string;
  severity?: string;
  created_at?: string;
  suppressed?: boolean;
}

export default function IncidentsPage() {
  const router = useRouter();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [alerts, setAlerts] = useState<AlertRow[]>([]);
  const [partnerGates, setPartnerGates] = useState<PartnerGatesPayload | null>(null);
  const [phaseStatus, setPhaseStatus] = useState<string | undefined>();
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [title, setTitle] = useState('Correlated probe chain');
  const [error, setError] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    Promise.all([
      api<{
        incidents: Incident[];
        partnerGates?: PartnerGatesPayload;
        phaseStatus?: string;
      }>('/platform/incidents'),
      api<{ alerts: AlertRow[] }>('/platform/alerts'),
    ])
      .then(([inc, al]) => {
        setIncidents(inc.incidents ?? []);
        setPartnerGates(inc.partnerGates ?? null);
        setPhaseStatus(inc.phaseStatus);
        setAlerts((al.alerts ?? []).filter((a) => !a.suppressed));
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load incidents'));
  }, []);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
  }, [router, load]);

  const alertIds = Object.entries(selected)
    .filter(([, on]) => on)
    .map(([id]) => id);

  async function openIncident() {
    setBusy(true);
    setNote('');
    try {
      // Omit free-text narrative so the API runs CONSTELLATE + evidence-checked fallback.
      const r = await api<{
        id?: string;
        incident?: { id: string };
        chainScore?: number;
        clusters?: number;
        signature?: string;
        linkedBy?: unknown;
      }>('/platform/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title: title.trim(),
          alertIds,
        }),
      });
      const id = r.id ?? r.incident?.id;
      const extras = [
        typeof r.chainScore === 'number' ? `chain ${r.chainScore}` : null,
        typeof r.clusters === 'number' ? `${r.clusters} cluster(s)` : null,
      ].filter(Boolean);
      setNote(
        id
          ? `Incident opened${alertIds.length ? ` with ${alertIds.length} alert(s)` : ''}${extras.length ? ` · ${extras.join(' · ')}` : ''}.`
          : 'Incident opened.',
      );
      setSelected({});
      load();
      if (id) router.push(`/incidents/${encodeURIComponent(id)}`);
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">Incidents</h1>
          <p className="muted">CONSTELLATE turns hundreds of alerts into a handful of readable incidents.</p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseStatusBadge phaseId={4} endpointStatus={phaseStatus ?? partnerGates?.phaseStatus} />
          <button type="button" className="ghost-btn btn-small" onClick={load}>
            Refresh
          </button>
        </div>
      </div>

      <PartnerBlockersPanel phaseId={4} />
      <PartnerGatesPanel gates={partnerGates} testId="incidents-partner-gates" />

      {error && <div className="error">{error}</div>}

      {incidents.length === 0 ? (
        <div className="panel muted" data-testid="incidents-empty-howto" style={{ fontSize: 13 }}>
          First run: raise a few alerts, select them below, open an incident. Demo pack:{' '}
          <code>samples/constellate-alert-pack/</code>. Operator guide:{' '}
          <code>docs/ops/console/incidents.md</code>.
        </div>
      ) : null}

      <div className="panel stack-gap" data-testid="incidents-list">
        <div className="metric-label">Correlate worklist</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Title</th>
                <th>Story</th>
                <th>Chain</th>
                <th>Status</th>
                <th>Updated</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {incidents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="muted">
                    No incidents yet — open one below from selected alerts.
                  </td>
                </tr>
              ) : (
                incidents.map((inc) => (
                  <tr key={inc.id}>
                    <td>{inc.title}</td>
                    <td className="muted" style={{ fontSize: 12, maxWidth: 280 }}>
                      {inc.narrative
                        ? `${inc.narrative.slice(0, 96)}${inc.narrative.length > 96 ? '…' : ''}`
                        : '—'}
                    </td>
                    <td className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }}>
                      {inc.chain_score ?? inc.chainScore ?? '—'}
                    </td>
                    <td>
                      <span className="badge">{inc.status}</span>
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {inc.updated_at ?? inc.created_at ?? inc.createdAt ?? '—'}
                    </td>
                    <td>
                      <Link className="ghost-btn btn-small" href={`/incidents/${encodeURIComponent(inc.id)}`}>
                        Open
                      </Link>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="incidents-open-panel">
        <div className="metric-label">Open incident</div>
        <div className="row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <input
            className="input"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            style={{ minWidth: 280 }}
            data-testid="incidents-title"
          />
          <button
            type="button"
            className="primary-btn btn-small"
            disabled={busy || !title.trim()}
            onClick={openIncident}
            data-testid="incidents-open"
          >
            Open incident{alertIds.length ? ` (${alertIds.length} alert${alertIds.length === 1 ? '' : 's'})` : ''}
          </button>
          {note && <span className="muted">{note}</span>}
        </div>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          Select alerts below to attach them on open. Narrative is authored by CONSTELLATE (omit free text).
        </p>
      </div>

      <div className="panel stack-gap" data-testid="incidents-alert-picker">
        <div className="metric-label">Link alerts (optional)</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th style={{ width: 36 }} />
                <th>Alert</th>
                <th>Severity</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {alerts.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    No open alerts to link. Raise one on Runtime alerts first.
                  </td>
                </tr>
              ) : (
                alerts.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <input
                        type="checkbox"
                        checked={Boolean(selected[a.id])}
                        onChange={(e) => setSelected((prev) => ({ ...prev, [a.id]: e.target.checked }))}
                        data-testid={`incident-alert-${a.id}`}
                        aria-label={`Select alert ${a.title ?? a.id}`}
                      />
                    </td>
                    <td>{a.title ?? a.rule_id ?? a.id.slice(0, 12)}</td>
                    <td>
                      <span className="badge">{a.severity ?? '—'}</span>
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {a.created_at ?? '—'}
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
