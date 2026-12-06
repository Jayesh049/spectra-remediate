'use client';

import Link from 'next/link';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { useParams, useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { PhaseStatusBadge } from '@/components/platform/PhaseStatusBadge';
import { PartnerBlockersPanel } from '@/components/platform/PartnerBlockersPanel';
import {
  PartnerGatesPanel,
  type PartnerGatesPayload,
} from '@/components/platform/PartnerGatesPanel';
import {
  entityLabel,
  formatLinkedBy,
  narrativeParts,
  uniqueWhyEntities,
} from '@/lib/constellateUi';

interface Incident {
  id: string;
  title: string;
  status: string;
  narrative?: string | null;
  summary?: string | null;
  chain_score?: number | null;
  chainScore?: number | null;
  created_at?: string;
  createdAt?: string;
  updated_at?: string;
}

interface LinkedAlert {
  id: string;
  title?: string;
  rule_id?: string;
  severity?: string;
  suppressed?: boolean;
  created_at?: string;
  project_id?: string | null;
  linked_by?: string | null;
}

interface FeedbackRow {
  id: string;
  kind: string;
  created_by?: string;
  created_at?: string;
  payload?: unknown;
}

interface EntityRow {
  id: string;
  kind: string;
  key?: string | null;
  value?: string | null;
  label?: string | null;
  is_stop?: boolean;
  meta?: { stop?: boolean } | null;
}

const STATUSES = ['open', 'investigating', 'contained', 'closed'] as const;
const FEEDBACK = ['merge', 'split', 'benign', 'confirmed', 'stop_entity'] as const;

export default function IncidentDetailPage() {
  const router = useRouter();
  const params = useParams<{ id: string }>();
  const id = params?.id ?? '';
  const [incident, setIncident] = useState<Incident | null>(null);
  const [alerts, setAlerts] = useState<LinkedAlert[]>([]);
  const [feedback, setFeedback] = useState<FeedbackRow[]>([]);
  const [partnerGates, setPartnerGates] = useState<PartnerGatesPayload | null>(null);
  const [phaseStatus, setPhaseStatus] = useState<string | undefined>();
  const [entities, setEntities] = useState<EntityRow[]>([]);
  const [error, setError] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [splitA, setSplitA] = useState('');
  const [splitB, setSplitB] = useState('');
  const [stopKey, setStopKey] = useState('');
  const [stopKind, setStopKind] = useState('ip');
  const [attachAlertId, setAttachAlertId] = useState('');
  const [graphStart, setGraphStart] = useState<string | null>(null);
  const [neighborhood, setNeighborhood] = useState<Array<{ entityId?: string; depth?: number }>>([]);
  const [graphNote, setGraphNote] = useState('');
  const [maxDepth, setMaxDepth] = useState(2);
  const [fanout, setFanout] = useState(10);

  const load = useCallback(() => {
    if (!id) return;
    Promise.all([
      api<{
        incident: Incident;
        alerts?: LinkedAlert[];
        feedback?: FeedbackRow[];
        partnerGates?: PartnerGatesPayload;
        phaseStatus?: string;
      }>(`/platform/incidents/${encodeURIComponent(id)}`),
      api<{ entities: EntityRow[] }>('/platform/entities'),
    ])
      .then(([r, ent]) => {
        setIncident(r.incident);
        setAlerts(r.alerts ?? []);
        setFeedback(r.feedback ?? []);
        setPartnerGates(r.partnerGates ?? null);
        setPhaseStatus(r.phaseStatus);
        setEntities(ent.entities ?? []);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load incident'));
  }, [id]);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
  }, [router, load]);

  const whyEntities = useMemo(() => uniqueWhyEntities(alerts), [alerts]);
  const timeline = useMemo(() => {
    return [...alerts].sort((a, b) => {
      const ta = a.created_at ? Date.parse(a.created_at) : 0;
      const tb = b.created_at ? Date.parse(b.created_at) : 0;
      return ta - tb;
    });
  }, [alerts]);
  const alertIdSet = useMemo(() => new Set(alerts.map((a) => a.id)), [alerts]);
  const entityById = useMemo(() => {
    const m = new Map<string, EntityRow>();
    for (const e of entities) m.set(e.id, e);
    return m;
  }, [entities]);
  const entityByKey = useMemo(() => {
    const m = new Map<string, EntityRow>();
    for (const e of entities) {
      const k = e.key ?? e.value;
      if (k) m.set(`${e.kind}:${k}`, e);
      if (k) m.set(k, e);
    }
    return m;
  }, [entities]);

  async function patchStatus(status: (typeof STATUSES)[number]) {
    setBusy(true);
    setNote('');
    try {
      const r = await api<{ incident: Incident }>(`/platform/incidents/${encodeURIComponent(id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      setIncident(r.incident);
      setNote(`Status → ${status}`);
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function sendFeedback(kind: (typeof FEEDBACK)[number]) {
    setBusy(true);
    setNote('');
    try {
      let payload: Record<string, string> | undefined;
      if (kind === 'split') {
        if (!splitA.trim() || !splitB.trim()) {
          setNote('Split needs two entity keys (a and b), e.g. ip:10.0.0.1');
          setBusy(false);
          return;
        }
        payload = { a: splitA.trim(), b: splitB.trim() };
      }
      if (kind === 'stop_entity') {
        if (!stopKey.trim()) {
          setNote('stop_entity needs an entity key');
          setBusy(false);
          return;
        }
        payload = { kind: stopKind.trim() || 'ip', key: stopKey.trim() };
      }
      await api(`/platform/incidents/${encodeURIComponent(id)}/feedback`, {
        method: 'POST',
        body: JSON.stringify({ kind, payload }),
      });
      setNote(
        kind === 'split'
          ? 'Split recorded — anti-edge stored so these entities should not re-merge.'
          : `Feedback recorded: ${kind}`,
      );
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function attachAlert() {
    if (!attachAlertId.trim()) {
      setNote('Attach needs an alert id');
      return;
    }
    setBusy(true);
    setNote('');
    try {
      const r = await api<{
        incidentId?: string;
        attached?: boolean;
        reopened?: boolean;
        created?: boolean;
        affinity?: number;
      }>('/platform/incidents/attach', {
        method: 'POST',
        body: JSON.stringify({ alertId: attachAlertId.trim() }),
      });
      const bits = [
        r.attached ? 'attached' : null,
        r.reopened ? 'reopened' : null,
        r.created ? 'created' : null,
        typeof r.affinity === 'number' ? `affinity ${r.affinity.toFixed(2)}` : null,
      ].filter(Boolean);
      setNote(`Late alert ${bits.join(' · ') || 'processed'}${r.incidentId ? ` → ${r.incidentId.slice(0, 8)}…` : ''}`);
      setAttachAlertId('');
      load();
      if (r.incidentId && r.incidentId !== id) {
        router.push(`/incidents/${encodeURIComponent(r.incidentId)}`);
      }
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Attach failed');
    } finally {
      setBusy(false);
    }
  }

  async function runIncidentGraph(startEntityId?: string) {
    let start = startEntityId ?? graphStart;
    if (!start && whyEntities.length) {
      const first = whyEntities[0];
      const hit = entityByKey.get(`${first.kind}:${first.key}`) ?? entityByKey.get(first.key);
      start = hit?.id ?? null;
    }
    if (!start) {
      setGraphNote('No incident entity resolved yet — open from alerts so linked_by persists, or walk from Entities.');
      setNeighborhood([]);
      return;
    }
    setGraphStart(start);
    setBusy(true);
    setGraphNote('');
    try {
      const r = await api<{ start: string; neighborhood: Array<{ entityId?: string; depth?: number }> }>(
        `/platform/entities/${encodeURIComponent(start)}/neighborhood?maxDepth=${maxDepth}&fanout=${fanout}`,
      );
      setNeighborhood(r.neighborhood ?? []);
      setGraphNote(
        (r.neighborhood?.length ?? 0) === 0
          ? 'No neighborhood edges yet — co-occurrence edges appear after correlating alerts into incidents.'
          : `${r.neighborhood.length} hop(s) · depth≤${maxDepth} · fanout ${fanout} (hypothesis, not proof of compromise).`,
      );
    } catch (e) {
      setNeighborhood([]);
      setGraphNote(e instanceof Error ? e.message : 'Neighborhood walk failed');
    } finally {
      setBusy(false);
    }
  }

  const chainScore = incident?.chain_score ?? incident?.chainScore;
  const narrativeText = incident?.narrative || incident?.summary || 'No narrative yet.';

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', gap: 16, alignItems: 'flex-start' }}>
        <div>
          <Link href="/incidents" className="muted" style={{ fontSize: 12 }}>
            ← Incidents
          </Link>
          <h1 className="h1">{incident?.title ?? 'Incident'}</h1>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseStatusBadge
            phaseId={4}
            endpointStatus={phaseStatus ?? partnerGates?.phaseStatus}
          />
          {incident && <span className="badge">{incident.status}</span>}
        </div>
      </div>

      {error && <div className="error">{error}</div>}
      {note && <span className="muted">{note}</span>}

      <PartnerBlockersPanel phaseId={4} />
      <PartnerGatesPanel gates={partnerGates} testId="incident-detail-partner-gates" />

      <div className="panel stack-gap" data-testid="incident-narrative">
        <div className="metric-label">Narrative</div>
        <p style={{ margin: 0, lineHeight: 1.55 }}>
          {narrativeParts(narrativeText, alertIdSet).map((part, i) =>
            part.type === 'chip' ? (
              <a
                key={`${part.value}-${i}`}
                href={`#alert-${part.value}`}
                className="badge"
                data-testid="narrative-evidence-chip"
                data-evidence-link="1"
                style={{
                  display: 'inline-block',
                  margin: '0 4px 4px 0',
                  fontFamily: 'monospace',
                  fontSize: 12,
                  textDecoration: 'none',
                }}
              >
                <span data-testid="narrative-evidence-link">{part.value.slice(0, 8)}…</span>
              </a>
            ) : (
              <span key={i}>{part.value}</span>
            ),
          )}
        </p>
      </div>

      <div className="panel row" style={{ gap: 24, flexWrap: 'wrap' }} data-testid="incident-metrics">
        <div className="stack-gap">
          <div className="metric-label">Chain score</div>
          <p style={{ margin: 0 }} data-testid="incident-chain-score">
            {chainScore == null ? '—' : String(chainScore)}
          </p>
        </div>
        <div className="stack-gap">
          <div className="metric-label">Linked alerts</div>
          <p style={{ margin: 0 }}>{alerts.length}</p>
        </div>
        <div className="stack-gap">
          <div className="metric-label">Created</div>
          <p className="muted" style={{ margin: 0, fontSize: 13 }}>
            {incident?.created_at ?? incident?.createdAt ?? '—'}
          </p>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="incident-why-grouped-panel">
        <div className="metric-label">Why these are grouped</div>
        <p className="muted" style={{ margin: 0, fontSize: 13 }} data-testid="incident-why-grouped">
          Shared entities glued {alerts.length} linked alert{alerts.length === 1 ? '' : 's'}
          {chainScore == null ? '' : ` · chain score ${chainScore}`}.
        </p>
        {whyEntities.length === 0 ? (
          <p className="muted" style={{ margin: 0, fontSize: 13 }}>
            No linked_by entities yet — correlate from alerts so shared keys persist.
          </p>
        ) : (
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            {whyEntities.map((e) => (
              <span
                key={`${e.kind}:${e.key}`}
                className="badge"
                data-testid="incident-why-entity"
                title={typeof e.weight === 'number' ? `weight ${e.weight}` : undefined}
              >
                {e.kind}:{e.display}
                {typeof e.weight === 'number' ? ` · ${e.weight.toFixed(2)}` : ''}
              </span>
            ))}
          </div>
        )}
      </div>

      <div className="panel stack-gap" data-testid="incident-timeline">
        <div className="metric-label">Timeline</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>When</th>
                <th>Severity</th>
                <th>Alert</th>
                <th>Rule</th>
              </tr>
            </thead>
            <tbody>
              {timeline.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    No alerts linked. Open from Incidents with selections.
                  </td>
                </tr>
              ) : (
                timeline.map((a) => (
                  <tr key={a.id} id={`alert-${a.id}`} data-testid="incident-timeline-row">
                    <td className="muted" style={{ fontSize: 12 }}>
                      {a.created_at ?? '—'}
                    </td>
                    <td>
                      <span className="badge">{a.severity ?? '—'}</span>
                    </td>
                    <td>
                      <Link href="/alerts">{a.title ?? a.id.slice(0, 12)}</Link>
                    </td>
                    <td className="muted">{a.rule_id ?? '—'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="incident-linked-alerts">
        <div className="metric-label">Linked alerts</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Title</th>
                <th>Rule</th>
                <th>Severity</th>
                <th>Why grouped</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {alerts.length === 0 ? (
                <tr>
                  <td colSpan={5} className="muted">
                    No alerts linked. Open from Incidents or Runtime alerts with selections.
                  </td>
                </tr>
              ) : (
                alerts.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <a href={`#alert-${a.id}`}>{a.title ?? a.id.slice(0, 12)}</a>
                    </td>
                    <td className="muted">{a.rule_id ?? '—'}</td>
                    <td>
                      <span className="badge">{a.severity ?? '—'}</span>
                    </td>
                    <td className="muted" style={{ fontSize: 12 }} data-testid="incident-linked-by">
                      {formatLinkedBy(a.linked_by)}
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

      <div className="panel stack-gap" data-testid="incident-entity-graph">
        <div className="row" style={{ justifyContent: 'space-between', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <div className="metric-label">Entity neighborhood</div>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <label className="muted" style={{ fontSize: 12 }}>
              Depth{' '}
              <select
                className="input"
                value={maxDepth}
                onChange={(e) => setMaxDepth(Number(e.target.value))}
                style={{ width: 64 }}
                data-testid="incident-graph-depth"
              >
                {[1, 2, 3].map((d) => (
                  <option key={d} value={d}>
                    {d}
                  </option>
                ))}
              </select>
            </label>
            <label className="muted" style={{ fontSize: 12 }}>
              Fanout{' '}
              <select
                className="input"
                value={fanout}
                onChange={(e) => setFanout(Number(e.target.value))}
                style={{ width: 72 }}
                data-testid="incident-graph-fanout"
              >
                {[5, 10, 25].map((f) => (
                  <option key={f} value={f}>
                    {f}
                  </option>
                ))}
              </select>
            </label>
            <button
              type="button"
              className="ghost-btn btn-small"
              disabled={busy}
              onClick={() => runIncidentGraph()}
              data-testid="incident-graph-run"
            >
              Walk
            </button>
            <Link className="ghost-btn btn-small" href="/entities">
              Entities
            </Link>
          </div>
        </div>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          {graphStart
            ? `Start ${entityLabel(entityById.get(graphStart), graphStart)}`
            : 'Walk from a shared why-grouped entity (bounded hop table — not a canvas).'}
          {graphNote ? ` — ${graphNote}` : ''}
        </p>
        {whyEntities.length > 0 && (
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            {whyEntities.slice(0, 8).map((e) => {
              const hit = entityByKey.get(`${e.kind}:${e.key}`) ?? entityByKey.get(e.key);
              return (
                <button
                  key={`${e.kind}:${e.key}`}
                  type="button"
                  className="ghost-btn btn-small"
                  disabled={busy || !hit}
                  onClick={() => hit && runIncidentGraph(hit.id)}
                >
                  Focus {e.kind}:{e.display}
                </button>
              );
            })}
          </div>
        )}
        {neighborhood.length > 0 && (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Entity</th>
                  <th>Depth</th>
                </tr>
              </thead>
              <tbody>
                {neighborhood.map((h, i) => (
                  <tr key={`${h.entityId ?? i}-${h.depth ?? 0}`} data-testid="incident-graph-row">
                    <td style={{ fontFamily: 'monospace', fontSize: 12 }}>
                      {entityLabel(h.entityId ? entityById.get(h.entityId) : undefined, h.entityId)}
                    </td>
                    <td>{h.depth ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="panel stack-gap" data-testid="incident-attach-panel">
        <div className="metric-label">Attach late alert</div>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          Affinity attach may reopen a closed incident within the reopen horizon.
        </p>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <input
            className="input"
            placeholder="alert id"
            value={attachAlertId}
            onChange={(e) => setAttachAlertId(e.target.value)}
            data-testid="incident-attach-alert-id"
            style={{ minWidth: 280 }}
          />
          <button
            type="button"
            className="primary-btn btn-small"
            disabled={busy || !attachAlertId.trim()}
            onClick={attachAlert}
            data-testid="incident-attach-submit"
          >
            Attach
          </button>
        </div>
      </div>

      <div className="panel stack-gap">
        <div className="metric-label">Status</div>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
          {STATUSES.map((s) => (
            <button
              key={s}
              type="button"
              className={incident?.status === s ? 'primary-btn btn-small' : 'ghost-btn btn-small'}
              disabled={busy}
              onClick={() => patchStatus(s)}
            >
              {s}
            </button>
          ))}
        </div>
      </div>

      <div className="panel stack-gap" data-testid="incident-feedback-panel">
        <div className="metric-label">Feedback</div>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <input
            className="input"
            placeholder="split a (entity key)"
            value={splitA}
            onChange={(e) => setSplitA(e.target.value)}
            data-testid="incident-split-a"
            style={{ minWidth: 160 }}
          />
          <input
            className="input"
            placeholder="split b (entity key)"
            value={splitB}
            onChange={(e) => setSplitB(e.target.value)}
            data-testid="incident-split-b"
            style={{ minWidth: 160 }}
          />
          <input
            className="input"
            placeholder="stop kind"
            value={stopKind}
            onChange={(e) => setStopKind(e.target.value)}
            data-testid="incident-stop-kind"
            style={{ width: 88 }}
          />
          <input
            className="input"
            placeholder="stop key"
            value={stopKey}
            onChange={(e) => setStopKey(e.target.value)}
            data-testid="incident-stop-key"
            style={{ minWidth: 140 }}
          />
        </div>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
          {FEEDBACK.map((k) => (
            <button
              key={k}
              type="button"
              className="ghost-btn btn-small"
              disabled={busy}
              onClick={() => sendFeedback(k)}
              data-testid={`incident-feedback-${k}`}
            >
              {k}
            </button>
          ))}
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Kind</th>
                <th>Payload</th>
                <th>By</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {feedback.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    No feedback yet.
                  </td>
                </tr>
              ) : (
                feedback.map((f) => (
                  <tr key={f.id}>
                    <td>
                      <span className="badge">{f.kind}</span>
                    </td>
                    <td className="muted" style={{ fontSize: 12, fontFamily: 'monospace' }}>
                      {f.payload == null ? '—' : JSON.stringify(f.payload)}
                    </td>
                    <td className="muted">{f.created_by ?? '—'}</td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {f.created_at ?? '—'}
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
