'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';
import {
  EntityNeighborhoodGraph,
  type GraphEdge,
  type GraphEntity,
} from '@/components/graphs/EntityNeighborhoodGraph';
import { entityLabel } from '@/lib/constellateUi';

interface Entity {
  id: string;
  kind: string;
  key?: string | null;
  value?: string | null;
  label?: string | null;
  meta?: { stop?: boolean } | null;
  is_stop?: boolean;
  first_ts?: string;
  last_ts?: string;
}

export default function EntitiesPage() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const [entities, setEntities] = useState<Entity[]>([]);
  const [loading, setLoading] = useState(true);
  const [kind, setKind] = useState('address');
  const [key, setKey] = useState('');
  const [query, setQuery] = useState('');
  const [error, setError] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [neighborhood, setNeighborhood] = useState<Array<{ entityId?: string; depth?: number }>>([]);
  const [graphEdges, setGraphEdges] = useState<GraphEdge[]>([]);
  const [neighNote, setNeighNote] = useState('');
  const [maxDepth, setMaxDepth] = useState(2);
  const [fanout, setFanout] = useState(10);

  const entityById = useMemo(() => {
    const m = new Map<string, Entity>();
    for (const e of entities) m.set(e.id, e);
    return m;
  }, [entities]);

  const load = useCallback(() => {
    setLoading(true);
    api<{ entities: Entity[] }>('/platform/entities')
      .then((r) => {
        setEntities(r.entities ?? []);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load entities'))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
  }, [router, load]);

  async function markStop() {
    if (!key.trim()) return;
    setBusy(true);
    setNote('');
    try {
      await api('/platform/entities/stop', {
        method: 'POST',
        body: JSON.stringify({ kind, key: key.trim() }),
      });
      setNote('Marked as stop entity — CONSTELLATE will not glue on this alone.');
      setKey('');
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function loadNeighborhood(id: string) {
    setSelectedId(id);
    setNeighNote('');
    setBusy(true);
    try {
      const r = await api<{
        start: string;
        neighborhood: Array<{ entityId?: string; depth?: number }>;
        edges?: GraphEdge[];
      }>(`/platform/entities/${encodeURIComponent(id)}/neighborhood?maxDepth=${maxDepth}&fanout=${fanout}`);
      setNeighborhood(r.neighborhood ?? []);
      setGraphEdges(r.edges ?? []);
      setNeighNote(
        (r.neighborhood?.length ?? 0) === 0
          ? 'No neighborhood edges yet — open an incident from alerts to persist co-occurrence edges.'
          : `${r.neighborhood.length} hop(s) · depth≤${maxDepth} · fanout ${fanout} (reachability hypothesis, not compromise proof).`,
      );
    } catch (e) {
      setNeighborhood([]);
      setGraphEdges([]);
      setNeighNote(e instanceof Error ? e.message : 'Neighborhood walk failed');
    } finally {
      setBusy(false);
    }
  }

  if (loading && entities.length === 0 && !error) {
    return <RouteSkeleton rows={6} />;
  }

  const entitiesById = entityById as Map<string, GraphEntity>;

  return (
    <div className="page-shell stack-gap" data-testid="entities-console">
      <div className="page-head">
        <div>
          <h1 className="h1">Entity graph</h1>
          <p className="muted">
            Actors, IPs, tokens, and hosts linked across alerts — mark stop entities when humans say do not
            correlate on this alone. Click a graph node to focus; double-click to re-root the walk.
          </p>
        </div>
        <div className="page-actions">
          <PhaseManualHelpButton onClick={openHelp} testId="entities-help" />
          <button type="button" className="ghost-btn btn-small" onClick={load}>
            Refresh
          </button>
        </div>
      </div>

      <PhaseManual
        content={MANUALS.entities}
        tip={{ showWhen: !loading && entities.length === 0, dismissKey: 'empty', variant: 'first-run' }}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="entities"
      />

      <div className="panel row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'center' }} data-testid="entities-stop-form">
        <select className="input" value={kind} onChange={(e) => setKind(e.target.value)} style={{ maxWidth: 140 }}>
          <option value="address">address</option>
          <option value="ip">ip</option>
          <option value="host">host</option>
          <option value="user">user</option>
          <option value="token">token</option>
        </select>
        <input
          className="input"
          placeholder="entity key (e.g. 10.0.0.1)"
          value={key}
          onChange={(e) => setKey(e.target.value)}
          style={{ minWidth: 240 }}
        />
        <button type="button" className="btn btn--primary btn-small" disabled={busy || !key.trim()} onClick={markStop}>
          Mark stop
        </button>
        {note && <span className="muted">{note}</span>}
      </div>

      {error && <div className="error">{error}</div>}

      <div className="panel stack-gap">
        <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <div className="metric-label">Entities</div>
          <input
            className="input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter kind / key / label"
            style={{ minWidth: 220 }}
            data-testid="entities-filter"
          />
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Kind</th>
                <th>Key</th>
                <th>Label</th>
                <th>Stop</th>
                <th>Last seen</th>
                <th>Walk</th>
              </tr>
            </thead>
            <tbody>
              {(() => {
                const q = query.trim().toLowerCase();
                const rows = !q
                  ? entities
                  : entities.filter((e) =>
                      [e.kind, e.key, e.value, e.label]
                        .filter(Boolean)
                        .some((v) => String(v).toLowerCase().includes(q)),
                    );
                if (rows.length === 0) {
                  return (
                    <tr>
                      <td colSpan={6} className="muted">
                        {entities.length === 0
                          ? 'No entities yet — correlate alerts into incidents to populate the graph.'
                          : 'No entities match this filter.'}
                      </td>
                    </tr>
                  );
                }
                return rows.map((e) => (
                  <tr key={e.id} data-selected={selectedId === e.id ? '1' : '0'}>
                    <td>{e.kind}</td>
                    <td style={{ fontFamily: 'monospace', fontSize: 12 }}>{e.key ?? e.value ?? '—'}</td>
                    <td className="muted">{e.label ?? '—'}</td>
                    <td>
                      {e.is_stop || e.meta?.stop ? (
                        <span className="badge badge-warn">stop</span>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {e.last_ts ?? '—'}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="ghost-btn btn-small"
                        disabled={busy}
                        data-testid="entities-neighborhood-btn"
                        onClick={() => loadNeighborhood(e.id)}
                      >
                        Neighborhood
                      </button>
                    </td>
                  </tr>
                ));
              })()}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="entities-neighborhood">
        <div className="row" style={{ justifyContent: 'space-between', gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <div className="metric-label">Neighborhood walk</div>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <label className="muted" style={{ fontSize: 12 }}>
              Depth{' '}
              <select
                className="input"
                value={maxDepth}
                onChange={(e) => setMaxDepth(Number(e.target.value))}
                style={{ width: 64 }}
                data-testid="entities-walk-depth"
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
                data-testid="entities-walk-fanout"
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
              disabled={busy || !selectedId}
              onClick={() => selectedId && loadNeighborhood(selectedId)}
              data-testid="entities-walk-refresh"
            >
              Refresh walk
            </button>
          </div>
        </div>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          {selectedId
            ? `Start ${entityLabel(entityById.get(selectedId), selectedId)} · depth ≤${maxDepth} · fanout ${fanout}`
            : 'Select an entity and run Neighborhood (depth hops · fanout neighbors per hop).'}
          {neighNote ? ` — ${neighNote}` : ''}
          {' '}
          Eng scale: <code>npm run bench:graph-walk</code>.
        </p>
        {selectedId && (neighborhood.length > 0 || graphEdges.length > 0) && (
          <EntityNeighborhoodGraph
            startId={selectedId}
            neighborhood={neighborhood}
            edges={graphEdges}
            entitiesById={entitiesById}
            onFocus={(entityId) => setSelectedId(entityId)}
            onSelect={(entityId) => loadNeighborhood(entityId)}
          />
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
                  <tr key={`${h.entityId ?? i}-${h.depth ?? 0}`} data-testid="entities-neighborhood-row">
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
    </div>
  );
}
