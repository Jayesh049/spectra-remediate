'use client';

import { useCallback, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { PhaseStatusBadge } from '@/components/platform/PhaseStatusBadge';
import { defaultPhaseStatus, type PhaseApiStatus } from '@/lib/phases';

function asPhaseStatus(value: string | undefined | null): PhaseApiStatus {
  if (value === 'built' || value === 'preview' || value === 'planned') return value;
  return defaultPhaseStatus(8);
}

type IsolationProbe = { table: string; sql: string; readable: boolean };

type Isolation = {
  ok: boolean;
  metricsReadable: boolean;
  legalReadable: boolean;
  detail: string;
  probes?: IsolationProbe[];
};

type ChecklistItem = {
  id: string;
  title: string;
  phase: number;
  owner?: 'engineering' | 'founder';
  status?: string;
};

type DiligenceHook = {
  id: string;
  title: string;
  command: string;
  owner: string;
  status: string;
};

export default function ExitPage() {
  const router = useRouter();
  const [isolation, setIsolation] = useState<Isolation | null>(null);
  const [checklist, setChecklist] = useState<ChecklistItem[]>([]);
  const [hooks, setHooks] = useState<DiligenceHook[]>([]);
  const [phaseStatus, setPhaseStatus] = useState<PhaseApiStatus>(defaultPhaseStatus(8));
  const [gameDayMirror, setGameDayMirror] = useState<{
    exercises: number;
    unapprovedApplies: number;
    rollbackRate: number | null;
    pass: boolean;
    note: string;
  } | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const load = useCallback(() => {
    setLoading(true);
    api('/platform/exit')
      .then(
        (r: {
          isolation: Isolation;
          checklist: ChecklistItem[];
          diligenceHooks: DiligenceHook[];
          phaseStatus?: string;
          mockDiligence?: {
            gameDayMirror?: {
              exercises: number;
              unapprovedApplies: number;
              rollbackRate: number | null;
              pass: boolean;
              note: string;
            };
          };
        }) => {
          setIsolation(r.isolation);
          setChecklist((r.checklist ?? []).filter((item) => item.owner !== 'founder'));
          setHooks((r.diligenceHooks ?? []).filter((h) => h.owner !== 'founder'));
          setPhaseStatus(asPhaseStatus(r.phaseStatus));
          setGameDayMirror(r.mockDiligence?.gameDayMirror ?? null);
          setError('');
        },
      )
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load exit probes.'))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
  }, [router, load]);

  const isolationOk = Boolean(isolation?.ok);

  return (
    <div className="stack-gap" data-testid="exit-console">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start' }}>
        <div>
          <h1 className="h1">Isolation readiness</h1>
          <p className="muted">
            Prove corporate metrics and legal schemas stay unreachable from the product role.
          </p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseStatusBadge phaseId={8} endpointStatus={phaseStatus} />
          <span className={isolationOk ? 'badge badge-success' : 'badge badge-warn'}>
            {isolationOk ? 'App deny OK' : loading ? 'Checking…' : 'App deny fail'}
          </span>
          <button type="button" className="ghost-btn btn-small" onClick={load} disabled={loading}>
            Re-probe
          </button>
        </div>
      </div>

      {error && <div className="error">{error}</div>}

      {gameDayMirror ? (
        <div className="panel stack-gap" data-testid="exit-gameday-mirror">
          <div className="metric-label">Response game-day mirror</div>
          <div className="row" style={{ gap: 16, flexWrap: 'wrap' }}>
            <div>
              <div className="metric-label">Exercises</div>
              <div>{gameDayMirror.exercises}</div>
            </div>
            <div>
              <div className="metric-label">Unapproved</div>
              <div>{gameDayMirror.unapprovedApplies}</div>
            </div>
            <div>
              <div className="metric-label">Rollback rate</div>
              <div>{gameDayMirror.rollbackRate ?? '—'}</div>
            </div>
            <div>
              <div className="metric-label">Eng pass</div>
              <div>{gameDayMirror.pass ? 'yes' : 'no'}</div>
            </div>
          </div>
        </div>
      ) : null}

      <div className="panel stack-gap" data-testid="exit-isolation">
        <div className="metric-label">Corporate isolation (aise_app)</div>
        <p>{isolation?.detail ?? (loading ? 'Probing…' : '—')}</p>
        <div className="row" style={{ gap: 16, flexWrap: 'wrap' }}>
          <div>
            <div className="metric-label">metrics.*</div>
            <div>{isolation?.metricsReadable ? 'readable (bad)' : 'revoked'}</div>
          </div>
          <div>
            <div className="metric-label">legal.*</div>
            <div>{isolation?.legalReadable ? 'readable (bad)' : 'revoked'}</div>
          </div>
        </div>
        {isolation?.probes && isolation.probes.length > 0 && (
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {isolation.probes.map((p) => (
              <li key={p.table}>
                <code>{p.table}</code>
                {' — '}
                {p.readable ? 'readable' : 'denied'}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="panel stack-gap" data-testid="exit-checklist">
        <div className="metric-label">Engineering checklist</div>
        <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
          {checklist.map((item) => {
            const planned = item.status === 'planned';
            const pass = item.status === 'pass';
            const fail = item.status === 'fail';
            const badgeClass = pass
              ? 'badge badge-success'
              : planned
                ? 'badge'
                : fail
                  ? 'badge badge-warn'
                  : 'badge badge-warn';
            const label = pass ? 'pass' : planned ? 'planned' : fail ? 'fail' : item.status ?? '—';
            return (
              <li
                key={item.id}
                className="row"
                style={{ justifyContent: 'space-between', padding: '8px 0', borderBottom: '1px solid var(--border, #333)' }}
              >
                <span>{item.title}</span>
                <span className={badgeClass}>{label}</span>
              </li>
            );
          })}
        </ul>
      </div>

      <div className="panel stack-gap" data-testid="exit-diligence-hooks">
        <div className="metric-label">Script hooks</div>
        <p className="muted" style={{ margin: 0 }}>
          Engineering runs isolation probes locally.
        </p>
        <ul style={{ margin: 0, paddingLeft: 18 }}>
          {hooks.map((h) => (
            <li key={h.id}>
              <strong>{h.title}</strong>
              <span className="muted"> ({h.owner})</span>
              <br />
              <code style={{ fontSize: 12 }}>{h.command}</code>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
