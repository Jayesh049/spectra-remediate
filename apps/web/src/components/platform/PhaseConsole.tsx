'use client';

/**
 * Shared console chrome for Phase 3–8 screens: title, status chip, and a live JSON panel.
 */

import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { defaultPhaseStatus, phaseStatusLabel } from '@/lib/phases';
import { scrubConsoleJson } from '@/lib/consoleCopy';

export type PhaseBadge = 'Built' | 'Preview' | 'Planned';

export function PhaseConsole(props: {
  title: string;
  subtitle: string;
  phase: number;
  badge?: PhaseBadge;
  endpoint: string;
  children?: ReactNode;
  actions?: ReactNode;
}) {
  const router = useRouter();
  const [data, setData] = useState<unknown>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [badge, setBadge] = useState<PhaseBadge>(
    props.badge ?? (phaseStatusLabel(defaultPhaseStatus(props.phase)) as PhaseBadge),
  );

  const load = useCallback(() => {
    setLoading(true);
    api(props.endpoint)
      .then((r) => {
        setData(r);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load.'))
      .finally(() => setLoading(false));
  }, [props.endpoint]);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
  }, [router, load]);

  useEffect(() => {
    if (props.badge) {
      setBadge(props.badge);
      return;
    }
    api<{ phases?: Array<{ id: number; status: string }> }>('/platform/settings')
      .then((r) => {
        const row = r.phases?.find((p) => p.id === props.phase);
        if (row) setBadge(phaseStatusLabel(row.status) as PhaseBadge);
      })
      .catch(() => {});
  }, [props.badge, props.phase]);

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">{props.title}</h1>
          <p className="muted">{props.subtitle}</p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <span className={badge === 'Built' ? 'badge badge-success' : badge === 'Preview' ? 'badge' : 'badge badge-warn'}>
            {badge}
          </span>
          <button type="button" className="ghost-btn btn-small" onClick={load} disabled={loading}>
            Refresh
          </button>
          {props.actions}
        </div>
      </div>

      {props.children}

      {error && <div className="error">{error}</div>}
      {loading && !data ? (
        <div className="panel">
          <div className="skeleton" style={{ width: '40%', height: 18 }} />
          <div className="skeleton" style={{ width: '70%', height: 14, marginTop: 12 }} />
        </div>
      ) : (
        <div className="panel stack-gap">
          <div className="metric-label">Live · {props.endpoint}</div>
          <pre className="pre">{JSON.stringify(scrubConsoleJson(data), null, 2)}</pre>
        </div>
      )}
    </div>
  );
}
