'use client';

import { useCallback, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';

type ShieldStatus = {
  enabled?: boolean;
  mode?: string;
  worker?: string;
  note?: string;
  blockedIps?: number;
  [key: string]: unknown;
};

export default function ShieldPage() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const [status, setStatus] = useState<ShieldStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = useCallback(() => {
    setLoading(true);
    api<ShieldStatus>('/shield/status')
      .then((s) => {
        setStatus(s);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load shield status'))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
  }, [router, load]);

  if (loading && !status && !error) {
    return <RouteSkeleton rows={4} />;
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <div className="muted" style={{ fontSize: 12, letterSpacing: '0.04em', textTransform: 'uppercase' }}>
            Edge
          </div>
          <h1 className="h1">Shield</h1>
          <p className="muted">Included with your plan · Cloudflare Workers edge</p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseManualHelpButton onClick={openHelp} testId="shield-help" />
          <button type="button" className="ghost-btn btn-small" onClick={load}>
            Refresh
          </button>
        </div>
      </div>

      <PhaseManual
        content={MANUALS.shield}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="shield"
      />

      <div className="status-tiles" data-testid="shield-status-tiles">
        <div className="status-tile">
          <div className="metric-label">Enabled</div>
          <p style={{ margin: 0 }} data-testid="shield-enabled">
            {status?.enabled == null ? '—' : status.enabled ? 'yes' : 'no'}
          </p>
        </div>
        <div className="status-tile">
          <div className="metric-label">Mode</div>
          <p style={{ margin: 0 }} data-testid="shield-mode">
            {String(status?.mode ?? status?.worker ?? '—')}
          </p>
        </div>
        <div className="status-tile">
          <div className="metric-label">Blocked IPs (window)</div>
          <p style={{ margin: 0 }} data-testid="shield-blocked">
            {typeof status?.blockedIps === 'number' ? status.blockedIps : '—'}
          </p>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="shield-status">
        <div className="badge badge-success">$0 — non-chargeable</div>
        <p>
          When live traffic contains thousands of safe IPs and <strong>one</strong> malicious IP, that IP
          is blocked at the edge before origin. Legitimate traffic is uninterrupted.
        </p>
        {status?.note && <p className="muted">{String(status.note)}</p>}
        {error && <div className="error">{error}</div>}
        <div className="metric-label">TC-SHIELD-001 — Needle in haystack</div>
        <ol className="muted">
          <li>~1000+ benign clients succeed — none blocked</li>
          <li>One attacker IP (SQLi/XSS / auth burst) is scored and blocked</li>
          <li>Safe IPs continue with zero collateral damage</li>
          <li>Blocked IP stays denied until TTL / manual unblock</li>
          <li>Visible in UI + audit event <code>ip_blocked</code></li>
        </ol>
        <p className="muted">
          Implementation lives in <code>apps/shield-worker</code> (Durable Object per tenant+IP). Phase badge is
          Cloudflare Workers edge protection for your plan.
        </p>
      </div>
    </div>
  );
}