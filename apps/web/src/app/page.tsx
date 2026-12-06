'use client';

/**
 * Posture: the first screen. How much is open, how much is fixed and proven, what kind of problems
 * they are, and which project to look at first. The numbers come from two places, the remediation
 * workflow (/posture) and the security scanner (/security/findings), and each panel says which.
 */

import { useEffect, useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { api, getToken } from '@/lib/api';
import { SEVERITIES } from '@/lib/security';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';
import { SeverityBarChart } from '@/components/charts/SimpleCharts';

interface Posture {
  tenant?: { name?: string };
  postureScore: number;
  open: number;
  verified: number;
  critical: number;
  bySeverity: Array<{ severity: string; count: number }>;
  projects: Array<{ id: string; name: string; stack: { backend: string | null; frontend: string | null }; openFindings: number }>;
}

interface SecurityCounts {
  findings: unknown[];
  counts: { bySeverity: Record<string, number>; byKind: Record<string, number> };
}

const SEVERITY_COLOUR: Record<string, string> = {
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
  info: 'var(--sev-info)',
};

/** One bar for the mix, one row per severity under it. Each part opens the findings of that severity. */
function SeverityMix({ counts, href }: { counts: Record<string, number>; href: (severity: string) => string }) {
  const total = SEVERITIES.reduce((sum, s) => sum + (counts[s] ?? 0), 0);
  return (
    <>
      <div className="mix" aria-label={SEVERITIES.map((s) => `${counts[s] ?? 0} ${s}`).join(', ')}>
        {total > 0 &&
          SEVERITIES.filter((s) => counts[s]).map((s) => (
            <Link
              key={s}
              href={href(s)}
              title={`${counts[s]} ${s}: open them`}
              aria-label={`${counts[s]} ${s} findings`}
              style={{ width: `${((counts[s] ?? 0) / total) * 100}%`, background: SEVERITY_COLOUR[s], display: 'block' }}
            />
          ))}
      </div>
      <div className="mix-legend">
        {SEVERITIES.map((s) => (
          <Link className="mix-row" key={s} href={href(s)} data-testid={`mix-${s}`}>
            <span className={`sev sev-${s}`}>{s}</span>
            <span className="mono">{counts[s] ?? 0}</span>
          </Link>
        ))}
      </div>
    </>
  );
}

export default function PosturePage() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const [data, setData] = useState<Posture | null>(null);
  // undefined while the request is in flight, null when it failed: loading must not read as "0 open".
  const [security, setSecurity] = useState<SecurityCounts | null | undefined>(undefined);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    api<Posture>('/posture')
      .then(setData)
      .catch((e) => setError(e.message));
    api<SecurityCounts>('/security/findings?status=open,confirmed&limit=1000')
      .then(setSecurity)
      .catch(() => setSecurity(null));
  }, [router]);

  const severityChart = useMemo(
    () => (data ? data.bySeverity.map((s) => ({ name: s.severity, value: s.count })) : []),
    [data],
  );

  if (error) return <div className="error">{error}</div>;
  if (!data) {
    return <RouteSkeleton rows={4} />;
  }

  const workflowCounts = Object.fromEntries(data.bySeverity.map((s) => [s.severity, s.count]));
  const securityOpen = security?.findings.length ?? 0;

  return (
    <div className="page-shell stack-gap">
      <header className="page-head">
        <div>
          <div className="kicker">Overview{data.tenant?.name ? ` · ${data.tenant.name}` : ''}</div>
          <h1 className="h1">Posture Command</h1>
          <p className="muted" style={{ margin: 0 }}>
            What is open, what is fixed and proven, and which project to look at first.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <PhaseManualHelpButton onClick={openHelp} testId="posture-help" />
          <Link href="/upload" className="btn">
            Upload a project
          </Link>
          <Link href="/security" className="btn btn-primary">
            Review findings
          </Link>
        </div>
      </header>

      <PhaseManual
        content={MANUALS.posture}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="posture"
      />

      {severityChart.some((d) => d.value > 0) && (
        <SeverityBarChart data={severityChart} onSelect={(s) => router.push(`/findings?severity=${s}`)} />
      )}

      <div className="grid grid-4">
        <div className="panel">
          <div className="metric-label">Security posture</div>
          <div className="metric-value" data-testid="posture-score">
            {data.postureScore}
            <span className="muted" style={{ fontSize: 16, marginLeft: 6 }}>
              / 100
            </span>
          </div>
          <div className="risk-bar" style={{ marginTop: 12 }}>
            <span style={{ width: `${data.postureScore}%` }} />
          </div>
        </div>
        <div className="panel">
          <div className="metric-label">Open</div>
          <div className="metric-value" style={{ color: data.open ? 'var(--sev-critical)' : undefined }}>
            {data.open}
          </div>
          <div className="metric-note">in the remediation workflow</div>
        </div>
        <div className="panel">
          <div className="metric-label">Verified fixed</div>
          <div className="metric-value" style={{ color: 'var(--spectra-success)' }}>
            {data.verified}
          </div>
          <div className="metric-note">fixed, and the fix proven</div>
        </div>
        <div className="panel">
          <div className="metric-label">Critical open</div>
          <div className="metric-value">{data.critical}</div>
          <div className="metric-note">look at these first</div>
        </div>
      </div>

      <div className="grid grid-2">
        <section className="panel" data-testid="security-mix">
          <div className="panel-head">
            <div className="metric-label">Scanner findings needing a decision</div>
            <Link href="/security" className="mono">
              {security === undefined ? 'counting…' : `${securityOpen} open`}
            </Link>
          </div>
          {security === undefined ? (
            <div className="skeleton" style={{ width: '60%', height: 20 }} aria-busy="true" />
          ) : security ? (
            <SeverityMix counts={security.counts.bySeverity} href={(s) => `/security?severity=${s}`} />
          ) : (
            <p className="muted">No scan results yet. Scan a project from the Security page.</p>
          )}
        </section>

        <section className="panel">
          <div className="panel-head">
            <div className="metric-label">Remediation workflow by severity</div>
            <Link href="/findings" className="mono">
              details
            </Link>
          </div>
          <SeverityMix counts={workflowCounts} href={(s) => `/findings?severity=${s}`} />
        </section>
      </div>

      <section className="panel panel-tight">
        <div className="panel-head">
          <div className="metric-label">Projects</div>
          <span className="muted">{data.projects.length}</span>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Stack</th>
                <th className="num">Open</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.projects.map((p) => (
                <tr key={p.id}>
                  <td>
                    <Link href={`/findings?projectId=${p.id}`} className="row-title">
                      {p.name}
                    </Link>
                  </td>
                  <td>
                    {[p.stack.backend, p.stack.frontend].filter((layer): layer is string => Boolean(layer) && !/^(none|unknown)$/i.test(layer!)).map((layer) => (
                      <span key={layer} className="stack-chip" style={{ marginRight: 6 }}>
                        {layer}
                      </span>
                    ))}
                  </td>
                  <td className="num">
                    <span className={p.openFindings ? 'pill pill-open' : 'pill pill-fixed'}>{p.openFindings}</span>
                  </td>
                  <td className="num">
                    <Link href={`/security?projectId=${p.id}`} className="btn btn-small">
                      Security
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!data.projects.length && (
            <div className="empty">
              <strong>No projects yet</strong>
              <span>
                <Link href="/upload">Upload a ZIP</Link> or <Link href="/github">connect GitHub</Link> to start.
              </span>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
