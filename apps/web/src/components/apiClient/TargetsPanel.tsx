'use client';

import { useState } from 'react';
import type { Targets } from '@/lib/apiClientApi';

type Props = {
  targets: Targets | null;
  onAuthorize: (host: string, note: string) => Promise<void>;
  onRevoke: (id: string) => Promise<void>;
};

/** Where requests may go: this computer, the .env list, hosts this workspace authorised, running copies. */
export function TargetsPanel({ targets, onAuthorize, onRevoke }: Props) {
  const [host, setHost] = useState('');
  const [note, setNote] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');

  return (
    <section className="panel stack-gap" aria-labelledby="apic-targets-title" data-testid="apic-targets" style={{ gap: 'var(--space-3)' }}>
      <div className="panel-head">
        <div className="metric-label" id="apic-targets-title">
          Targets
        </div>
      </div>
      {!targets && <div className="skeleton" style={{ height: 24 }} />}
      {targets && (
        <>
          <div className="apic-chips">
            {targets.loopback.map((h) => (
              <span key={h} className="chip" title="Always allowed: this computer">
                {h}
              </span>
            ))}
            {targets.envHosts.map((h) => (
              <span key={h} className="chip apic-chip" title="Allowed by the server's settings">
                {h}
              </span>
            ))}
            {targets.appRuns.map((r) => (
              <span key={r.id} className="chip chip-on apic-chip" title="A running copy of an upload">
                {r.proxyOrigin ?? r.origin}
              </span>
            ))}
          </div>
          <p className="muted" style={{ margin: 0, fontSize: 12 }}>
            localhost and 127.0.0.1 mean the machine the SPECTRA API runs on, which is your own computer only when you run SPECTRA there.
          </p>
          {targets.tenantHosts.length > 0 && (
            <table className="table apic-table" data-testid="apic-tenant-hosts">
              <tbody>
                {targets.tenantHosts.map((h) => (
                  <tr key={h.id}>
                    <td className="apic-wrap">
                      <div className="mono">{h.host}</div>
                      {h.note && <div className="muted" style={{ fontSize: 12 }}>{h.note}</div>}
                    </td>
                    <td style={{ textAlign: 'right', width: 1 }}>
                      {targets.canAuthorize && (
                        <button
                          type="button"
                          className="btn btn-small"
                          disabled={busy}
                          aria-label={`Revoke ${h.host}`}
                          onClick={() => {
                            setBusy(true);
                            setProblem('');
                            onRevoke(h.id)
                              .catch((e) => setProblem(e instanceof Error ? e.message : 'Could not revoke.'))
                              .finally(() => setBusy(false));
                          }}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {targets.canAuthorize ? (
            <form
              className="stack-gap"
              style={{ gap: 'var(--space-2)' }}
              onSubmit={(e) => {
                e.preventDefault();
                if (!host.trim() || !confirmed) return;
                setBusy(true);
                setProblem('');
                onAuthorize(host.trim(), note.trim())
                  .then(() => {
                    setHost('');
                    setNote('');
                    setConfirmed(false);
                  })
                  .catch((err) => setProblem(err instanceof Error ? err.message : 'Could not authorise.'))
                  .finally(() => setBusy(false));
              }}
            >
              <div className="metric-label">Authorise a host your organisation owns</div>
              <input className="input mono-input" value={host} onChange={(e) => setHost(e.target.value)} placeholder="staging.example.com or *.lab.example.com" data-testid="apic-target-host" aria-label="Host name" />
              <input className="input" value={note} onChange={(e) => setNote(e.target.value)} placeholder="note, such as who runs it (optional)" aria-label="Note" />
              <label className="filter-field" style={{ fontSize: 12 }}>
                <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} data-testid="apic-target-confirm" /> I confirm my organisation owns this host. Everyone in the workspace may then send requests to it; this is recorded in the audit log.
              </label>
              <div>
                <button type="submit" className="btn btn-small btn-primary" disabled={busy || !host.trim() || !confirmed} data-testid="apic-target-authorize">
                  Authorise
                </button>
              </div>
            </form>
          ) : (
            <p className="muted" style={{ margin: 0, fontSize: 12 }}>Only an owner or admin can authorise a host outside this computer.</p>
          )}
          {problem && <div className="error apic-wrap">{problem}</div>}
        </>
      )}
    </section>
  );
}
