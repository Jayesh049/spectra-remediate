'use client';

/**
 * "Sanitizers we inferred" (01 CLEANSE-INFER, P2, 22 October 2026).
 *
 * The functions of the project's own code that the Python plane scored as sanitizers, one row each,
 * with the sink classes, the score and the evidence. An owner or admin confirms or rejects an entry;
 * only a confirmed entry changes findings, from the project's next scan. Shown for one project at a
 * time; with the flag off the panel says so and offers nothing.
 */
import { useEffect, useState } from 'react';
import { api } from '../../lib/api';

interface LedgerEntry {
  id: string;
  name: string;
  owner: string | null;
  arity: number;
  language: string;
  path: string;
  lineStart: number;
  lineEnd: number;
  classes: Record<string, { score: number; evidence: string[] }>;
  status: 'inferred' | 'confirmed' | 'rejected';
  decidedBy: string | null;
  decidedRole: string | null;
  decidedAt: string | null;
  current: boolean;
}

const CLASS_LABEL: Record<string, string> = {
  sqli: 'SQL', nosqli: 'NoSQL', xss: 'HTML', path: 'file paths', cmdi: 'commands', ssrf: 'outbound URLs', redirect: 'redirects',
  ldapi: 'LDAP', xpathi: 'XPath', ssti: 'templates', codei: 'code', deserialize: 'deserialisation', logi: 'logs', redos: 'patterns',
};

const STATUS_LABEL = { inferred: 'Inferred', confirmed: 'Confirmed', rejected: 'Rejected' } as const;
const STATUS_PILL = { inferred: 'pill', confirmed: 'pill pill-fixed', rejected: 'pill pill-false' } as const;

export function SanitizersPanel({ projectId }: { projectId: string }) {
  const [enabled, setEnabled] = useState<boolean | null>(null);
  const [canDecide, setCanDecide] = useState(false);
  const [entries, setEntries] = useState<LedgerEntry[]>([]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');

  // Confirm and Reject are for owners and admins (tenant.manage); everyone else reads.
  useEffect(() => {
    let cancelled = false;
    api<{ capabilities?: string[] }>('/auth/me')
      .then((me) => !cancelled && setCanDecide((me.capabilities ?? []).includes('tenant.manage')))
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!projectId) return;
    let cancelled = false;
    api<{ enabled: boolean; entries: LedgerEntry[] }>(`/security/sanitizers?projectId=${encodeURIComponent(projectId)}`)
      .then((data) => {
        if (cancelled) return;
        setEnabled(data.enabled);
        setEntries(data.entries);
        setError('');
      })
      .catch((err: Error) => !cancelled && setError(err.message));
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  async function decide(entry: LedgerEntry, status: LedgerEntry['status']) {
    setBusy(entry.id);
    try {
      const { entry: updated } = await api<{ entry: LedgerEntry }>(`/security/sanitizers/${entry.id}`, { method: 'PUT', body: JSON.stringify({ status }) });
      setEntries((list) => list.map((e) => (e.id === updated.id ? updated : e)));
      setError('');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy('');
    }
  }

  if (!projectId) return null;
  const current = entries.filter((e) => e.current);
  const confirmed = current.filter((e) => e.status === 'confirmed').length;

  return (
    <details className="panel checks-panel" data-testid="sanitizers-panel">
      <summary className="panel-head checks-summary">
        <div>
          <div className="metric-label">Sanitizers we inferred</div>
          <div className="metric-note">
            {enabled === false
              ? 'Off for this installation (ALG_CLEANSE_INFER_ENABLED)'
              : enabled === null
                ? 'Loading…'
                : current.length
                  ? `${current.length} of this project's own functions look like sanitizers; ${confirmed} confirmed. A confirmed one lowers the findings that pass only through it, from the next scan.`
                  : 'None found in this project yet. Scan it with the flag on, and the functions that escape, quote or validate input appear here.'}
          </div>
        </div>
        <span className="chip">Open</span>
      </summary>

      {error && <div className="error">{error}</div>}
      {enabled && (
        <div className="stack-gap">
          {current.map((entry) => (
            <div className="check-row" key={entry.id} data-testid="sanitizer-entry">
              <div className="check-row-head">
                <span className="check-name">
                  <span className="mono">
                    {entry.owner ? `${entry.owner}.` : ''}
                    {entry.name}
                  </span>{' '}
                  <span className="muted">
                    {entry.path}:{entry.lineStart}
                  </span>
                </span>
                <span className={STATUS_PILL[entry.status]}>{STATUS_LABEL[entry.status]}</span>
              </div>
              <div className="check-detail">
                {Object.entries(entry.classes).map(([cls, c]) => (
                  <div key={cls}>
                    <strong>{CLASS_LABEL[cls] ?? cls}</strong> <span className="mono">{c.score.toFixed(2)}</span>
                    <span className="muted"> · {c.evidence.join('; ')}</span>
                  </div>
                ))}
                {entry.decidedAt && (
                  <div className="muted">
                    {STATUS_LABEL[entry.status]} by {entry.decidedRole ?? 'a person'} on {new Date(entry.decidedAt).toLocaleDateString()}
                  </div>
                )}
                {canDecide && (
                  <div style={{ display: 'flex', gap: 8, marginTop: 6 }}>
                    {entry.status !== 'confirmed' && (
                      <button type="button" className="btn btn-primary btn-small" disabled={busy === entry.id} onClick={() => decide(entry, 'confirmed')}>
                        Confirm
                      </button>
                    )}
                    {entry.status !== 'rejected' && (
                      <button type="button" className="btn btn-small" disabled={busy === entry.id} onClick={() => decide(entry, 'rejected')}>
                        Reject
                      </button>
                    )}
                    {entry.status !== 'inferred' && (
                      <button type="button" className="btn btn-small" disabled={busy === entry.id} onClick={() => decide(entry, 'inferred')}>
                        Undo
                      </button>
                    )}
                  </div>
                )}
              </div>
            </div>
          ))}
          {entries.length > current.length && <p className="muted">{entries.length - current.length} earlier entries no longer match the current code and are kept for their decisions.</p>}
        </div>
      )}
    </details>
  );
}
