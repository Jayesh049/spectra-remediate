'use client';

/**
 * Finding ownership assign + SLA clock (Slice D B3 / Choice 1.A).
 * Calls existing /platform/ownership* and /platform/sla — never invents local policy.
 */
import { useCallback, useEffect, useState } from 'react';
import { api } from '@/lib/api';

type Ownership = {
  finding_id?: string;
  findingId?: string;
  owner_handle?: string;
  ownerHandle?: string;
  source?: string;
} | null;

type SlaPolicy = {
  act_days?: number;
  attend_days?: number;
  actDays?: number;
  attendDays?: number;
} | null;

type FixAttempt = {
  id?: string;
  state?: string;
  created_at?: string;
  createdAt?: string;
  outcome?: string;
};

export function OwnershipPanel({ findingId }: { findingId: string }) {
  const [ownership, setOwnership] = useState<Ownership>(null);
  const [sla, setSla] = useState<SlaPolicy>(null);
  const [attempts, setAttempts] = useState<FixAttempt[]>([]);
  const [handle, setHandle] = useState('');
  const [filePath, setFilePath] = useState('');
  const [codeownersText, setCodeownersText] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    api<{ ownership: Ownership }>(`/platform/ownership/${encodeURIComponent(findingId)}`)
      .then((r) => setOwnership(r.ownership))
      .catch(() => setOwnership(null));
    api<{ policy: SlaPolicy }>('/platform/sla')
      .then((r) => setSla(r.policy))
      .catch(() => setSla(null));
    api<{ attempts?: FixAttempt[]; fixAttempts?: FixAttempt[] }>(
      `/security/findings/${encodeURIComponent(findingId)}/fix-attempts`,
    )
      .then((r) => setAttempts(r.attempts ?? r.fixAttempts ?? []))
      .catch(() => setAttempts([]));
  }, [findingId]);

  useEffect(() => {
    load();
  }, [load]);

  async function assign() {
    if (!handle.trim()) return;
    setBusy(true);
    setNote('');
    try {
      await api(`/platform/ownership/${encodeURIComponent(findingId)}`, {
        method: 'PUT',
        body: JSON.stringify({ ownerHandle: handle.trim(), source: 'manual' }),
      });
      setNote('Owner assigned.');
      setHandle('');
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Assign failed');
    } finally {
      setBusy(false);
    }
  }

  async function fromCodeowners() {
    if (!filePath.trim() || !codeownersText.trim()) return;
    setBusy(true);
    setNote('');
    try {
      await api(`/platform/ownership/${encodeURIComponent(findingId)}/from-codeowners`, {
        method: 'POST',
        body: JSON.stringify({
          filePath: filePath.trim(),
          codeownersText: codeownersText,
        }),
      });
      setNote('Owner set from CODEOWNERS match.');
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'CODEOWNERS assign failed');
    } finally {
      setBusy(false);
    }
  }

  async function startFix() {
    setBusy(true);
    setNote('');
    try {
      const r = await api<{ attempt?: { state?: string }; error?: string }>(
        `/security/findings/${encodeURIComponent(findingId)}/fix-attempts`,
        { method: 'POST', body: JSON.stringify({}) },
      );
      setNote(`Fix attempt queued (${r.attempt?.state ?? 'ok'}). Free plan may return 402.`);
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Start fix failed');
    } finally {
      setBusy(false);
    }
  }

  const owner = ownership?.owner_handle ?? ownership?.ownerHandle ?? null;
  const actDays = Number(sla?.act_days ?? sla?.actDays ?? 7);
  const attendDays = Number(sla?.attend_days ?? sla?.attendDays ?? 30);

  return (
    <div className="panel stack-gap" data-testid="ownership-panel">
      <div className="metric-label">Ownership & SLA</div>
      <p className="muted" style={{ margin: 0 }}>
        Current owner: {owner ? <strong data-testid="ownership-current">{owner}</strong> : 'unassigned'}
        {ownership?.source ? ` · ${ownership.source}` : ''}
      </p>
      <p className="muted" style={{ margin: 0 }} data-testid="ownership-sla">
        SLA: act within {actDays} day{actDays === 1 ? '' : 's'} · attend within {attendDays} day
        {attendDays === 1 ? '' : 's'}
      </p>
      <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <input
          className="input"
          placeholder="@owner"
          value={handle}
          onChange={(e) => setHandle(e.target.value)}
          data-testid="ownership-handle"
          style={{ minWidth: 160 }}
        />
        <button
          type="button"
          className="ghost-btn btn-small"
          disabled={busy || !handle.trim()}
          onClick={assign}
          data-testid="ownership-assign"
        >
          Assign
        </button>
        <button type="button" className="btn btn--primary btn-small" disabled={busy} onClick={startFix} data-testid="start-fix">
          Start fix
        </button>
      </div>
      <div className="stack-gap" data-testid="ownership-codeowners" style={{ gap: 8 }}>
        <div className="muted" style={{ fontSize: 12 }}>
          From CODEOWNERS
        </div>
        <input
          className="input"
          placeholder="path/to/file.ts"
          value={filePath}
          onChange={(e) => setFilePath(e.target.value)}
          data-testid="ownership-file-path"
        />
        <textarea
          className="input"
          placeholder={'* @team-security\napps/api/ @api-owners'}
          value={codeownersText}
          onChange={(e) => setCodeownersText(e.target.value)}
          data-testid="ownership-codeowners-text"
          rows={3}
          style={{ fontFamily: 'monospace', fontSize: 12, width: '100%' }}
        />
        <button
          type="button"
          className="ghost-btn btn-small"
          disabled={busy || !filePath.trim() || !codeownersText.trim()}
          onClick={fromCodeowners}
          data-testid="ownership-from-codeowners"
        >
          Assign from CODEOWNERS
        </button>
      </div>
      <div className="stack-gap" data-testid="fix-attempts" style={{ gap: 6 }}>
        <div className="muted" style={{ fontSize: 12 }}>
          Fix attempts
        </div>
        {attempts.length === 0 ? (
          <p className="muted" style={{ margin: 0, fontSize: 12 }}>
            No fix attempts yet.
          </p>
        ) : (
          <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12 }}>
            {attempts.slice(0, 8).map((a, i) => (
              <li key={a.id ?? i}>
                {a.state ?? a.outcome ?? 'queued'}
                {a.created_at || a.createdAt ? ` · ${a.created_at ?? a.createdAt}` : ''}
              </li>
            ))}
          </ul>
        )}
      </div>
      {note && <span className="muted">{note}</span>}
    </div>
  );
}
