'use client';

import { useCallback, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { API_URL, api, getToken } from '@/lib/api';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';
import { DonutChart } from '@/components/charts/SimpleCharts';
import { scrubConsoleCopy } from '@/lib/consoleCopy';

interface Playbook {
  id: string;
  name: string;
  version: number;
  created_at?: string;
}

interface Execution {
  id: string;
  playbook_id: string;
  mode: string;
  state?: string;
  status?: string;
  created_at?: string;
}

interface ChangeRow {
  id: string;
  kind?: string;
  target?: string;
  state?: string;
  status?: string;
  created_at?: string;
  expires_at?: string | null;
}

interface ProtectedRow {
  id: string;
  kind?: string;
  value?: string;
  cidr?: string;
  reason?: string;
  note?: string;
  created_at?: string;
}

interface GameDayPayload {
  summary: { exercises: number; unapprovedApplies: number; rollbackRate: number | null; pass: boolean };
  phaseStatus: string;
  note?: string;
  entries?: Array<{ at: string; scenarioId: string; mode: string; unapprovedApplies: number; rollbackOk: boolean }>;
}

interface DryRunLedgerPayload {
  summary: {
    entries: number;
    agree: number;
    disagree: number;
    last7DaysDisagree: number;
    note: string;
  };
  entries?: Array<{ id: string; planId: string; vote: string; reason: string; recordedAt: string }>;
  note?: string;
}

interface PagesPayload {
  pages: Array<{ id: string; playbookId: string; reason: string; message: string; at: string }>;
  note?: string;
}

interface SweepPayload {
  expired: string[];
  drifted: string[];
  killUndone: number;
  phaseStatus?: string;
  note?: string;
}

export default function ResponsePage() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const [initialLoading, setInitialLoading] = useState(true);
  const [playbooks, setPlaybooks] = useState<Playbook[]>([]);
  const [executions, setExecutions] = useState<Execution[]>([]);
  const [changes, setChanges] = useState<ChangeRow[]>([]);
  const [protectedTargets, setProtectedTargets] = useState<ProtectedRow[]>([]);
  const [killOn, setKillOn] = useState(false);
  const [name, setName] = useState('block-probe-ip');
  const [bodyJson, setBodyJson] = useState(
    JSON.stringify(
      { steps: [{ adapter: 'fake_waf', action: 'block_ip', target: '203.0.113.10', ttlSeconds: 3600 }] },
      null,
      2,
    ),
  );
  const [error, setError] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [gameDay, setGameDay] = useState<GameDayPayload | null>(null);
  const [dryRunLedger, setDryRunLedger] = useState<DryRunLedgerPayload | null>(null);
  const [dryPlanId, setDryPlanId] = useState('');
  const [dryReason, setDryReason] = useState('');
  const [pageLog, setPageLog] = useState<PagesPayload | null>(null);
  const [lastSweep, setLastSweep] = useState<SweepPayload | null>(null);
  const [protectKind, setProtectKind] = useState('ip');
  const [protectValue, setProtectValue] = useState('');
  const [applyToken, setApplyToken] = useState('');

  const load = useCallback(() => {
    Promise.all([
      api<{ playbooks: Playbook[] }>('/platform/response/playbooks'),
      api<{ executions: Execution[] }>('/platform/response/executions'),
      api<{ settings: { kill_switch?: boolean } }>('/platform/response/settings'),
      api<GameDayPayload>('/platform/response/game-day'),
      api<DryRunLedgerPayload>('/platform/response/dry-run-ledger'),
      api<{ changes: ChangeRow[] }>('/platform/response/changes'),
      api<{ targets: ProtectedRow[] }>('/platform/response/protected-targets'),
      api<PagesPayload>('/platform/response/pages'),
    ])
      .then(([pb, ex, settings, gd, ledger, ch, pt, pages]) => {
        setPlaybooks(pb.playbooks ?? []);
        setExecutions(ex.executions ?? []);
        setKillOn(Boolean(settings.settings?.kill_switch));
        setGameDay(gd);
        setDryRunLedger(ledger);
        setChanges(ch.changes ?? []);
        setProtectedTargets(pt.targets ?? []);
        setPageLog(pages);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load response data'))
      .finally(() => setInitialLoading(false));
  }, []);

  const dryRunVoteChart = dryRunLedger
    ? [
        { name: 'agree', value: dryRunLedger.summary.agree ?? 0 },
        { name: 'disagree', value: dryRunLedger.summary.disagree ?? 0 },
      ]
    : [];

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
  }, [router, load]);

  async function savePlaybook() {
    setBusy(true);
    setNote('');
    try {
      let body: unknown;
      try {
        body = JSON.parse(bodyJson);
      } catch {
        throw new Error('Playbook JSON is invalid');
      }
      await api('/platform/response/playbooks', {
        method: 'POST',
        body: JSON.stringify({ name, body }),
      });
      setNote('Playbook version saved (schema validated).');
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function toggleKill(enabled: boolean) {
    setBusy(true);
    setNote('');
    try {
      await api('/platform/response/kill-switch', {
        method: 'PUT',
        body: JSON.stringify({ enabled }),
      });
      setKillOn(enabled);
      setNote(enabled ? 'Kill switch ON.' : 'Kill switch OFF.');
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function plan(playbookId: string, mode: 'dry_run' | 'live') {
    setBusy(true);
    setNote('');
    try {
      const r = await api<{ id?: string; mode?: string; state?: string }>('/platform/response/executions', {
        method: 'POST',
        body: JSON.stringify({ playbookId, mode }),
      });
      setNote(
        `${mode === 'live' ? 'Live' : 'Dry-run'} planned${r.id ? ` · ${r.id.slice(0, 12)}…` : ''} (${r.state ?? r.mode ?? 'ok'}).`,
      );
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : `${mode} plan failed`);
    } finally {
      setBusy(false);
    }
  }

  async function applyExecutionRow(executionId: string) {
    setBusy(true);
    setNote('');
    try {
      const r = await api<{ state?: string; changeIds?: string[] }>(
        `/platform/response/executions/${encodeURIComponent(executionId)}/apply`,
        {
          method: 'POST',
          body: JSON.stringify({ tokenHmac: applyToken.trim() || undefined }),
        },
      );
      setNote(
        `Applied${r.state ? ` · ${r.state}` : ''}${r.changeIds?.length ? ` · ${r.changeIds.length} change(s)` : ''}.`,
      );
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Apply failed');
    } finally {
      setBusy(false);
    }
  }

  async function runSweep() {
    setBusy(true);
    setNote('');
    try {
      const r = await api<SweepPayload>('/platform/response/sweep', {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setLastSweep(r);
      setNote(
        `Sweep: expired ${r.expired?.length ?? 0}, drifted ${r.drifted?.length ?? 0}, killUndone ${r.killUndone ?? 0}.`,
      );
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Sweep failed');
    } finally {
      setBusy(false);
    }
  }

  async function recordDryRunVote(vote: 'agree' | 'disagree') {
    setBusy(true);
    setNote('');
    try {
      const r = await api<DryRunLedgerPayload>('/platform/response/dry-run-ledger', {
        method: 'POST',
        body: JSON.stringify({
          planId: dryPlanId.trim() || `plan-${Date.now()}`,
          vote,
          reason: dryReason.trim() || (vote === 'agree' ? 'ok' : 'disputed'),
          source: 'eng-console',
        }),
      });
      setDryRunLedger(r);
      setDryPlanId('');
      setDryReason('');
      setNote(`Dry-run vote recorded (${vote}).`);
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Could not record dry-run vote');
    } finally {
      setBusy(false);
    }
  }

  async function exportDryRunLedger(format: 'json' | 'csv') {
    setBusy(true);
    setNote('');
    try {
      const token = getToken();
      const res = await fetch(
        `${API_URL}/platform/response/dry-run-ledger/export${format === 'csv' ? '?format=csv' : ''}`,
        { headers: token ? { Authorization: `Bearer ${token}` } : {} },
      );
      if (!res.ok) throw new Error(`Export failed (${res.status})`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = format === 'csv' ? 'dry-run-ledger.csv' : 'dry-run-ledger.json';
      a.click();
      URL.revokeObjectURL(url);
      setNote('Dry-run ledger exported.');
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Export failed');
    } finally {
      setBusy(false);
    }
  }

  async function recordStubExercise() {
    setBusy(true);
    setNote('');
    try {
      const r = await api<GameDayPayload>('/platform/response/game-day', {
        method: 'POST',
        body: JSON.stringify({
          scenarioId: `console-${Date.now()}`,
          mode: 'dry_run',
          killSwitchEngaged: killOn,
          unapprovedApplies: 0,
          rollbackOk: true,
          note: 'console stub exercise',
        }),
      });
      setGameDay(r);
      setNote(`Recorded stub exercise · total ${r.summary?.exercises ?? '—'}.`);
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Could not record game-day stub');
    } finally {
      setBusy(false);
    }
  }

  async function addProtected() {
    const value = protectValue.trim();
    if (!value) return;
    setBusy(true);
    setNote('');
    try {
      await api('/platform/response/protected-targets', {
        method: 'POST',
        body: JSON.stringify({ kind: protectKind, value, reason: 'console' }),
      });
      setNote(`Protected target added: ${protectKind} ${value}`);
      setProtectValue('');
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Protect failed');
    } finally {
      setBusy(false);
    }
  }

  if (initialLoading && playbooks.length === 0 && !error) {
    return <RouteSkeleton rows={6} />;
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">Approved response</h1>
          <p className="muted">
            Schema refuses block-without-TTL and irreversible-without-admin. Dry-run always previews; kill
            blocks live and undoes expiring changes.
          </p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseManualHelpButton onClick={openHelp} testId="response-help" />
          <button type="button" className="ghost-btn btn-small" onClick={load}>
            Refresh
          </button>
        </div>
      </div>

      <PhaseManual
        content={MANUALS.response}
        tip={{ showWhen: !initialLoading && playbooks.length === 0, dismissKey: 'empty', variant: 'first-run' }}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="response"
      />

      {killOn && (
        <div className="error" role="status" data-testid="kill-switch-banner">
          Kill switch is ON — live apply is blocked; dry-run preview still works. Expiring changes were undone.
        </div>
      )}

      <div className="panel stack-gap">
        <div className="metric-label">Playbook editor</div>
        <div className="row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <label className="stack-gap" style={{ minWidth: 200 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Name
            </span>
            <input
              className="input"
              value={name}
              onChange={(e) => setName(e.target.value)}
              data-testid="response-playbook-name"
            />
          </label>
          <button
            type="button"
            className="primary-btn btn-small"
            disabled={busy || !name.trim()}
            onClick={savePlaybook}
            data-testid="response-playbook-save"
          >
            Save playbook
          </button>
          <button type="button" className="ghost-btn btn-small" disabled={busy} onClick={() => toggleKill(!killOn)}>
            {killOn ? 'Disable kill switch' : 'Enable kill switch'}
          </button>
        </div>
        <textarea
          className="input"
          rows={8}
          value={bodyJson}
          onChange={(e) => setBodyJson(e.target.value)}
          data-testid="response-playbook-body"
          style={{ fontFamily: 'monospace', fontSize: 12 }}
        />
        {note && <span className="muted">{note}</span>}
      </div>

      {error && <div className="error">{error}</div>}

      <div className="panel stack-gap" data-testid="response-dry-run-ledger">
        <div className="metric-label">Dry-run ledger (eng stub · not T-P6-DR-01)</div>
        <p className="muted" style={{ fontSize: 13 }}>
          {scrubConsoleCopy(dryRunLedger?.summary.note) ??
            scrubConsoleCopy(dryRunLedger?.note) ??
            'Record partner agree/disagree on planned actions. Two-week zero-dispute week remains partner-owned.'}
        </p>
        {(dryRunLedger?.summary.agree ?? 0) + (dryRunLedger?.summary.disagree ?? 0) > 0 && (
          <DonutChart data={dryRunVoteChart} title="Dry-run votes" />
        )}
        <div className="row" style={{ gap: 16, flexWrap: 'wrap', fontSize: 13 }}>
          <span>
            Entries: <strong>{dryRunLedger?.summary.entries ?? 0}</strong>
          </span>
          <span>
            Agree: <strong>{dryRunLedger?.summary.agree ?? 0}</strong>
          </span>
          <span>
            Disagree: <strong>{dryRunLedger?.summary.disagree ?? 0}</strong>
          </span>
          <span>
            Last-7d disagree: <strong>{dryRunLedger?.summary.last7DaysDisagree ?? 0}</strong>
          </span>
          
        </div>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <label className="stack-gap" style={{ minWidth: 160 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Plan id
            </span>
            <input
              className="input"
              value={dryPlanId}
              onChange={(e) => setDryPlanId(e.target.value)}
              placeholder="execution or plan id"
              data-testid="dry-run-plan-id"
            />
          </label>
          <label className="stack-gap" style={{ flex: 1, minWidth: 180 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Reason
            </span>
            <input
              className="input"
              value={dryReason}
              onChange={(e) => setDryReason(e.target.value)}
              placeholder="optional"
              data-testid="dry-run-reason"
            />
          </label>
          <button
            type="button"
            className="ghost-btn btn-small"
            disabled={busy}
            onClick={() => void recordDryRunVote('agree')}
            data-testid="dry-run-agree"
          >
            Agree
          </button>
          <button
            type="button"
            className="ghost-btn btn-small"
            disabled={busy}
            onClick={() => void recordDryRunVote('disagree')}
            data-testid="dry-run-disagree"
          >
            Disagree
          </button>
          <button
            type="button"
            className="ghost-btn btn-small"
            disabled={busy}
            onClick={() => void exportDryRunLedger('csv')}
            data-testid="dry-run-export-csv"
          >
            Export CSV
          </button>
          <button
            type="button"
            className="ghost-btn btn-small"
            disabled={busy}
            onClick={() => void exportDryRunLedger('json')}
            data-testid="dry-run-export-json"
          >
            Export JSON
          </button>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="response-game-day">
        <div className="metric-label">Game-day log (eng stub)</div>
        <p className="muted" style={{ fontSize: 13 }}>
          {scrubConsoleCopy(gameDay?.note) ?? 'Eng stub exercises for rehearsal.'}
        </p>
        <div className="row" style={{ gap: 16, flexWrap: 'wrap', fontSize: 13 }}>
          <span>
            Exercises: <strong>{gameDay?.summary.exercises ?? 0}</strong>
          </span>
          <span>
            Unapproved applies: <strong>{gameDay?.summary.unapprovedApplies ?? 0}</strong>
          </span>
          <span>
            Rollback rate:{' '}
            <strong>
              {gameDay?.summary.rollbackRate == null ? '—' : `${Math.round(gameDay.summary.rollbackRate * 100)}%`}
            </strong>
          </span>
          <span className="badge">{gameDay?.summary.pass ? 'stub pass' : 'open'}</span>
          <button type="button" className="ghost-btn btn-small" disabled={busy} onClick={() => void recordStubExercise()} data-testid="game-day-record">
            Record stub exercise
          </button>
        </div>
        {(gameDay?.entries?.length ?? 0) > 0 && (
          <ul style={{ margin: 0, paddingLeft: 18 }} data-testid="game-day-entries">
            {gameDay!.entries!.slice(-5).reverse().map((e) => (
              <li key={`${e.at}-${e.scenarioId}`} className="muted">
                {e.mode} · {e.scenarioId} · unapproved {e.unapprovedApplies} · rollback {e.rollbackOk ? 'ok' : 'fail'}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="panel stack-gap" data-testid="response-sweep">
        <div className="metric-label">Expiry / drift sweep (eng stub)</div>
        <p className="muted" style={{ fontSize: 13 }}>
          {scrubConsoleCopy(lastSweep?.note) ?? 'Undoes expired blocks and lists FakeWaf drift.'}
        </p>
        <div className="row" style={{ gap: 16, flexWrap: 'wrap', fontSize: 13, alignItems: 'center' }}>
          <span>
            Last expired: <strong>{lastSweep?.expired?.length ?? '—'}</strong>
          </span>
          <span>
            Last drifted: <strong>{lastSweep?.drifted?.length ?? '—'}</strong>
          </span>
          <span className="badge">eng sweep stub</span>
          <button
            type="button"
            className="ghost-btn btn-small"
            disabled={busy}
            onClick={() => void runSweep()}
            data-testid="response-sweep-run"
          >
            Run sweep
          </button>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="response-pages">
        <div className="metric-label">On-call pages (eng stub · WP-6.3)</div>
        <p className="muted" style={{ fontSize: 13 }}>
          {scrubConsoleCopy(pageLog?.note) ??
            'Live apply that hits maxActionsPerHour queues a page here.'}
        </p>
        <div className="row" style={{ gap: 16, fontSize: 13 }}>
          <span>
            Queued: <strong>{pageLog?.pages?.length ?? 0}</strong>
          </span>
          
        </div>
        {(pageLog?.pages?.length ?? 0) > 0 && (
          <ul style={{ margin: 0, paddingLeft: 18 }} data-testid="response-page-entries">
            {pageLog!.pages!.slice(0, 5).map((p) => (
              <li key={p.id} className="muted">
                {p.reason} · {p.playbookId} · {p.message}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="panel stack-gap" data-testid="response-protected">
        <div className="metric-label">Protected targets</div>
        <div className="row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <select className="input" value={protectKind} onChange={(e) => setProtectKind(e.target.value)} style={{ maxWidth: 120 }}>
            <option value="ip">ip</option>
            <option value="host">host</option>
            <option value="account">account</option>
          </select>
          <input
            className="input"
            placeholder="203.0.113.10"
            value={protectValue}
            onChange={(e) => setProtectValue(e.target.value)}
            style={{ minWidth: 200 }}
            data-testid="protect-value"
          />
          <button type="button" className="ghost-btn btn-small" disabled={busy || !protectValue.trim()} onClick={addProtected}>
            Protect
          </button>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Kind</th>
                <th>Value</th>
                <th>Reason</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {protectedTargets.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    No protected targets yet.
                  </td>
                </tr>
              ) : (
                protectedTargets.map((t) => (
                  <tr key={t.id}>
                    <td>
                      <span className="badge">{t.kind ?? '—'}</span>
                    </td>
                    <td style={{ fontFamily: 'monospace', fontSize: 12 }}>{t.value ?? t.cidr ?? '—'}</td>
                    <td className="muted">{t.reason ?? t.note ?? '—'}</td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {t.created_at ?? '—'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap">
        <div className="metric-label">Playbooks</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Version</th>
                <th>Id</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {playbooks.length === 0 ? (
                <tr>
                  <td colSpan={5} className="muted">
                    No playbooks yet.
                  </td>
                </tr>
              ) : (
                playbooks.map((p) => (
                  <tr key={p.id}>
                    <td>{p.name}</td>
                    <td>{p.version}</td>
                    <td className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }}>
                      {p.id.slice(0, 12)}…
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {p.created_at ?? '—'}
                    </td>
                    <td>
                      <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                        <button
                          type="button"
                          className="primary-btn btn-small"
                          disabled={busy}
                          data-testid={`dry-run-${p.id}`}
                          onClick={() => plan(p.id, 'dry_run')}
                        >
                          Dry-run
                        </button>
                        <button
                          type="button"
                          className="ghost-btn btn-small"
                          disabled={busy || killOn}
                          data-testid={`live-plan-${p.id}`}
                          onClick={() => plan(p.id, 'live')}
                          title={killOn ? 'Kill switch blocks live plan' : 'Plan live execution (still needs apply + token)'}
                        >
                          Plan live
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="response-apply-panel">
        <div className="metric-label">Apply execution</div>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          Live apply requires the SEAL approval token HMAC from Approvals. Dry-run apply does not.
        </p>
        <input
          className="input"
          value={applyToken}
          onChange={(e) => setApplyToken(e.target.value)}
          placeholder="tokenHmac (required for live)"
          style={{ minWidth: 280, maxWidth: 480 }}
          data-testid="response-apply-token"
        />
      </div>

      <div className="panel stack-gap">
        <div className="metric-label">Executions</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Id</th>
                <th>Mode</th>
                <th>State</th>
                <th>Playbook</th>
                <th>Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {executions.length === 0 ? (
                <tr>
                  <td colSpan={6} className="muted">
                    No executions yet.
                  </td>
                </tr>
              ) : (
                executions.map((ex) => (
                  <tr key={ex.id}>
                    <td style={{ fontFamily: 'monospace', fontSize: 12 }}>{ex.id.slice(0, 12)}…</td>
                    <td>
                      <span className="badge">{ex.mode}</span>
                    </td>
                    <td>{ex.state ?? ex.status ?? '—'}</td>
                    <td className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }}>
                      {String(ex.playbook_id).slice(0, 12)}…
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {ex.created_at ?? '—'}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="ghost-btn btn-small"
                        disabled={busy || (ex.mode === 'live' && killOn)}
                        data-testid={`apply-${ex.id}`}
                        onClick={() => applyExecutionRow(ex.id)}
                      >
                        Apply
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="response-changes">
        <div className="metric-label">Change records</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Id</th>
                <th>Kind</th>
                <th>Target</th>
                <th>State</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {changes.length === 0 ? (
                <tr>
                  <td colSpan={5} className="muted">
                    No change records yet.
                  </td>
                </tr>
              ) : (
                changes.map((c) => (
                  <tr key={c.id}>
                    <td style={{ fontFamily: 'monospace', fontSize: 12 }}>{c.id.slice(0, 12)}…</td>
                    <td>{c.kind ?? '—'}</td>
                    <td style={{ fontFamily: 'monospace', fontSize: 12 }}>{c.target ?? '—'}</td>
                    <td>
                      <span className="badge">{c.state ?? c.status ?? '—'}</span>
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {c.created_at ?? '—'}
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
