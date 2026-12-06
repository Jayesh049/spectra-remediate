'use client';

import Link from 'next/link';
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';
import { DonutChart } from '@/components/charts/SimpleCharts';

interface AgentRun {
  id: string;
  state?: string;
  status?: string;
  incident_id?: string | null;
  step_count?: number;
  cost_usd?: number;
  max_steps?: number;
  max_cost_usd?: number;
  created_at?: string;
  createdAt?: string;
}

interface ToolCall {
  id: string;
  tier: string;
  tool_name: string;
  args_json?: unknown;
  result_json?: unknown;
  result_status?: string | null;
  created_at?: string;
}

interface CatalogTool {
  name: string;
  tier: string;
  description: string;
}

interface AgentLimits {
  maxSteps: number;
  maxCostUsd: number;
  maxRepeats: number;
}

interface IncidentRow {
  id: string;
  title?: string | null;
  status?: string | null;
}

interface InvestigateOutcome {
  toolName: string;
  ok: boolean;
  code?: string;
  error?: string;
}

function argsPreview(args: unknown): { summary: string; pairs: Array<{ k: string; v: string }> } {
  if (args == null || (typeof args === 'object' && !Array.isArray(args) && Object.keys(args as object).length === 0)) {
    return { summary: '—', pairs: [] };
  }
  if (typeof args !== 'object' || Array.isArray(args)) {
    const s = JSON.stringify(args);
    return { summary: s.length > 80 ? `${s.slice(0, 80)}…` : s, pairs: [] };
  }
  const pairs = Object.entries(args as Record<string, unknown>).map(([k, v]) => ({
    k,
    v: typeof v === 'string' ? v : JSON.stringify(v),
  }));
  const summary = pairs
    .slice(0, 3)
    .map((p) => `${p.k}=${p.v.length > 40 ? `${p.v.slice(0, 40)}…` : p.v}`)
    .join(', ');
  return { summary: summary || '—', pairs };
}

function resultPreview(result: unknown): string {
  if (result == null) return '';
  if (typeof result === 'object' && result !== null && 'truncated' in result && (result as { truncated?: boolean }).truncated) {
    const preview = (result as { preview?: string }).preview ?? '';
    return `truncated · ${preview.slice(0, 120)}${preview.length > 120 ? '…' : ''}`;
  }
  const s = JSON.stringify(result);
  return s.length > 160 ? `${s.slice(0, 160)}…` : s;
}

function statusBadgeClass(status: string | null | undefined): string {
  if (status === 'awaiting_approval' || status === 'truncated') return 'badge badge-warn';
  if (status === 'ok' || status === 'applied') return 'badge badge-success';
  return 'badge';
}

export default function AgentPage() {
  return (
    <Suspense fallback={<div className="muted">Loading…</div>}>
      <AgentPageInner />
    </Suspense>
  );
}

function AgentPageInner() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const searchParams = useSearchParams();
  const [runs, setRuns] = useState<AgentRun[]>([]);
  const [initialLoading, setInitialLoading] = useState(true);
  const [catalog, setCatalog] = useState<CatalogTool[]>([]);
  const [limits, setLimits] = useState<AgentLimits>({ maxSteps: 12, maxCostUsd: 0.5, maxRepeats: 2 });
  const [incidents, setIncidents] = useState<IncidentRow[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [tools, setTools] = useState<ToolCall[]>([]);
  const [toolName, setToolName] = useState('list_findings');
  const [argsText, setArgsText] = useState('{}');
  const [resumeApprovalId, setResumeApprovalId] = useState('');
  const [resumeToken, setResumeToken] = useState('');
  const [incidentId, setIncidentId] = useState('');
  const [selectedRun, setSelectedRun] = useState<AgentRun | null>(null);
  const [lastOutcomes, setLastOutcomes] = useState<InvestigateOutcome[] | null>(null);
  const [lastPlanner, setLastPlanner] = useState<{ source?: string; note?: string } | null>(null);
  const [error, setError] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const deepLinkRunHandled = useRef(false);

  useEffect(() => {
    const approvalId = searchParams.get('approvalId');
    const tokenHmac = searchParams.get('tokenHmac');
    const fromIncident = searchParams.get('incidentId');
    if (approvalId) setResumeApprovalId(approvalId);
    if (tokenHmac) setResumeToken(tokenHmac);
    if (fromIncident) setIncidentId(fromIncident);
  }, [searchParams]);

  const load = useCallback(() => {
    return Promise.all([
      api<{ runs: AgentRun[] }>('/platform/agent/runs'),
      api<{
        tools: CatalogTool[];
        limits?: AgentLimits;
      }>('/platform/agent/tools'),
      api<{ incidents: IncidentRow[] }>('/platform/incidents').catch(() => ({ incidents: [] as IncidentRow[] })),
    ])
      .then(([r, t, inc]) => {
        setRuns(r.runs ?? []);
        setCatalog(t.tools ?? []);
        if (t.limits) setLimits(t.limits);
        setIncidents(inc.incidents ?? []);
        setError('');
        return r.runs ?? [];
      })
      .catch((e) => {
        setError(e instanceof Error ? e.message : 'Could not load runs');
        return [] as AgentRun[];
      })
      .finally(() => setInitialLoading(false));
  }, []);

  const toolOutcomeChart = useMemo(() => {
    const counts = new Map<string, number>();
    for (const t of tools) {
      const key = t.result_status ?? 'unknown';
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    return [...counts.entries()].map(([name, value]) => ({ name, value }));
  }, [tools]);

  async function selectRun(id: string) {
    setSelectedId(id);
    try {
      const r = await api<{ run: AgentRun; tools: ToolCall[] }>(
        `/platform/agent/runs/${encodeURIComponent(id)}`,
      );
      setSelectedRun(r.run ?? null);
      setTools(r.tools ?? []);
      const pending = (r.tools ?? []).find((t) => t.result_status === 'awaiting_approval');
      if (pending) {
        const result = pending.result_json as { awaiting_approval?: string } | null;
        if (result?.awaiting_approval) setResumeApprovalId(result.awaiting_approval);
      }
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Could not load tools');
    }
  }

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    void load().then(() => {
      const runId = searchParams.get('runId') || searchParams.get('sourceId');
      if (runId && !deepLinkRunHandled.current) {
        deepLinkRunHandled.current = true;
        void selectRun(runId);
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- deep-link once on mount
  }, [router, load]);

  async function startRun() {
    setBusy(true);
    setNote('');
    setLastOutcomes(null);
    setLastPlanner(null);
    try {
      const body: { incidentId?: string } = {};
      if (incidentId.trim()) body.incidentId = incidentId.trim();
      const run = await api<{ id: string }>('/platform/agent/runs', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      await api(`/platform/agent/runs/${run.id}/tools`, {
        method: 'POST',
        body: JSON.stringify({
          toolName: 'list_findings',
          args: { limit: 10 },
        }),
      });
      setNote(
        body.incidentId
          ? `Run ${run.id} started on incident ${body.incidentId}.`
          : `Run ${run.id} started with list_findings.`,
      );
      await load();
      await selectRun(run.id);
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function resumeBudget() {
    if (!selectedId) return;
    setBusy(true);
    setNote('');
    try {
      await api(`/platform/agent/runs/${encodeURIComponent(selectedId)}/resume-budget`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setNote('Budget extended — run is running again.');
      await selectRun(selectedId);
      await load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Budget resume failed');
    } finally {
      setBusy(false);
    }
  }

  async function invokeTool() {
    if (!selectedId) return;
    setBusy(true);
    setNote('');
    try {
      let args: unknown = {};
      try {
        args = JSON.parse(argsText || '{}');
      } catch {
        throw new Error('Args must be valid JSON');
      }
      const result = await api<{
        approvalId?: string | null;
        resultStatus?: string;
        tier?: string;
      }>(`/platform/agent/runs/${encodeURIComponent(selectedId)}/tools`, {
        method: 'POST',
        body: JSON.stringify({ toolName, args }),
      });
      if (result.approvalId) {
        setResumeApprovalId(result.approvalId);
        setNote(`ACT parked — approval ${result.approvalId}. Approve as another user, then resume.`);
      } else {
        setNote(`Tool ${toolName} → ${result.resultStatus ?? 'ok'}`);
      }
      await selectRun(selectedId);
      await load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function scriptedInvestigate() {
    if (!selectedId) return;
    setBusy(true);
    setNote('');
    try {
      const result = await api<{
        run?: { state?: string };
        outcomes?: InvestigateOutcome[];
        note?: string;
      }>(`/platform/agent/runs/${encodeURIComponent(selectedId)}/investigate`, {
        method: 'POST',
        body: JSON.stringify({
          mode: 'scripted',
          steps: [
            { toolName: 'list_findings', args: { limit: 10 } },
            { toolName: 'propose_fix', args: { findingId: 'console', summary: 'review top findings' } },
            {
              toolName: 'finish_investigation',
              args: { narrative: 'Console scripted investigate (not LLM).' },
            },
          ],
        }),
      });
      setLastOutcomes(result.outcomes ?? []);
      setLastPlanner({ source: 'scripted', note: result.note });
      const ok = (result.outcomes ?? []).filter((o) => o.ok).length;
      setNote(
        `Scripted investigate ${ok}/${result.outcomes?.length ?? 0} · state ${result.run?.state ?? '—'} · ${result.note ?? ''}`,
      );
      await selectRun(selectedId);
      await load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Investigate failed');
    } finally {
      setBusy(false);
    }
  }

  async function plannedInvestigate() {
    if (!selectedId) return;
    setBusy(true);
    setNote('');
    try {
      const result = await api<{
        run?: { state?: string };
        outcomes?: InvestigateOutcome[];
        planner?: { source?: string; note?: string };
        note?: string;
      }>(`/platform/agent/runs/${encodeURIComponent(selectedId)}/investigate`, {
        method: 'POST',
        body: JSON.stringify({ mode: 'heuristic' }),
      });
      setLastOutcomes(result.outcomes ?? []);
      setLastPlanner(result.planner ?? { source: 'heuristic', note: result.note });
      const ok = (result.outcomes ?? []).filter((o) => o.ok).length;
      setNote(
        `Investigate (${result.planner?.source ?? 'heuristic'}) ${ok}/${result.outcomes?.length ?? 0} · state ${result.run?.state ?? '—'} · ${result.note ?? ''}`,
      );
      await selectRun(selectedId);
      await load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Investigate failed');
    } finally {
      setBusy(false);
    }
  }

  async function resumeRun() {
    if (!selectedId || !resumeApprovalId || !resumeToken) return;
    setBusy(true);
    setNote('');
    try {
      await api(`/platform/agent/runs/${encodeURIComponent(selectedId)}/resume`, {
        method: 'POST',
        body: JSON.stringify({ approvalId: resumeApprovalId, tokenHmac: resumeToken }),
      });
      setNote('Resumed through SEAL gate.');
      setResumeToken('');
      await selectRun(selectedId);
      await load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Resume failed');
    } finally {
      setBusy(false);
    }
  }

  async function finishRun(state: 'completed' | 'cancelled') {
    if (!selectedId) return;
    setBusy(true);
    setNote('');
    try {
      await api(`/platform/agent/runs/${encodeURIComponent(selectedId)}/complete`, {
        method: 'POST',
        body: JSON.stringify({ state }),
      });
      setNote(state === 'completed' ? 'Run marked completed.' : 'Run cancelled.');
      await selectRun(selectedId);
      await load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Could not update run');
    } finally {
      setBusy(false);
    }
  }

  const selected = catalog.find((t) => t.name === toolName);
  const maxSteps = Number(selectedRun?.max_steps ?? limits.maxSteps ?? 12);
  const maxCost = Number(selectedRun?.max_cost_usd ?? limits.maxCostUsd ?? 0.5);
  const stepsUsed = Number(selectedRun?.step_count ?? 0);
  const costUsed = Number(selectedRun?.cost_usd ?? 0);
  const stepsPct = maxSteps > 0 ? Math.min(100, (stepsUsed / maxSteps) * 100) : 0;
  const costPct = maxCost > 0 ? Math.min(100, (costUsed / maxCost) * 100) : 0;
  const sealReady = Boolean(resumeApprovalId && resumeToken);

  if (initialLoading && runs.length === 0 && !error) {
    return <RouteSkeleton rows={6} />;
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">AI security agent</h1>
          <p className="muted" style={{ marginBottom: 4 }}>
            Declared ToolRegistry only. READ/PROPOSE run immediately; ACT parks SEAL approval and resumes via gate.
          </p>
          <p className="muted" style={{ margin: 0, fontSize: 13 }}>
            Default budget: {limits.maxSteps} steps / ${limits.maxCostUsd.toFixed(2)} / max {limits.maxRepeats} repeats
          </p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center', flexWrap: 'wrap' }} data-testid="agent-start">
          <PhaseManualHelpButton onClick={openHelp} testId="agent-help" />
          <select
            className="input"
            value={incidentId}
            onChange={(e) => setIncidentId(e.target.value)}
            data-testid="agent-incident-id"
            style={{ maxWidth: 260 }}
            aria-label="Incident"
          >
            <option value="">Incident (optional)</option>
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {(inc.title || inc.id).slice(0, 48)}
                {inc.status ? ` · ${inc.status}` : ''}
              </option>
            ))}
          </select>
          <button type="button" className="ghost-btn btn-small" onClick={() => void load()}>
            Refresh
          </button>
          <button
            type="button"
            className="primary-btn btn-small"
            disabled={busy}
            onClick={startRun}
            data-testid="agent-start-run"
          >
            Start run
          </button>
        </div>
      </div>

      {error && <div className="error">{error}</div>}
      {note && <span className="muted">{note}</span>}

      <PhaseManual
        content={MANUALS.agent}
        tip={{ showWhen: !initialLoading && runs.length === 0, dismissKey: 'empty', variant: 'first-run' }}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="agent"
      />

      {toolOutcomeChart.length > 0 && selectedId && (
        <DonutChart data={toolOutcomeChart} title="Tool outcomes (selected run)" />
      )}

      <div className="panel stack-gap" data-testid="agent-runs">
        <div className="metric-label">Runs</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Id</th>
                <th>State</th>
                <th>Incident</th>
                <th>Steps</th>
                <th>Cost</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {runs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="muted">
                    No agent runs yet.
                  </td>
                </tr>
              ) : (
                runs.map((run) => (
                  <tr
                    key={run.id}
                    data-testid="agent-run-row"
                    data-run-id={run.id}
                    style={{
                      cursor: 'pointer',
                      background: selectedId === run.id ? 'rgba(255,255,255,0.04)' : undefined,
                    }}
                    onClick={() => selectRun(run.id)}
                  >
                    <td style={{ fontFamily: 'monospace', fontSize: 12 }}>{run.id.slice(0, 12)}…</td>
                    <td>
                      <span className="badge">{run.state ?? run.status ?? '—'}</span>
                    </td>
                    <td className="muted" style={{ fontFamily: 'monospace', fontSize: 11 }}>
                      {run.incident_id ? `${String(run.incident_id).slice(0, 10)}…` : '—'}
                    </td>
                    <td>
                      {run.step_count ?? 0}
                      {run.max_steps != null ? ` / ${run.max_steps}` : ''}
                    </td>
                    <td className="muted">{Number(run.cost_usd ?? 0).toFixed(2)}</td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {run.created_at ?? run.createdAt ?? '—'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selectedId && selectedRun && (
        <>
          <div className="panel stack-gap" data-testid="agent-selected-run">
            <div className="metric-label">
              Selected run · {selectedId.slice(0, 12)}…{' '}
              <span className="badge">{selectedRun.state ?? selectedRun.status ?? '—'}</span>
            </div>
            {selectedRun.incident_id && (
              <p className="muted" style={{ margin: 0, fontSize: 13 }}>
                Incident{' '}
                <Link href={`/incidents/${encodeURIComponent(String(selectedRun.incident_id))}`}>
                  {String(selectedRun.incident_id).slice(0, 16)}…
                </Link>
              </p>
            )}
            <div className="stack-gap" style={{ gap: 10 }}>
              <div data-testid="agent-budget-steps">
                <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                  <span className="muted" style={{ fontSize: 12 }}>
                    Steps
                  </span>
                  <span style={{ fontSize: 12, fontFamily: 'monospace' }}>
                    {stepsUsed} / {maxSteps}
                  </span>
                </div>
                <div className="analysis-bar" data-testid="agent-budget-steps-bar">
                  <div className="analysis-bar-fill" style={{ width: `${stepsPct}%` }} />
                </div>
              </div>
              <div data-testid="agent-budget-cost">
                <div className="row" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                  <span className="muted" style={{ fontSize: 12 }}>
                    Cost (USD)
                  </span>
                  <span style={{ fontSize: 12, fontFamily: 'monospace' }}>
                    ${costUsed.toFixed(2)} / ${maxCost.toFixed(2)}
                  </span>
                </div>
                <div className="analysis-bar" data-testid="agent-budget-cost-bar">
                  <div className="analysis-bar-fill" style={{ width: `${costPct}%` }} />
                </div>
              </div>
            </div>
          </div>

          <div className="panel stack-gap" data-testid="agent-invoke">
            <div className="metric-label">Invoke tool · {selectedId.slice(0, 12)}…</div>
            <div className="row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
              <label className="stack-gap" style={{ minWidth: 220 }}>
                <span className="muted" style={{ fontSize: 12 }}>
                  Tool
                </span>
                <select
                  className="input"
                  value={toolName}
                  onChange={(e) => setToolName(e.target.value)}
                  data-testid="agent-tool-select"
                >
                  {catalog.map((t) => (
                    <option key={t.name} value={t.name}>
                      [{t.tier}] {t.name}
                    </option>
                  ))}
                </select>
              </label>
              <label className="stack-gap" style={{ flex: 1, minWidth: 240 }}>
                <span className="muted" style={{ fontSize: 12 }}>
                  Args (JSON){selected?.tier === 'ACT' ? ' — include evidence ≥8 chars' : ''}
                </span>
                <textarea
                  className="input"
                  rows={3}
                  value={argsText}
                  onChange={(e) => setArgsText(e.target.value)}
                  data-testid="agent-tool-args"
                />
              </label>
              <button
                type="button"
                className="primary-btn btn-small"
                disabled={busy}
                onClick={invokeTool}
                data-testid="agent-tool-invoke"
              >
                Invoke
              </button>
            </div>
            {selected && <p className="muted">{selected.description}</p>}
            <div className="row" style={{ gap: 8, flexWrap: 'wrap' }} data-testid="agent-investigate">
              <button
                type="button"
                className="ghost-btn btn-small"
                disabled={busy}
                onClick={scriptedInvestigate}
                data-testid="agent-scripted-investigate"
              >
                Scripted investigate
              </button>
              <button
                type="button"
                className="primary-btn btn-small"
                disabled={busy}
                onClick={plannedInvestigate}
                data-testid="agent-planned-investigate"
              >
                Investigate
              </button>
            </div>
            <p className="muted" style={{ margin: 0, fontSize: 12 }}>
              Investigate uses the heuristic planner (READ/PROPOSE only; ACT never auto-planned). Scripted runs an
              explicit step list. Set SPECTRA_AGENT_LLM=1 for gatedAi JSON plans (still ACT-sanitized).
            </p>
          </div>

          {lastOutcomes && lastOutcomes.length > 0 && (
            <div className="panel stack-gap" data-testid="agent-investigate-outcomes">
              <div className="metric-label">
                Last investigate
                {lastPlanner?.source ? ` · ${lastPlanner.source}` : ''}
              </div>
              {lastPlanner?.note && (
                <p className="muted" style={{ margin: 0, fontSize: 12 }}>
                  {lastPlanner.note}
                </p>
              )}
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 13 }}>
                {lastOutcomes.map((o, i) => (
                  <li key={`${o.toolName}-${i}`}>
                    <span className={o.ok ? 'badge badge-success' : 'badge badge-warn'}>{o.ok ? 'ok' : 'fail'}</span>{' '}
                    {o.toolName}
                    {o.code ? ` · ${o.code}` : ''}
                    {o.error ? ` — ${o.error}` : ''}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {(selectedRun.state === 'paused' || selectedRun.status === 'budget') && (
            <div className="panel stack-gap" data-testid="agent-budget-resume-panel">
              <div className="metric-label">Budget paused</div>
              <p className="muted" style={{ margin: 0, fontSize: 13 }}>
                This run hit its step or cost limit. Extend the budget to continue (WP-5.3 resumable stop).
              </p>
              <button
                type="button"
                className="primary-btn btn-small"
                disabled={busy}
                onClick={resumeBudget}
                data-testid="agent-resume-budget"
              >
                Resume budget
              </button>
            </div>
          )}

          <div className="panel stack-gap" data-testid="agent-seal-resume">
            <div className="metric-label">Resume after approval (SEAL)</div>
            <p className="muted" style={{ margin: 0, fontSize: 12 }}>
              Approve on{' '}
              <Link href="/approvals" data-testid="agent-approvals-link">
                Approvals
              </Link>
              , then resume here. Deep-links from Approvals select this run and prefill fields.
            </p>
            <div className="row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
              <label className="stack-gap" style={{ minWidth: 200 }}>
                <span className="muted" style={{ fontSize: 12 }}>
                  Approval id
                </span>
                <input
                  className="input"
                  value={resumeApprovalId}
                  onChange={(e) => setResumeApprovalId(e.target.value)}
                  data-testid="agent-resume-approval"
                />
              </label>
              <label className="stack-gap" style={{ flex: 1, minWidth: 220 }}>
                <span className="muted" style={{ fontSize: 12 }}>
                  Token HMAC (from approved row)
                </span>
                <input
                  className="input"
                  value={resumeToken}
                  onChange={(e) => setResumeToken(e.target.value)}
                  data-testid="agent-resume-token"
                />
              </label>
              <button
                type="button"
                className="ghost-btn btn-small"
                disabled={busy || !sealReady}
                onClick={resumeRun}
                data-testid="agent-resume"
              >
                Resume ACT
              </button>
            </div>
          </div>

          <div className="panel row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }} data-testid="agent-finish">
            <span className="metric-label">Finish run</span>
            <button
              type="button"
              className="primary-btn btn-small"
              disabled={busy || !selectedId}
              onClick={() => finishRun('completed')}
              data-testid="agent-complete"
            >
              Complete
            </button>
            <button
              type="button"
              className="ghost-btn btn-small"
              disabled={busy || !selectedId}
              onClick={() => finishRun('cancelled')}
              data-testid="agent-cancel"
            >
              Cancel
            </button>
          </div>

          <div className="panel stack-gap" data-testid="agent-timeline">
            <div className="metric-label">Timeline</div>
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Tier</th>
                    <th>Tool</th>
                    <th>Status</th>
                    <th>Args</th>
                    <th>Result</th>
                    <th>When</th>
                  </tr>
                </thead>
                <tbody>
                  {tools.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="muted">
                        No tool calls on this run.
                      </td>
                    </tr>
                  ) : (
                    tools.map((t) => (
                      <tr key={t.id}>
                        <td>
                          <span className="badge">{t.tier}</span>
                        </td>
                        <td>{t.tool_name}</td>
                        <td data-testid="agent-timeline-status">
                          <span className={statusBadgeClass(t.result_status)}>{t.result_status ?? '—'}</span>
                        </td>
                        <td style={{ fontFamily: 'monospace', fontSize: 11, maxWidth: 280 }}>
                          {(() => {
                            const preview = argsPreview(t.args_json);
                            if (preview.pairs.length <= 1) return preview.summary;
                            return (
                              <details data-testid={`agent-args-${t.id}`}>
                                <summary style={{ cursor: 'pointer' }}>{preview.summary}</summary>
                                <dl style={{ margin: '6px 0 0', display: 'grid', gap: 4 }}>
                                  {preview.pairs.map((p) => (
                                    <div key={p.k} className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
                                      <dt className="muted" style={{ margin: 0 }}>
                                        {p.k}
                                      </dt>
                                      <dd style={{ margin: 0, wordBreak: 'break-word' }}>{p.v}</dd>
                                    </div>
                                  ))}
                                </dl>
                              </details>
                            );
                          })()}
                        </td>
                        <td
                          className="muted"
                          style={{ fontFamily: 'monospace', fontSize: 11, maxWidth: 240 }}
                          data-testid={`agent-result-${t.id}`}
                        >
                          {resultPreview(t.result_json) || '—'}
                        </td>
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
        </>
      )}
    </div>
  );
}
