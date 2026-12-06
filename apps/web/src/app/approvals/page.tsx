'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';

type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'consumed' | 'expired';

interface Approval {
  id: string;
  sourceType: string;
  sourceId: string;
  actionTier: string;
  status: ApprovalStatus;
  requestedBy: string;
  approvedBy?: string | null;
  secondApprovedBy?: string | null;
  secondDecidedAt?: string | null;
  reauthRequired?: boolean;
  createdAt: string;
  expiresAt?: string | null;
  decidedAt?: string | null;
  argsHash: string;
  tokenHmac?: string;
  provenance?: Record<string, unknown>;
  nonce?: string;
}

const STATUS_TABS: { label: string; value: ApprovalStatus | 'all' }[] = [
  { label: 'Pending', value: 'pending' },
  { label: 'Approved', value: 'approved' },
  { label: 'Rejected', value: 'rejected' },
  { label: 'Consumed', value: 'consumed' },
  { label: 'Expired', value: 'expired' },
  { label: 'All', value: 'all' },
];

function blockTierNeedsSecond(a: Approval): boolean {
  return a.actionTier === 'block' && a.status === 'approved' && !a.secondApprovedBy;
}

export default function ApprovalsPage() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState<ApprovalStatus | 'all'>('pending');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<Approval | null>(null);
  const [detailError, setDetailError] = useState('');
  const [error, setError] = useState('');
  const [note, setNote] = useState('');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [createSourceType, setCreateSourceType] = useState<'agent' | 'playbook' | 'shield'>('agent');
  const [createSourceId, setCreateSourceId] = useState('');
  const [createTier, setCreateTier] = useState<'contain' | 'block'>('contain');
  const [createBusy, setCreateBusy] = useState(false);
  const [reauthPassword, setReauthPassword] = useState('');
  const [reauthBusy, setReauthBusy] = useState(false);
  const [reauthNote, setReauthNote] = useState('');

  const load = useCallback(() => {
    const qs = statusFilter === 'all' ? '' : `?status=${encodeURIComponent(statusFilter)}`;
    setLoading(true);
    api<{ approvals: Approval[] }>(`/platform/approvals${qs}`)
      .then((r) => {
        setApprovals(r.approvals ?? []);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load approvals'))
      .finally(() => setLoading(false));
  }, [statusFilter]);

  const statusTiles = useMemo(() => {
    if (statusFilter !== 'all') {
      return [{ label: statusFilter, count: approvals.length }];
    }
    const counts: Record<string, number> = {};
    for (const a of approvals) counts[a.status] = (counts[a.status] ?? 0) + 1;
    return STATUS_TABS.filter((t) => t.value !== 'all').map((t) => ({
      label: t.label,
      count: counts[t.value as ApprovalStatus] ?? 0,
    }));
  }, [approvals, statusFilter]);

  const loadDetail = useCallback(async (id: string) => {
    setDetailError('');
    setReauthPassword('');
    setReauthNote('');
    try {
      const r = await api<{ approval: Approval }>(`/platform/approvals/${encodeURIComponent(id)}`);
      setDetail(r.approval);
    } catch (e) {
      setDetail(null);
      setDetailError(e instanceof Error ? e.message : 'Could not load approval detail');
    }
  }, []);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
  }, [router, load]);

  useEffect(() => {
    if (selectedId) loadDetail(selectedId);
    else {
      setDetail(null);
      setDetailError('');
    }
  }, [selectedId, loadDetail]);

  async function decide(id: string, decision: 'approved' | 'rejected') {
    setBusyId(id);
    setNote('');
    try {
      const r = await api<{ approval: Approval }>(`/platform/approvals/${encodeURIComponent(id)}/decide`, {
        method: 'POST',
        body: JSON.stringify({ decision }),
      });
      setNote(decision === 'approved' ? 'Approved.' : 'Rejected.');
      if (r.approval) setDetail(r.approval);
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusyId(null);
    }
  }

  async function secondDecide(id: string) {
    setBusyId(id);
    setNote('');
    try {
      const r = await api<{ approval: Approval }>(`/platform/approvals/${encodeURIComponent(id)}/second-decide`, {
        method: 'POST',
        body: JSON.stringify({}),
      });
      setNote('Second approval recorded.');
      if (r.approval) setDetail(r.approval);
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Second approval failed');
    } finally {
      setBusyId(null);
    }
  }

  function selectRow(id: string) {
    setSelectedId((prev) => (prev === id ? null : id));
  }

  const provenanceKeys =
    detail?.provenance && typeof detail.provenance === 'object'
      ? Object.keys(detail.provenance).filter((k) => k !== 'args')
      : [];

  if (loading && approvals.length === 0 && !error) {
    return <RouteSkeleton rows={5} />;
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">SEAL approvals</h1>
          <p className="muted">
            Requester cannot approve themselves. Block-tier actions need a second approver after the first approval.
            Tokens are HMAC’d to args and single-use.
          </p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseManualHelpButton onClick={openHelp} testId="approvals-help" />
          <button type="button" className="ghost-btn btn-small" onClick={load}>
            Refresh
          </button>
        </div>
      </div>

      <PhaseManual
        content={MANUALS.approvals}
        tip={{ showWhen: !loading && approvals.length === 0, dismissKey: 'empty', variant: 'first-run' }}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="approvals"
      />

      <div className="status-tiles" data-testid="approvals-status-tiles">
        {statusTiles.map((tile) => (
          <div key={tile.label} className="status-tile">
            <div className="metric-label">{tile.label}</div>
            <p style={{ margin: 0 }}>{tile.count}</p>
          </div>
        ))}
      </div>

      <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
        {STATUS_TABS.map((tab) => (
          <button
            key={tab.value}
            type="button"
            className={statusFilter === tab.value ? 'primary-btn btn-small' : 'ghost-btn btn-small'}
            onClick={() => {
              setStatusFilter(tab.value);
              setSelectedId(null);
            }}
          >
            {tab.label}
          </button>
        ))}
      </div>

      <div className="panel stack-gap" data-testid="approvals-create">
        <div className="metric-label">Request approval</div>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <label className="stack-gap" style={{ minWidth: 120 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Source type
            </span>
            <select
              className="input"
              value={createSourceType}
              onChange={(e) => setCreateSourceType(e.target.value as 'agent' | 'playbook' | 'shield')}
              data-testid="approval-source-type"
            >
              <option value="agent">agent</option>
              <option value="playbook">playbook</option>
              <option value="shield">shield</option>
            </select>
          </label>
          <label className="stack-gap" style={{ flex: 1, minWidth: 180 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Source id
            </span>
            <input
              className="input"
              value={createSourceId}
              onChange={(e) => setCreateSourceId(e.target.value)}
              placeholder="run / playbook / shield id"
              data-testid="approval-source-id"
            />
          </label>
          <label className="stack-gap" style={{ minWidth: 120 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Tier
            </span>
            <select
              className="input"
              value={createTier}
              onChange={(e) => setCreateTier(e.target.value as 'contain' | 'block')}
              data-testid="approval-tier"
            >
              <option value="contain">contain</option>
              <option value="block">block</option>
            </select>
          </label>
          <button
            type="button"
            className="primary-btn btn-small"
            disabled={createBusy || !createSourceId.trim()}
            data-testid="approval-create"
            onClick={async () => {
              setCreateBusy(true);
              setNote('');
              try {
                const r = await api<{ id?: string; approval?: Approval }>('/platform/approvals', {
                  method: 'POST',
                  body: JSON.stringify({
                    sourceType: createSourceType,
                    sourceId: createSourceId.trim(),
                    actionTier: createTier,
                  }),
                });
                const id = r.id ?? r.approval?.id;
                setCreateSourceId('');
                setNote(id ? `Approval ${id.slice(0, 12)}… requested.` : 'Approval requested.');
                if (id) setSelectedId(id);
                setStatusFilter('pending');
                load();
              } catch (e) {
                setNote(e instanceof Error ? e.message : 'Create failed');
              } finally {
                setCreateBusy(false);
              }
            }}
          >
            Create
          </button>
        </div>
      </div>

      {error && <div className="error">{error}</div>}
      {note && <span className="muted">{note}</span>}

      <div className="panel stack-gap">
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Source</th>
                <th>Tier</th>
                <th>Status</th>
                <th>Requested</th>
                <th>Expires</th>
                <th>Args hash</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {approvals.length === 0 ? (
                <tr>
                  <td colSpan={7} className="muted">
                    No approvals in this view.
                  </td>
                </tr>
              ) : (
                approvals.map((a) => (
                  <tr
                    key={a.id}
                    style={{
                      cursor: 'pointer',
                      background: selectedId === a.id ? 'rgba(255,255,255,0.04)' : undefined,
                    }}
                    onClick={() => selectRow(a.id)}
                  >
                    <td>
                      <div>{a.sourceType}</div>
                      <div className="muted" style={{ fontSize: 12 }}>
                        {a.sourceId.slice(0, 12)}…
                      </div>
                    </td>
                    <td>
                      <span className="badge">{a.actionTier}</span>
                      {a.actionTier === 'block' && (
                        <div className="muted" style={{ fontSize: 11 }}>
                          two-person
                        </div>
                      )}
                    </td>
                    <td>
                      <span className="badge">{a.status}</span>
                      {blockTierNeedsSecond(a) && (
                        <div className="muted" style={{ fontSize: 11 }}>
                          needs 2nd
                        </div>
                      )}
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {a.createdAt}
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {a.expiresAt ?? '—'}
                    </td>
                    <td className="muted" style={{ fontFamily: 'monospace', fontSize: 11 }}>
                      {a.argsHash.slice(0, 12)}…
                    </td>
                    <td>
                      {a.status === 'pending' && (
                        <div className="row" style={{ gap: 6 }} onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            className="primary-btn btn-small"
                            disabled={busyId === a.id}
                            onClick={() => decide(a.id, 'approved')}
                          >
                            Approve
                          </button>
                          <button
                            type="button"
                            className="ghost-btn btn-small"
                            disabled={busyId === a.id}
                            onClick={() => decide(a.id, 'rejected')}
                          >
                            Reject
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selectedId && (
        <div className="panel stack-gap">
          <div className="metric-label">Approval detail</div>
          {detailError && <div className="error">{detailError}</div>}
          {!detail && !detailError && <p className="muted">Loading…</p>}
          {detail && (
            <>
              <dl className="stack-gap" style={{ margin: 0, fontSize: 13 }}>
                <div>
                  <dt className="muted">ID</dt>
                  <dd style={{ fontFamily: 'monospace', margin: '4px 0 0' }}>{detail.id}</dd>
                </div>
                <div className="row" style={{ gap: 24, flexWrap: 'wrap' }}>
                  <div>
                    <dt className="muted">Source</dt>
                    <dd style={{ margin: '4px 0 0' }}>
                      {detail.sourceType} · {detail.sourceId}
                    </dd>
                  </div>
                  <div>
                    <dt className="muted">Tier / status</dt>
                    <dd style={{ margin: '4px 0 0' }}>
                      {detail.actionTier} · {detail.status}
                    </dd>
                  </div>
                </div>
                <div className="row" style={{ gap: 24, flexWrap: 'wrap' }}>
                  <div>
                    <dt className="muted">Requested by</dt>
                    <dd style={{ fontFamily: 'monospace', fontSize: 12, margin: '4px 0 0' }}>{detail.requestedBy}</dd>
                  </div>
                  <div>
                    <dt className="muted">First approver</dt>
                    <dd style={{ fontFamily: 'monospace', fontSize: 12, margin: '4px 0 0' }}>
                      {detail.approvedBy ?? '—'}
                    </dd>
                  </div>
                  <div>
                    <dt className="muted">Second approver</dt>
                    <dd style={{ fontFamily: 'monospace', fontSize: 12, margin: '4px 0 0' }}>
                      {detail.secondApprovedBy ?? '—'}
                      {detail.secondDecidedAt ? ` · ${detail.secondDecidedAt}` : ''}
                    </dd>
                  </div>
                </div>
                <div className="row" style={{ gap: 24, flexWrap: 'wrap' }}>
                  <div>
                    <dt className="muted">Args hash</dt>
                    <dd style={{ fontFamily: 'monospace', fontSize: 11, margin: '4px 0 0', wordBreak: 'break-all' }}>
                      {detail.argsHash}
                    </dd>
                  </div>
                  {detail.nonce && (
                    <div>
                      <dt className="muted">Nonce</dt>
                      <dd style={{ fontFamily: 'monospace', fontSize: 11, margin: '4px 0 0' }}>{detail.nonce}</dd>
                    </div>
                  )}
                </div>
                {detail.provenance &&
                  typeof detail.provenance === 'object' &&
                  detail.provenance.args != null && (
                    <div data-testid="approvals-exact-args">
                      <dt className="muted">Exact arguments (bound)</dt>
                      <dd style={{ margin: '4px 0 0' }}>
                        <pre
                          style={{
                            margin: 0,
                            fontSize: 11,
                            fontFamily: 'monospace',
                            whiteSpace: 'pre-wrap',
                            wordBreak: 'break-word',
                            maxHeight: 240,
                            overflow: 'auto',
                          }}
                        >
                          {JSON.stringify(detail.provenance.args, null, 2)}
                        </pre>
                      </dd>
                    </div>
                  )}
                <div className="row" style={{ gap: 24, flexWrap: 'wrap' }}>
                  <div>
                    <dt className="muted">Created / expires</dt>
                    <dd style={{ fontSize: 12, margin: '4px 0 0' }}>
                      {detail.createdAt}
                      {detail.expiresAt ? ` → ${detail.expiresAt}` : ''}
                    </dd>
                  </div>
                  {detail.reauthRequired && (
                    <div data-testid="approvals-reauth">
                      <dt className="muted">Step-up reauth</dt>
                      <dd style={{ fontSize: 12, margin: '4px 0 0' }}>
                        <p className="muted" style={{ margin: '0 0 8px' }}>
                          Required before consume — confirm your password to stamp this session.
                        </p>
                        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                          <input
                            className="input"
                            type="password"
                            autoComplete="current-password"
                            placeholder="Account password"
                            value={reauthPassword}
                            onChange={(e) => setReauthPassword(e.target.value)}
                            data-testid="approvals-reauth-password"
                            style={{ maxWidth: 220 }}
                          />
                          <button
                            type="button"
                            className="ghost-btn btn-small"
                            disabled={reauthBusy || !reauthPassword}
                            data-testid="approvals-reauth-submit"
                            onClick={async () => {
                              setReauthBusy(true);
                              setReauthNote('');
                              try {
                                const r = await api<{ ok?: boolean; reauthAt?: string }>('/auth/reauth', {
                                  method: 'POST',
                                  body: JSON.stringify({ password: reauthPassword }),
                                });
                                setReauthPassword('');
                                setReauthNote(r.reauthAt ? `Step-up ok · ${r.reauthAt}` : 'Step-up ok.');
                              } catch (e) {
                                setReauthNote(e instanceof Error ? e.message : 'Reauth failed');
                              } finally {
                                setReauthBusy(false);
                              }
                            }}
                          >
                            {reauthBusy ? 'Confirming…' : 'Confirm password'}
                          </button>
                        </div>
                        {reauthNote && (
                          <p className="muted" style={{ margin: '6px 0 0' }} data-testid="approvals-reauth-note">
                            {reauthNote}
                          </p>
                        )}
                      </dd>
                    </div>
                  )}
                </div>
                {provenanceKeys.length > 0 && (
                  <div>
                    <dt className="muted">Provenance</dt>
                    <dd style={{ margin: '4px 0 0' }}>
                      <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12 }}>
                        {provenanceKeys.map((k) => (
                          <li key={k}>
                            <span className="muted">{k}: </span>
                            <code>{String(detail.provenance?.[k] ?? '')}</code>
                          </li>
                        ))}
                      </ul>
                    </dd>
                  </div>
                )}
              </dl>

              {detail.status === 'pending' && (
                <div className="row" style={{ gap: 8 }}>
                  <button
                    type="button"
                    className="primary-btn btn-small"
                    disabled={busyId === detail.id}
                    onClick={() => decide(detail.id, 'approved')}
                  >
                    Approve
                  </button>
                  <button
                    type="button"
                    className="ghost-btn btn-small"
                    disabled={busyId === detail.id}
                    onClick={() => decide(detail.id, 'rejected')}
                  >
                    Reject
                  </button>
                </div>
              )}

              {blockTierNeedsSecond(detail) && (
                <div className="stack-gap" style={{ gap: 8 }}>
                  <p className="muted" style={{ fontSize: 13, margin: 0 }}>
                    Block tier: a second approver (distinct from requester and first approver) must confirm before
                    execution. API: <code>POST /platform/approvals/:id/second-decide</code>.
                  </p>
                  <button
                    type="button"
                    className="primary-btn btn-small"
                    disabled={busyId === detail.id}
                    onClick={() => secondDecide(detail.id)}
                  >
                    Record second approval
                  </button>
                </div>
              )}

              {detail.actionTier === 'block' && detail.status === 'pending' && (
                <p className="muted" style={{ fontSize: 12, margin: 0 }}>
                  After first approval, this row will move to Approved and require a second approver.
                </p>
              )}

              {detail.status === 'approved' && detail.tokenHmac && !blockTierNeedsSecond(detail) && (
                <div className="row" style={{ gap: 8, alignItems: 'center' }}>
                  <Link
                    className="primary-btn btn-small"
                    href={`/agent?runId=${encodeURIComponent(detail.sourceId)}&approvalId=${encodeURIComponent(detail.id)}&tokenHmac=${encodeURIComponent(detail.tokenHmac)}`}
                    data-testid="approvals-resume-agent"
                  >
                    Open Agent resume
                  </Link>
                  <span className="muted" style={{ fontSize: 12 }}>
                    Selects the agent run and prefills SEAL resume fields.
                  </span>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}