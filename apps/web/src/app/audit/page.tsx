'use client';

import { Suspense, useEffect, useMemo, useState } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { API_URL, api, getToken } from '@/lib/api';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';
import { ProgressMeter } from '@/components/charts/SimpleCharts';

type AuditEvent = {
  id: string;
  actorType: string;
  actorUserId: string | null;
  action: string;
  resourceType: string | null;
  resourceId: string | null;
  metadata: Record<string, unknown>;
  createdAt: string;
};
type AuditPage = { events: AuditEvent[]; total: number; facets: { actions: string[]; resourceTypes: string[] } };
type Member = { id: string; name: string; email: string; role: string };

type ComplianceControl = {
  framework: string;
  controlId: string;
  title: string;
  evidenceKeys: string[];
  artifacts?: string[];
};

type ComplianceSummary = {
  disclaimer?: string;
  generatedAt?: string;
  auditChain?: { ok: boolean; totalEntries: number; brokenEntries: number };
  evidence?: Record<string, number>;
  controls?: ComplianceControl[];
};

const PAGE_SIZE = 50;

/** The reason first, because it is what makes a decision useful later; then the rest, short. */
function detailsText(metadata: Record<string, unknown>): { reason: string | null; rest: string } {
  const { reason, ...rest } = metadata ?? {};
  const parts = Object.entries(rest)
    .filter(([, v]) => v !== null && v !== undefined && v !== '')
    .map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`);
  const text = parts.join(' · ');
  return { reason: typeof reason === 'string' && reason ? reason : null, rest: text.length > 160 ? `${text.slice(0, 157)}...` : text };
}

function evidencePresentCount(control: ComplianceControl, evidence: Record<string, number> | undefined): number {
  if (!evidence) return 0;
  return control.evidenceKeys.filter((key) => Number(evidence[key] ?? 0) > 0).length;
}

function AuditInner() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const search = useSearchParams();
  const q = search.get('q') || '';
  const action = search.get('action') || '';
  const resourceType = search.get('resourceType') || '';
  const actor = search.get('actor') || '';
  const from = search.get('from') || '';
  const to = search.get('to') || '';
  const sort = search.get('sort') === 'asc' ? 'asc' : 'desc';
  const page = Math.max(0, Number(search.get('page')) || 0);

  const [text, setText] = useState(q);
  const [data, setData] = useState<AuditPage | null>(null);
  const [members, setMembers] = useState<Member[]>([]);
  const [sso, setSso] = useState<any>(null);
  const [auditProblem, setAuditProblem] = useState('');
  const [loading, setLoading] = useState(true);
  const [compliance, setCompliance] = useState<ComplianceSummary | null>(null);
  const [complianceLoading, setComplianceLoading] = useState(true);
  const [exportNote, setExportNote] = useState('');

  const setParams = (changes: Record<string, string>) => {
    const params = new URLSearchParams(search.toString());
    for (const [key, value] of Object.entries(changes)) {
      if (value) params.set(key, value);
      else params.delete(key);
    }
    if (!('page' in changes)) params.delete('page');
    router.replace(`/audit${params.toString() ? `?${params}` : ''}`);
  };

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    // Each part loads on its own: a role without audit.read still sees members and sign-in settings.
    api('/members')
      .then((m) => setMembers(m.members))
      .catch(() => setMembers([]));
    api('/auth/sso/config')
      .then(setSso)
      .catch(() => setSso(null));
    api('/audit/compliance-summary')
      .then((r) => setCompliance(r as ComplianceSummary))
      .catch(() => setCompliance(null))
      .finally(() => setComplianceLoading(false));
  }, [router]);

  useEffect(() => {
    if (!getToken()) return;
    const params = new URLSearchParams({ sort, limit: String(PAGE_SIZE), offset: String(page * PAGE_SIZE) });
    for (const [key, value] of Object.entries({ q, action, resourceType, actor, from, to })) if (value) params.set(key, value);
    setLoading(true);
    api<AuditPage>(`/audit?${params}`)
      .then((r) => {
        setData(r);
        setAuditProblem('');
      })
      .catch((e: any) =>
        setAuditProblem(
          /403|forbidden|cannot|permission/i.test(String(e?.message))
            ? 'Your role cannot read the audit log. An owner, admin or security analyst can.'
            : String(e?.message || 'The audit log could not be loaded.')
        )
      )
      .finally(() => setLoading(false));
  }, [q, action, resourceType, actor, from, to, sort, page]);

  useEffect(() => {
    const timer = setTimeout(() => {
      if (text.trim() !== q) setParams({ q: text.trim() });
    }, 300);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);

  const names = useMemo(() => new Map(members.map((m) => [m.id, m.name || m.email])), [members]);
  const total = data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const filtered = Boolean(q || action || resourceType || actor || from || to);

  if (loading && !data && !auditProblem) {
    return <RouteSkeleton rows={6} />;
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">Audit & Access</h1>
          <p className="muted">Append-only, hash-chained audit stream · RBAC · SSO-ready</p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseManualHelpButton onClick={openHelp} testId="audit-help" />
          <button
            type="button"
            className="ghost-btn btn-small"
            data-testid="audit-export-json"
            onClick={async () => {
              setExportNote('');
              try {
                const r = await api<{ events?: unknown[]; nextCursor?: string | null }>('/audit/export?format=json&limit=500');
                setExportNote(`Exported ${Array.isArray(r.events) ? r.events.length : 0} events (JSON).`);
              } catch (e) {
                setExportNote(e instanceof Error ? e.message : 'Export failed');
              }
            }}
          >
            Export JSON
          </button>
          <button
            type="button"
            className="ghost-btn btn-small"
            data-testid="audit-export-csv"
            onClick={async () => {
              setExportNote('');
              try {
                const token = getToken();
                const res = await fetch(`${API_URL}/audit/export?format=csv&limit=500`, {
                  headers: token ? { Authorization: `Bearer ${token}` } : {},
                });
                if (!res.ok) throw new Error(`Export failed (${res.status})`);
                const blob = await res.blob();
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = 'audit-export.csv';
                a.click();
                URL.revokeObjectURL(url);
                setExportNote('CSV download started.');
              } catch (e) {
                setExportNote(e instanceof Error ? e.message : 'CSV export failed');
              }
            }}
          >
            Export CSV
          </button>
        </div>
      </div>

      <PhaseManual
        content={MANUALS.audit}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="audit"
      />

      {compliance?.auditChain && (
        <div className="status-tiles" data-testid="audit-chain-tiles">
          <div className="status-tile">
            <div className="metric-label">Audit chain</div>
            <p style={{ margin: 0 }}>
              <span className={compliance.auditChain.ok ? 'badge badge-success' : 'badge badge-warn'}>
                {compliance.auditChain.ok ? 'ok' : 'check'}
              </span>
            </p>
          </div>
          <div className="status-tile">
            <div className="metric-label">Entries</div>
            <p style={{ margin: 0 }}>{compliance.auditChain.totalEntries}</p>
          </div>
          <div className="status-tile">
            <div className="metric-label">Broken</div>
            <p style={{ margin: 0 }}>{compliance.auditChain.brokenEntries}</p>
          </div>
        </div>
      )}

      {exportNote && (
        <p className="muted" data-testid="audit-export-note" style={{ margin: 0 }}>
          {exportNote}
        </p>
      )}
      {(compliance || complianceLoading) && (
        <div className="panel stack-gap" data-testid="audit-compliance">
          <div className="metric-label">Compliance summary</div>
          {complianceLoading && !compliance ? (
            <p className="muted" style={{ margin: 0 }}>
              Loading compliance…
            </p>
          ) : null}
          {compliance?.disclaimer ? (
            <p className="muted" style={{ margin: 0 }} data-testid="audit-compliance-disclaimer">
              {compliance.disclaimer}
            </p>
          ) : null}
          {Array.isArray(compliance?.controls) && compliance.controls.length > 0 ? (
            <div>
              {compliance.controls.slice(0, 12).map((c, i) => {
                const present = evidencePresentCount(c, compliance.evidence);
                const totalKeys = c.evidenceKeys.length;
                return (
                  <ProgressMeter
                    key={`${c.framework}-${c.controlId}-${i}`}
                    label={`${c.framework} ${c.controlId} — ${c.title}`}
                    present={present}
                    total={totalKeys}
                  />
                );
              })}
            </div>
          ) : (
            !complianceLoading && (
              <p className="muted" style={{ margin: 0, fontSize: 13 }}>
                No control rows in summary.
              </p>
            )
          )}
        </div>
      )}
      <div className="grid grid-2">
        <div className="panel">
          <div className="metric-label" style={{ marginBottom: 12 }}>
            Members
          </div>
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Email</th>
                <th>Role</th>
              </tr>
            </thead>
            <tbody>
              {members.map((m) => (
                <tr key={m.id}>
                  <td>{m.name}</td>
                  <td className="muted">{m.email}</td>
                  <td>
                    <span className="badge">{m.role}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="panel stack-gap" data-testid="audit-sso">
          <div className="metric-label">SSO config</div>
          {sso ? (
            <>
              <div className="row" style={{ gap: 24, flexWrap: 'wrap' }}>
                <div className="stack-gap">
                  <div className="metric-label">Auth mode</div>
                  <p style={{ margin: 0 }} data-testid="sso-mode">
                    {String(sso.mode ?? '—')}
                  </p>
                </div>
                <div className="stack-gap">
                  <div className="metric-label">OIDC ready</div>
                  <p style={{ margin: 0 }} data-testid="sso-oidc-ready">
                    {sso.oidcReady ? 'yes' : 'no'}
                  </p>
                </div>
                <div className="stack-gap">
                  <div className="metric-label">Mock OIDC</div>
                  <p style={{ margin: 0 }} data-testid="sso-mock">
                    {sso.mockOidc ? 'available' : 'off'}
                  </p>
                </div>
                <div className="stack-gap">
                  <div className="metric-label">SAML</div>
                  <p style={{ margin: 0 }} data-testid="sso-saml">
                    {sso.samlReady ? 'ready' : 'not configured'}
                  </p>
                </div>
                <div className="stack-gap">
                  <div className="metric-label">Start path</div>
                  <p style={{ margin: 0, fontFamily: 'monospace', fontSize: 12 }} data-testid="sso-start">
                    {String(sso.startPath ?? '/auth/sso/start')}
                  </p>
                </div>
              </div>
              {sso.oidc?.issuer ? (
                <p className="muted" style={{ margin: 0, fontSize: 13 }}>
                  Issuer: <span style={{ fontFamily: 'monospace' }}>{String(sso.oidc.issuer)}</span>
                </p>
              ) : null}
              {sso.note && !/opsEvidenceFiled|follow-up evidence/i.test(String(sso.note)) ? (
                <p className="muted" style={{ margin: 0 }}>{String(sso.note)}</p>
              ) : null}
              <p className="muted" style={{ margin: 0, fontSize: 13 }}>
                Domain enforce lives on <a href="/enterprise">Enterprise</a>.
              </p>
            </>
          ) : (
            <p className="muted" style={{ margin: 0 }}>
              SSO config unavailable.
            </p>
          )}
        </div>
      </div>
      <div className="panel stack-gap">
        <div className="metric-label">Audit events</div>
        {auditProblem && (
          <div className="notice" data-testid="audit-no-access">
            {auditProblem}
          </div>
        )}

        <div className="filter-field" data-testid="audit-filters">
          <input
            className="input"
            style={{ flex: 1, minWidth: 220 }}
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder="Search action, resource or details (a reason, a file, an id)"
            data-testid="audit-search"
          />
          <label className="filter-field">
            <span>Action</span>
            <select value={action} onChange={(e) => setParams({ action: e.target.value })} data-testid="audit-action">
              <option value="">Any</option>
              {data?.facets.actions.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>
          </label>
          <label className="filter-field">
            <span>Resource</span>
            <select value={resourceType} onChange={(e) => setParams({ resourceType: e.target.value })} data-testid="audit-resource">
              <option value="">Any</option>
              {data?.facets.resourceTypes.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </label>
          <label className="filter-field">
            <span>Actor</span>
            <select value={actor} onChange={(e) => setParams({ actor: e.target.value })} data-testid="audit-actor">
              <option value="">Anyone</option>
              <option value="system">System</option>
              {members.map((m) => (
                <option key={m.id} value={m.id}>
                  {m.name || m.email}
                </option>
              ))}
            </select>
          </label>
          <label className="filter-field">
            <span>From</span>
            <input className="input" type="date" value={from} onChange={(e) => setParams({ from: e.target.value })} />
          </label>
          <label className="filter-field">
            <span>To</span>
            <input className="input" type="date" value={to} onChange={(e) => setParams({ to: e.target.value })} />
          </label>
          {filtered && (
            <button
              type="button"
              className="ghost-btn"
              onClick={() => {
                setText('');
                setParams({ q: '', action: '', resourceType: '', actor: '', from: '', to: '' });
              }}
            >
              Clear filters
            </button>
          )}
        </div>

        <div style={{ overflowX: 'auto' }}>
        <table className="table" data-testid="audit-table">
          <thead>
            <tr>
              <th>
                <button type="button" className="ghost-btn" onClick={() => setParams({ sort: sort === 'desc' ? 'asc' : 'desc' })} data-testid="audit-sort">
                  When {sort === 'desc' ? '↓ newest first' : '↑ oldest first'}
                </button>
              </th>
              <th>Action</th>
              <th>Actor</th>
              <th>Resource</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {data?.events.map((e) => {
              const details = detailsText(e.metadata);
              return (
                <tr key={e.id}>
                  <td className="muted" style={{ whiteSpace: 'nowrap' }}>
                    {new Date(e.createdAt).toLocaleString()}
                  </td>
                  <td>
                    <button type="button" className="ghost-btn mono" title="Show only this action" onClick={() => setParams({ action: e.action })}>
                      {e.action}
                    </button>
                  </td>
                  <td className="muted">{e.actorUserId ? names.get(e.actorUserId) ?? e.actorUserId.slice(0, 8) : e.actorType}</td>
                  <td className="muted">
                    {e.resourceType} <span className="mono">{e.resourceId?.slice?.(0, 8)}</span>
                  </td>
                  <td style={{ minWidth: 240, overflowWrap: 'anywhere' }}>
                    {details.reason && (
                      <div data-testid="audit-reason">
                        <strong>Reason:</strong> {details.reason}
                      </div>
                    )}
                    {details.rest && <div className="muted" style={{ fontSize: 12 }}>{details.rest}</div>}
                  </td>
                </tr>
              );
            })}
            {data && !data.events.length && (
              <tr>
                <td colSpan={5} className="muted">
                  {filtered ? 'No audit entry matches these filters.' : 'No audit entries yet.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>
        </div>

        <div className="filter-field">
          <button type="button" className="ghost-btn" disabled={page === 0 || loading} onClick={() => setParams({ page: String(page - 1) })}>
            Previous
          </button>
          <span className="muted" data-testid="audit-count">
            {loading ? 'Loading…' : `Page ${Math.min(page + 1, pages)} of ${pages} · ${total} entr${total === 1 ? 'y' : 'ies'}`}
          </span>
          <button type="button" className="ghost-btn" disabled={page + 1 >= pages || loading} onClick={() => setParams({ page: String(page + 1) })}>
            Next
          </button>
        </div>
      </div>
    </div>
  );
}

export default function AuditPageView() {
  return (
    <Suspense fallback={<div className="muted">Loading…</div>}>
      <AuditInner />
    </Suspense>
  );
}
