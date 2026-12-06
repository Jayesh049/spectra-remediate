'use client';

import { useCallback, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';
import { scrubConsoleCopy } from '@/lib/consoleCopy';

interface Domain {
  id?: string;
  domain: string;
  enforce_sso?: boolean;
  verified_at?: string | null;
  txt_token?: string;
  created_at?: string;
}

interface Session {
  id: string;
  user_id?: string;
  expires_at?: string;
  revoked_at?: string | null;
  created_at?: string;
}

interface RunnerRow {
  id?: string;
  label?: string;
  name?: string;
  status?: string;
  last_seen_at?: string | null;
}

interface AnchorRow {
  id?: string;
  day?: string;
  tip_hash?: string;
  root_hash?: string;
  object_uri?: string;
}

interface TeamRow {
  id: string;
  name: string;
}

interface RoleRow {
  id: string;
  name: string;
  capabilities?: unknown;
}

interface ScimTokenRow {
  id: string;
  label?: string;
  revoked_at?: string | null;
  created_at?: string;
}

interface TenantRow {
  id?: string;
  name?: string;
  region?: string | null;
  deployment?: string | null;
  retention_policy?: { days?: number } | null;
}

export default function EnterprisePage() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const [initialLoading, setInitialLoading] = useState(true);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [runners, setRunners] = useState<RunnerRow[]>([]);
  const [teams, setTeams] = useState<TeamRow[]>([]);
  const [roles, setRoles] = useState<RoleRow[]>([]);
  const [scimTokens, setScimTokens] = useState<ScimTokenRow[]>([]);
  const [tenant, setTenant] = useState<TenantRow | null>(null);
  const [wormSchedule, setWormSchedule] = useState<{
    status: string;
    cronHint: string | null;
    vaultHint: string | null;
    note: string;
  } | null>(null);
  const [anchors, setAnchors] = useState<AnchorRow[]>([]);
  const [domain, setDomain] = useState('');
  const [teamName, setTeamName] = useState('');
  const [roleName, setRoleName] = useState('');
  const [roleCaps, setRoleCaps] = useState('approve:contain,approve:block');
  const [scimLabel, setScimLabel] = useState('console');
  const [mintedScim, setMintedScim] = useState('');
  const [anchorTipId, setAnchorTipId] = useState('');
  const [anchorTipHash, setAnchorTipHash] = useState('');
  const [anchorUri, setAnchorUri] = useState('');
  const [roleBindings, setRoleBindings] = useState<
    Array<{ id: string; principal: string; roleId: string; scope: string; createdAt: string }>
  >([]);
  const [bindPrincipal, setBindPrincipal] = useState('');
  const [bindRoleId, setBindRoleId] = useState('');
  const [bindScope, setBindScope] = useState('');
  const [runnerName, setRunnerName] = useState('');
  const [runnerPublicKey, setRunnerPublicKey] = useState('');
  const [mintedPollToken, setMintedPollToken] = useState('');
  const [mintedPollTokenId, setMintedPollTokenId] = useState('');
  const [runnerJobs, setRunnerJobs] = useState<{
    runnerId?: string;
    contractVersion?: string;
    queueStatus?: string;
    jobs?: unknown[];
    upload?: { kind?: string; path?: string; note?: string };
    honesty?: { findingsOnly?: boolean; executionRefused?: boolean; note?: string };
  } | null>(null);
  const [jobsRunnerId, setJobsRunnerId] = useState('');
  const [region, setRegion] = useState('');
  const [deployment, setDeployment] = useState('');
  const [retentionDays, setRetentionDays] = useState('');
  const [error, setError] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [ssoHint, setSsoHint] = useState('');
  const [requireLatest, setRequireLatest] = useState(false);
  const load = useCallback(() => {
    return api<{
      tenant?: TenantRow;
      domains: Domain[];
      sessions: Session[];
      runners?: RunnerRow[];
      teams?: TeamRow[];
      roles?: RoleRow[];
      roleBindings?: Array<{
        id: string;
        principal: string;
        roleId: string;
        scope: string;
        createdAt: string;
      }>;
      scimTokens?: ScimTokenRow[];
      wormSchedule?: {
        status: string;
        cronHint: string | null;
        vaultHint: string | null;
        note: string;
      };
      anchors?: AnchorRow[];
    }>('/platform/enterprise')
      .then((r) => {
        setTenant(r.tenant ?? null);
        setRegion(r.tenant?.region ?? '');
        setDeployment(r.tenant?.deployment ?? '');
        const days = r.tenant?.retention_policy?.days;
        setRetentionDays(typeof days === 'number' ? String(days) : '');
        setDomains(r.domains ?? []);
        setSessions(r.sessions ?? []);
        setRunners(r.runners ?? []);
        setTeams(r.teams ?? []);
        setRoles(r.roles ?? []);
        setRoleBindings(r.roleBindings ?? []);
        setScimTokens(r.scimTokens ?? []);
        setWormSchedule(r.wormSchedule ?? null);
        setAnchors(r.anchors ?? []);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load enterprise'))
      .finally(() => setInitialLoading(false));
  }, []);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
    api<{ note?: string; startPath?: string; mockOidc?: boolean; liveRp?: boolean }>('/auth/sso/config')
      .then((c) => {
        if (c.mockOidc) {
          setSsoHint(
            'Mock SSO: use Sign in with SSO on /login (work email @ verified domain), or Start SSO below. Live RP off.',
          );
        } else if (c.note) {
          setSsoHint(c.note);
        } else if (c.liveRp) {
          setSsoHint('Live RP on — Sign in with SSO redirects to your IdP; callback lands on /login/sso/callback.');
        }
      })
      .catch(() => setSsoHint(''));
  }, [router, load]);

  async function startSsoForDomain(d: Domain) {
    setBusy(true);
    setNote('');
    try {
      const started = await api<{
        mock?: boolean;
        live?: boolean;
        stub?: boolean;
        authorizeUrl?: string;
        hint?: string;
      }>(`/auth/sso/start?domain=${encodeURIComponent(d.domain)}`);
      if (started.mock) {
        setNote(
          `Mock SSO ready for ${d.domain}. Open /login and click Sign in with SSO using a user@${d.domain} email.`,
        );
        window.open(`/login?next=${encodeURIComponent('/enterprise')}`, '_blank', 'noopener,noreferrer');
        return;
      }
      if (started.stub) {
        setNote(started.hint || 'Live RP stub — no real IdP redirect.');
        return;
      }
      if (started.authorizeUrl) {
        setNote(`Authorize URL issued for ${d.domain} — opening IdP…`);
        window.open(started.authorizeUrl, '_blank', 'noopener,noreferrer');
        return;
      }
      setNote(started.hint || 'SSO start returned no authorize URL.');
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'SSO start failed');
    } finally {
      setBusy(false);
    }
  }

  async function toggleEnforce(d: Domain) {
    setBusy(true);
    setNote('');
    try {
      await api(`/platform/enterprise/domains/${encodeURIComponent(d.domain)}`, {
        method: 'PATCH',
        body: JSON.stringify({ enforceSso: !d.enforce_sso }),
      });
      setNote(d.enforce_sso ? 'SSO enforce off.' : 'SSO enforce on — password login returns sso_required.');
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function addDomain() {
    if (!domain.trim()) return;
    setBusy(true);
    setNote('');
    try {
      await api('/platform/enterprise/domains', {
        method: 'POST',
        body: JSON.stringify({ domain: domain.trim(), enforceSso: false }),
      });
      setNote('Domain added — publish the TXT record below, then Verify DNS.');
      setDomain('');
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function saveResidency() {
    setBusy(true);
    setNote('');
    try {
      const daysRaw = retentionDays.trim();
      const days = daysRaw === '' ? undefined : Number(daysRaw);
      await api('/platform/enterprise', {
        method: 'PATCH',
        body: JSON.stringify({
          region: region.trim() || null,
          deployment: deployment.trim() || null,
          retentionPolicy:
            days !== undefined && Number.isFinite(days) && days > 0 ? { days: Math.floor(days) } : undefined,
        }),
      });
      setNote('Residency / deployment / retention saved.');
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Failed');
    } finally {
      setBusy(false);
    }
  }

  async function mintScim() {
    setBusy(true);
    setNote('');
    setMintedScim('');
    try {
      const r = await api<{ id?: string; rawToken?: string }>('/platform/enterprise/scim-tokens', {
        method: 'POST',
        body: JSON.stringify({ label: scimLabel.trim() || 'console' }),
      });
      if (r.rawToken) setMintedScim(r.rawToken);
      setNote('SCIM token minted — copy it now; it is shown once.');
      load();
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Mint failed');
    } finally {
      setBusy(false);
    }
  }

  const verifiedDomains = domains.filter((d) => d.verified_at).length;
  const activeRunners = runners.filter((r) => (r.status ?? '').toLowerCase() !== 'offline').length;

  if (initialLoading && domains.length === 0 && !error) {
    return <RouteSkeleton rows={6} />;
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <h1 className="h1">Enterprise</h1>
          <p className="muted">SSO domains, revocable sessions, SCIM tokens, teams, custom roles, hybrid runners, audit anchors.</p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseManualHelpButton onClick={openHelp} testId="enterprise-help" />
          <button type="button" className="ghost-btn btn-small" onClick={() => void load()}>
            Refresh
          </button>
        </div>
      </div>

      <PhaseManual
        content={MANUALS.enterprise}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="enterprise"
      />

      <div className="status-tiles" data-testid="enterprise-status-tiles">
        <div className="status-tile">
          <div className="metric-label">Domains</div>
          <p style={{ margin: 0 }}>
            {domains.length} total · {verifiedDomains} verified
          </p>
        </div>
        <div className="status-tile">
          <div className="metric-label">SSO</div>
          <p style={{ margin: 0 }}>{ssoHint ? 'configured / mock' : 'not set'}</p>
        </div>
        <div className="status-tile">
          <div className="metric-label">SCIM</div>
          <p style={{ margin: 0 }}>
            {scimTokens.filter((t) => !t.revoked_at).length} active token
            {scimTokens.filter((t) => !t.revoked_at).length === 1 ? '' : 's'}
          </p>
        </div>
        <div className="status-tile">
          <div className="metric-label">Runners</div>
          <p style={{ margin: 0 }}>
            {runners.length} registered · {activeRunners} active
          </p>
        </div>
      </div>


      <div className="panel row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
        <input
          className="input"
          placeholder="example.com"
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
          style={{ minWidth: 240 }}
        />
        <button type="button" className="primary-btn btn-small" disabled={busy || !domain.trim()} onClick={addDomain}>
          Add domain
        </button>
        {note && <span className="muted">{note}</span>}
      </div>

      {ssoHint && (
        <div className="panel muted" data-testid="sso-mock-hint" style={{ fontSize: 13 }}>
          {ssoHint}
        </div>
      )}

      {error && <div className="error">{error}</div>}

      <div className="panel stack-gap" data-testid="enterprise-residency">
        <div className="metric-label">Residency</div>
        <div className="row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <label className="stack-gap">
            <span className="muted" style={{ fontSize: 12 }}>
              Region
            </span>
            <input className="input" value={region} onChange={(e) => setRegion(e.target.value)} placeholder="ap-south-1" data-testid="enterprise-region" />
          </label>
          <label className="stack-gap">
            <span className="muted" style={{ fontSize: 12 }}>
              Deployment
            </span>
            <input
              className="input"
              value={deployment}
              onChange={(e) => setDeployment(e.target.value)}
              placeholder="saas | hybrid"
              data-testid="enterprise-deployment"
            />
          </label>
          <label className="stack-gap">
            <span className="muted" style={{ fontSize: 12 }}>
              Retention days
            </span>
            <input
              className="input"
              value={retentionDays}
              onChange={(e) => setRetentionDays(e.target.value)}
              placeholder="365"
              inputMode="numeric"
              data-testid="enterprise-retention-days"
            />
          </label>
          <button type="button" className="ghost-btn btn-small" disabled={busy} onClick={saveResidency} data-testid="enterprise-residency-save">
            Save
          </button>
          {tenant?.name && <span className="muted">{tenant.name}</span>}
        </div>
      </div>

      <div className="panel stack-gap">
        <div className="metric-label">Verified domains</div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Domain</th>
                <th>Verified</th>
                <th>TXT (_spectra-verify)</th>
                <th>Enforce SSO</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {domains.length === 0 ? (
                <tr>
                  <td colSpan={5} className="muted">
                    No domains yet.
                  </td>
                </tr>
              ) : (
                domains.map((d) => (
                  <tr key={d.id ?? d.domain}>
                    <td>{d.domain}</td>
                    <td>{d.verified_at ? 'yes' : 'pending'}</td>
                    <td className="muted" style={{ fontSize: 11, fontFamily: 'monospace' }}>
                      {d.txt_token ? `spectra-verify=${d.txt_token}` : '—'}
                    </td>
                    <td>{d.enforce_sso ? 'yes' : 'no'}</td>
                    <td className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
                      {!d.verified_at && (
                        <button
                          type="button"
                          className="primary-btn btn-small"
                          disabled={busy}
                          data-testid={`verify-domain-${d.domain}`}
                          onClick={async () => {
                            setBusy(true);
                            setNote('');
                            try {
                              await api(`/platform/enterprise/domains/${encodeURIComponent(d.domain)}/verify`, {
                                method: 'POST',
                              });
                              setNote(`DNS verified for ${d.domain}.`);
                              load();
                            } catch (e) {
                              setNote(e instanceof Error ? e.message : 'Verify failed');
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          Verify DNS
                        </button>
                      )}
                      <button
                        type="button"
                        className="ghost-btn btn-small"
                        disabled={busy || !d.verified_at}
                        onClick={() => toggleEnforce(d)}
                      >
                        {d.enforce_sso ? 'Disable enforce' : 'Enforce SSO'}
                      </button>
                      {d.verified_at && (
                        <button
                          type="button"
                          className="primary-btn btn-small"
                          disabled={busy}
                          data-testid={`start-sso-${d.domain}`}
                          onClick={() => startSsoForDomain(d)}
                        >
                          Start SSO
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="enterprise-scim">
        <div className="metric-label">SCIM tokens</div>
        <div className="row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <input
            className="input"
            value={scimLabel}
            onChange={(e) => setScimLabel(e.target.value)}
            placeholder="label"
            style={{ maxWidth: 180 }}
            data-testid="scim-label"
          />
          <button type="button" className="primary-btn btn-small" disabled={busy} onClick={mintScim} data-testid="scim-mint">
            Mint token
          </button>
        </div>
        {mintedScim && (
          <p className="notice" data-testid="scim-raw-once" style={{ fontFamily: 'monospace', fontSize: 12, wordBreak: 'break-all' }}>
            {mintedScim}
          </p>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Label</th>
                <th>Created</th>
                <th>Status</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {scimTokens.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    No SCIM tokens yet.
                  </td>
                </tr>
              ) : (
                scimTokens.map((t) => (
                  <tr key={t.id}>
                    <td>{t.label || t.id.slice(0, 8)}</td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {t.created_at ?? '—'}
                    </td>
                    <td>
                      <span className="badge">{t.revoked_at ? 'revoked' : 'active'}</span>
                    </td>
                    <td>
                      {!t.revoked_at && (
                        <button
                          type="button"
                          className="ghost-btn btn-small"
                          disabled={busy}
                          data-testid={`scim-revoke-${t.id}`}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await api(`/platform/enterprise/scim-tokens/${t.id}/revoke`, { method: 'POST' });
                              setNote('SCIM token revoked.');
                              load();
                            } catch (e) {
                              setNote(e instanceof Error ? e.message : 'Revoke failed');
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="enterprise-teams">
        <div className="metric-label">Teams</div>
        <div className="row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <input
            className="input"
            value={teamName}
            onChange={(e) => setTeamName(e.target.value)}
            placeholder="Team name"
            style={{ minWidth: 200 }}
            data-testid="team-name"
          />
          <button
            type="button"
            className="ghost-btn btn-small"
            disabled={busy || !teamName.trim()}
            data-testid="team-create"
            onClick={async () => {
              setBusy(true);
              setNote('');
              try {
                await api('/platform/enterprise/teams', {
                  method: 'POST',
                  body: JSON.stringify({ name: teamName.trim() }),
                });
                setTeamName('');
                setNote('Team created.');
                load();
              } catch (e) {
                setNote(e instanceof Error ? e.message : 'Failed');
              } finally {
                setBusy(false);
              }
            }}
          >
            Create team
          </button>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Id</th>
              </tr>
            </thead>
            <tbody>
              {teams.length === 0 ? (
                <tr>
                  <td colSpan={2} className="muted">
                    No teams yet.
                  </td>
                </tr>
              ) : (
                teams.map((t) => (
                  <tr key={t.id}>
                    <td>{t.name}</td>
                    <td className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }}>
                      {t.id.slice(0, 12)}…
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="enterprise-roles">
        <div className="metric-label">Custom roles</div>
        <div className="row" style={{ gap: 12, flexWrap: 'wrap', alignItems: 'center' }}>
          <input
            className="input"
            value={roleName}
            onChange={(e) => setRoleName(e.target.value)}
            placeholder="Role name"
            style={{ minWidth: 160 }}
            data-testid="role-name"
          />
          <input
            className="input"
            value={roleCaps}
            onChange={(e) => setRoleCaps(e.target.value)}
            placeholder="capabilities, comma-separated"
            style={{ minWidth: 260 }}
            data-testid="role-caps"
          />
          <button
            type="button"
            className="ghost-btn btn-small"
            disabled={busy || !roleName.trim()}
            data-testid="role-create"
            onClick={async () => {
              setBusy(true);
              setNote('');
              try {
                const capabilities = roleCaps
                  .split(',')
                  .map((c) => c.trim())
                  .filter(Boolean);
                await api('/platform/enterprise/roles', {
                  method: 'POST',
                  body: JSON.stringify({ name: roleName.trim(), capabilities }),
                });
                setRoleName('');
                setNote('Role created.');
                load();
              } catch (e) {
                setNote(e instanceof Error ? e.message : 'Failed');
              } finally {
                setBusy(false);
              }
            }}
          >
            Create role
          </button>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Capabilities</th>
                <th>Id</th>
              </tr>
            </thead>
            <tbody>
              {roles.length === 0 ? (
                <tr>
                  <td colSpan={3} className="muted">
                    No custom roles yet.
                  </td>
                </tr>
              ) : (
                roles.map((r) => (
                  <tr key={r.id}>
                    <td>{r.name}</td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {Array.isArray(r.capabilities)
                        ? r.capabilities.join(', ')
                        : typeof r.capabilities === 'string'
                          ? r.capabilities
                          : JSON.stringify(r.capabilities ?? [])}
                    </td>
                    <td className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }}>
                      {r.id.slice(0, 12)}…
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="enterprise-role-bindings">
        <div className="metric-label">Role bindings</div>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          Bind a principal to a custom role. List + create —
          GET `/platform/enterprise/role-bindings`.
        </p>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Principal</th>
                <th>Role</th>
                <th>Scope</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {roleBindings.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    No role bindings yet.
                  </td>
                </tr>
              ) : (
                roleBindings.map((b) => {
                  const roleName = roles.find((r) => r.id === b.roleId)?.name ?? b.roleId.slice(0, 12);
                  return (
                    <tr key={b.id} data-testid={`role-binding-row-${b.id}`}>
                      <td>{b.principal}</td>
                      <td className="muted" style={{ fontSize: 13 }}>
                        {roleName}
                      </td>
                      <td className="muted">{b.scope}</td>
                      <td className="muted" style={{ fontSize: 12 }}>
                        {b.createdAt.slice(0, 19)}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <label className="stack-gap" style={{ minWidth: 160 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Principal
            </span>
            <input
              className="input"
              value={bindPrincipal}
              onChange={(e) => setBindPrincipal(e.target.value)}
              placeholder="user@example.com"
              data-testid="role-bind-principal"
            />
          </label>
          <label className="stack-gap" style={{ minWidth: 180 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Role
            </span>
            <select
              className="input"
              value={bindRoleId}
              onChange={(e) => setBindRoleId(e.target.value)}
              data-testid="role-bind-role"
            >
              <option value="">Select role…</option>
              {roles.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name}
                </option>
              ))}
            </select>
          </label>
          <label className="stack-gap" style={{ minWidth: 120 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Scope (optional)
            </span>
            <input
              className="input"
              value={bindScope}
              onChange={(e) => setBindScope(e.target.value)}
              placeholder="tenant"
              data-testid="role-bind-scope"
            />
          </label>
          <button
            type="button"
            className="ghost-btn btn-small"
            disabled={busy || !bindPrincipal.trim() || !bindRoleId}
            data-testid="role-bind-submit"
            onClick={async () => {
              setBusy(true);
              setNote('');
              try {
                await api('/platform/enterprise/role-bindings', {
                  method: 'POST',
                  body: JSON.stringify({
                    principal: bindPrincipal.trim(),
                    roleId: bindRoleId,
                    scope: bindScope.trim() || undefined,
                  }),
                });
                setBindPrincipal('');
                setBindScope('');
                setNote('Role binding recorded.');
                load();
              } catch (e) {
                setNote(e instanceof Error ? e.message : 'Bind failed');
              } finally {
                setBusy(false);
              }
            }}
          >
            Bind role
          </button>
        </div>
      </div>

      <div className="panel row" style={{ gap: 24, flexWrap: 'wrap' }} data-testid="enterprise-summary">
        <div className="stack-gap">
          <div className="metric-label">Teams</div>
          <p style={{ margin: 0 }}>{teams.length}</p>
        </div>
        <div className="stack-gap">
          <div className="metric-label">Custom roles</div>
          <p style={{ margin: 0 }}>{roles.length}</p>
        </div>
        <div className="stack-gap">
          <div className="metric-label">Hybrid runners</div>
          <p style={{ margin: 0 }}>{runners.length}</p>
        </div>
        <div className="stack-gap">
          <div className="metric-label">Audit anchors</div>
          <p style={{ margin: 0 }}>{anchors.length}</p>
        </div>
      </div>

      <div className="panel stack-gap" data-testid="enterprise-audit-anchors">
        <div className="metric-label">Audit anchors</div>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          Record an external tip of the audit chain.
        </p>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <label className="stack-gap" style={{ minWidth: 140 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Tip id / day
            </span>
            <input
              className="input"
              value={anchorTipId}
              onChange={(e) => setAnchorTipId(e.target.value)}
              data-testid="enterprise-anchor-tip-id"
            />
          </label>
          <label className="stack-gap" style={{ flex: 1, minWidth: 180 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Tip hash
            </span>
            <input
              className="input"
              value={anchorTipHash}
              onChange={(e) => setAnchorTipHash(e.target.value)}
              data-testid="enterprise-anchor-tip-hash"
            />
          </label>
          <label className="stack-gap" style={{ flex: 1, minWidth: 160 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              External URI (optional)
            </span>
            <input
              className="input"
              value={anchorUri}
              onChange={(e) => setAnchorUri(e.target.value)}
              data-testid="enterprise-anchor-uri"
            />
          </label>
          <label
            className="row"
            style={{ gap: 6, alignItems: 'center', paddingBottom: 6 }}
            title="Refuse when tip hash does not match the latest chain tip"
          >
            <input
              type="checkbox"
              checked={requireLatest}
              onChange={(e) => setRequireLatest(e.target.checked)}
              data-testid="enterprise-anchor-require-latest"
            />
            <span className="muted" style={{ fontSize: 12 }}>
              requireLatest
            </span>
          </label>
          <button
            type="button"
            className="primary-btn btn-small"
            disabled={busy || !anchorTipId.trim() || !anchorTipHash.trim()}
            data-testid="enterprise-anchor-record"
            onClick={async () => {
              setBusy(true);
              setError('');
              try {
                await api('/platform/enterprise/audit-anchors', {
                  method: 'POST',
                  body: JSON.stringify({
                    tipId: anchorTipId.trim(),
                    tipHash: anchorTipHash.trim(),
                    externalUri: anchorUri.trim() || undefined,
                    requireLatest,
                  }),
                });
                setAnchorTipId('');
                setAnchorTipHash('');
                setAnchorUri('');
                setNote(requireLatest ? 'Audit anchor recorded (requireLatest).' : 'Audit anchor recorded.');
                load();
              } catch (e) {
                setError(e instanceof Error ? e.message : 'Could not record anchor');
              } finally {
                setBusy(false);
              }
            }}
          >
            Record anchor
          </button>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Day / tip</th>
                <th>Hash</th>
                <th>URI</th>
              </tr>
            </thead>
            <tbody>
              {anchors.length === 0 ? (
                <tr>
                  <td colSpan={3} className="muted">
                    No audit anchors recorded yet.
                  </td>
                </tr>
              ) : (
                anchors.map((a, i) => (
                  <tr key={a.id ?? i}>
                    <td style={{ fontFamily: 'monospace', fontSize: 12 }}>{a.day ?? a.id ?? '—'}</td>
                    <td style={{ fontFamily: 'monospace', fontSize: 11, wordBreak: 'break-all' }}>
                      {a.root_hash ?? a.tip_hash ?? '—'}
                    </td>
                    <td style={{ fontSize: 12 }}>{a.object_uri ?? '—'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {wormSchedule ? (
        <div className="panel stack-gap" data-testid="enterprise-worm-schedule">
          <div className="metric-label">WORM tip schedule (eng stub · ops owns cron)</div>
          <div className="row" style={{ gap: 16, flexWrap: 'wrap', fontSize: 13 }}>
            <span>
              Status: <span className="badge badge-warn">{wormSchedule.status}</span>
            </span>
            <span>
              Cron hint: <strong>{wormSchedule.cronHint ?? '—'}</strong>
            </span>
            <span>
              Vault hint: <strong>{wormSchedule.vaultHint ?? '—'}</strong>
            </span>
            
          </div>
          {scrubConsoleCopy(wormSchedule.note) ? (
            <p className="muted" style={{ margin: 0, fontSize: 13 }}>
              {scrubConsoleCopy(wormSchedule.note)}
            </p>
          ) : null}
        </div>
      ) : null}

      <div className="panel stack-gap" data-testid="enterprise-runners">
        <div className="metric-label">Hybrid runners</div>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          Register a runner (name + public key). Poll bearer is shown once; revoke with its token id.
        </p>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
          <label className="stack-gap" style={{ minWidth: 140 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Name
            </span>
            <input
              className="input"
              value={runnerName}
              onChange={(e) => setRunnerName(e.target.value)}
              data-testid="runner-name"
            />
          </label>
          <label className="stack-gap" style={{ flex: 1, minWidth: 200 }}>
            <span className="muted" style={{ fontSize: 12 }}>
              Public key
            </span>
            <input
              className="input"
              value={runnerPublicKey}
              onChange={(e) => setRunnerPublicKey(e.target.value)}
              placeholder="ssh-ed25519 AAAA…"
              data-testid="runner-public-key"
            />
          </label>
          <button
            type="button"
            className="primary-btn btn-small"
            disabled={busy || !runnerName.trim() || !runnerPublicKey.trim()}
            data-testid="runner-register"
            onClick={async () => {
              setBusy(true);
              setNote('');
              setMintedPollToken('');
              setMintedPollTokenId('');
              try {
                const r = await api<{
                  id?: string;
                  pollToken?: string;
                  pollTokenId?: string;
                }>('/platform/enterprise/runners', {
                  method: 'POST',
                  body: JSON.stringify({
                    name: runnerName.trim(),
                    publicKey: runnerPublicKey.trim(),
                  }),
                });
                if (r.pollToken) setMintedPollToken(r.pollToken);
                if (r.pollTokenId) setMintedPollTokenId(r.pollTokenId);
                setRunnerName('');
                setRunnerPublicKey('');
                setNote('Runner registered — copy the poll token now; it is shown once.');
                load();
              } catch (e) {
                setNote(e instanceof Error ? e.message : 'Register failed');
              } finally {
                setBusy(false);
              }
            }}
          >
            Register runner
          </button>
        </div>
        {mintedPollToken && (
          <div className="stack-gap" data-testid="runner-poll-once" style={{ gap: 6 }}>
            <p className="muted" style={{ margin: 0, fontSize: 12 }}>
              Poll token id: <code>{mintedPollTokenId || '—'}</code>
            </p>
            <code style={{ fontSize: 12, wordBreak: 'break-all' }}>{mintedPollToken}</code>
            {mintedPollTokenId && (
              <button
                type="button"
                className="ghost-btn btn-small"
                disabled={busy}
                data-testid="runner-token-revoke"
                onClick={async () => {
                  setBusy(true);
                  setNote('');
                  try {
                    await api(`/platform/enterprise/runner-tokens/${encodeURIComponent(mintedPollTokenId)}/revoke`, {
                      method: 'POST',
                    });
                    setMintedPollToken('');
                    setMintedPollTokenId('');
                    setNote('Runner poll token revoked.');
                  } catch (e) {
                    setNote(e instanceof Error ? e.message : 'Revoke failed');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                Revoke this token
              </button>
            )}
          </div>
        )}
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Label</th>
                <th>Status</th>
                <th>Last seen</th>
                <th>Id</th>
              </tr>
            </thead>
            <tbody>
              {runners.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    No runners registered — findings-only upload path still available.
                  </td>
                </tr>
              ) : (
                runners.map((r, i) => (
                  <tr key={r.id ?? i}>
                    <td>{r.label ?? r.name ?? r.id ?? '—'}</td>
                    <td>
                      <span className="badge">{r.status ?? '—'}</span>
                    </td>
                    <td className="muted">{r.last_seen_at ?? '—'}</td>
                    <td className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }}>
                      {r.id ? (
                        <button
                          type="button"
                          className="ghost-btn btn-small"
                          disabled={busy || !r.id}
                          data-testid={`runner-jobs-${r.id}`}
                          onClick={async () => {
                            if (!r.id) return;
                            setBusy(true);
                            setNote('');
                            try {
                              const jobs = await api<{
                                runnerId?: string;
                                contractVersion?: string;
                                queueStatus?: string;
                                jobs?: unknown[];
                                upload?: { kind?: string; path?: string; note?: string };
                                honesty?: { findingsOnly?: boolean; executionRefused?: boolean; note?: string };
                              }>(`/platform/enterprise/runners/${encodeURIComponent(r.id)}/jobs`);
                              setJobsRunnerId(r.id);
                              setRunnerJobs(jobs);
                              setNote(
                                jobs.queueStatus === 'stub_empty'
                                  ? 'Runner poll: stub empty queue (findings-only).'
                                  : 'Runner jobs loaded.',
                              );
                            } catch (e) {
                              setNote(e instanceof Error ? e.message : 'Jobs load failed');
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          {`${r.id.slice(0, 12)}… · jobs`}
                        </button>
                      ) : (
                        '—'
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        {jobsRunnerId && runnerJobs && (
          <div className="stack-gap" data-testid="runner-jobs-panel" style={{ gap: 8 }}>
            <div className="muted" style={{ fontSize: 12 }}>
              Poll for {jobsRunnerId.slice(0, 12)}… · contract {runnerJobs.contractVersion ?? '—'}
            </div>
            <div className="row" style={{ gap: 16, flexWrap: 'wrap' }}>
              <div>
                <div className="metric-label">Queue</div>
                <div>
                  <span className="badge badge-warn">{runnerJobs.queueStatus ?? 'unknown'}</span>
                </div>
              </div>
              <div>
                <div className="metric-label">Jobs</div>
                <div>{Array.isArray(runnerJobs.jobs) ? runnerJobs.jobs.length : 0}</div>
              </div>
              <div>
                <div className="metric-label">Upload</div>
                <div className="muted" style={{ fontSize: 13 }}>
                  {runnerJobs.upload?.kind ?? '—'} → {runnerJobs.upload?.path ?? '—'}
                </div>
              </div>
              <div>
                <div className="metric-label">Findings-only</div>
                <div>{runnerJobs.honesty?.findingsOnly ? 'yes' : '—'}</div>
              </div>
            </div>
            {scrubConsoleCopy(runnerJobs.honesty?.note) && (
              <p className="muted" style={{ margin: 0, fontSize: 13 }}>
                {scrubConsoleCopy(runnerJobs.honesty?.note)}
              </p>
            )}
          </div>
        )}
      </div>

      <div className="panel stack-gap" data-testid="enterprise-sessions">
        <div className="metric-label">Sessions</div>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
          <button
            type="button"
            className="ghost-btn btn-small"
            disabled={busy}
            data-testid="session-mint"
            onClick={async () => {
              setBusy(true);
              setNote('');
              try {
                await api('/platform/enterprise/sessions', { method: 'POST', body: JSON.stringify({}) });
                setNote('Session minted for the current user.');
                load();
              } catch (e) {
                setNote(e instanceof Error ? e.message : 'Mint session failed');
              } finally {
                setBusy(false);
              }
            }}
          >
            Mint session
          </button>
        </div>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Id</th>
                <th>User</th>
                <th>Expires</th>
                <th>Revoked</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {sessions.length === 0 ? (
                <tr>
                  <td colSpan={5} className="muted">
                    No sessions listed.
                  </td>
                </tr>
              ) : (
                sessions.map((s) => (
                  <tr key={s.id}>
                    <td style={{ fontFamily: 'monospace', fontSize: 12 }}>{s.id.slice(0, 12)}…</td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {s.user_id?.slice(0, 12) ?? '—'}
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {s.expires_at ?? '—'}
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {s.revoked_at ?? 'active'}
                    </td>
                    <td>
                      {!s.revoked_at && (
                        <button
                          type="button"
                          className="ghost-btn btn-small"
                          disabled={busy}
                          onClick={async () => {
                            setBusy(true);
                            try {
                              await api(`/platform/enterprise/sessions/${s.id}/revoke`, { method: 'POST' });
                              setNote('Session revoked — that JWT will 401.');
                              load();
                            } catch (e) {
                              setNote(e instanceof Error ? e.message : 'Revoke failed');
                            } finally {
                              setBusy(false);
                            }
                          }}
                        >
                          Revoke
                        </button>
                      )}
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
