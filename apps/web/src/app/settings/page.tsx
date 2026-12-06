'use client';

/**
 * Settings hub (Choice 1.A): AI policy, SLA, billing, response kill switch.
 */
import { useCallback, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';
import { PhaseConsole } from '@/components/platform/PhaseConsole';
import { PhaseManual, PhaseManualHelpButton, usePhaseManualHelp } from '@/components/platform/PhaseManual';
import { MANUALS } from '@/lib/consoleManuals';
import { RouteSkeleton } from '@/components/ui/RouteSkeleton';

type Tab = 'overview' | 'ai' | 'sla' | 'billing' | 'response' | 'integrations' | 'ownership' | 'tokens';

type IntegrationRow = { id?: string; provider?: string; created_at?: string };
type IngestKeyRow = { id?: string; label?: string; environment?: string; created_at?: string };
type ApiTokenRow = {
  id: string;
  name: string;
  prefix: string;
  role: string;
  createdAt: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
};

export default function SettingsPage() {
  const router = useRouter();
  const { helpOpen, setHelpOpen, openHelp } = usePhaseManualHelp();
  const [debugRaw, setDebugRaw] = useState(false);
  const [tab, setTab] = useState<Tab>('overview');
  const [settings, setSettings] = useState<any>(null);
  const [ai, setAi] = useState<any>(null);
  const [integrations, setIntegrations] = useState<IntegrationRow[]>([]);
  const [ingestKeys, setIngestKeys] = useState<IngestKeyRow[]>([]);
  const [mintedRaw, setMintedRaw] = useState('');
  const [webhookToken, setWebhookToken] = useState('');
  const [ownershipRows, setOwnershipRows] = useState<
    Array<{ finding_id?: string; findingId?: string; owner_handle?: string; ownerHandle?: string; source?: string }>
  >([]);
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');
  /** Lazily provisioned via GET /platform/billing (ensureBillingAccount). */
  const [billingAccount, setBillingAccount] = useState<any>(null);
  const [canManageTokens, setCanManageTokens] = useState(false);
  const [apiTokens, setApiTokens] = useState<ApiTokenRow[]>([]);
  const [tokenName, setTokenName] = useState('ci');
  const [tokenRole, setTokenRole] = useState('viewer');
  const [tokenSecret, setTokenSecret] = useState('');
  const [tokenBusy, setTokenBusy] = useState(false);

  const loadIntegrations = useCallback(() => {
    Promise.all([
      api<{ integrations: IntegrationRow[] }>('/platform/integrations'),
      api<{ keys: IngestKeyRow[] }>('/platform/ingest-keys'),
    ])
      .then(([i, k]) => {
        setIntegrations(i.integrations ?? []);
        setIngestKeys(k.keys ?? []);
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Failed to load integrations'));
  }, []);

  const loadOwnership = useCallback(() => {
    api<{ ownership?: typeof ownershipRows }>('/platform/ownership')
      .then((r) => setOwnershipRows(Array.isArray(r.ownership) ? r.ownership : []))
      .catch(() => setOwnershipRows([]));
  }, []);

  const loadTokens = useCallback(() => {
    api<{ capabilities?: string[] }>('/auth/me')
      .then((me) => {
        const ok = (me.capabilities ?? []).includes('token.manage');
        setCanManageTokens(ok);
        if (!ok) {
          setApiTokens([]);
          return;
        }
        return api<{ tokens: ApiTokenRow[] }>('/auth/tokens').then((r) => setApiTokens(r.tokens ?? []));
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load API tokens'));
  }, []);

  const load = useCallback(() => {
    return Promise.all([api('/platform/settings'), api('/platform/ai-policy')])
      .then(([s, a]) => {
        setSettings(s);
        setAi(a.policy);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Failed to load settings'));
  }, []);

  const loadBilling = useCallback(() => {
    api<{ account: unknown }>('/platform/billing')
      .then((r) => setBillingAccount(r.account ?? null))
      .catch((e) => setMsg(e instanceof Error ? e.message : 'Could not load billing'));
  }, []);

  useEffect(() => {
    setDebugRaw(new URLSearchParams(window.location.search).get('debug') === '1');
  }, []);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    load();
    loadIntegrations();
    loadOwnership();
    loadTokens();
  }, [router, load, loadIntegrations, loadOwnership, loadTokens]);

  useEffect(() => {
    if (!getToken()) return;
    if (tab === 'billing' || tab === 'overview') loadBilling();
    if (tab === 'tokens') loadTokens();
  }, [tab, loadBilling, loadTokens]);

  async function saveAi(patch: Record<string, unknown>) {
    setMsg('');
    try {
      const r = await api<{ policy: unknown }>('/platform/ai-policy', {
        method: 'PUT',
        body: JSON.stringify(patch),
      });
      setAi(r.policy);
      setMsg('AI policy saved.');
      load();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Save failed');
    }
  }

  async function saveSla(policy: {
    actDays: number;
    attendDays: number;
    trackStarDays?: number | null;
    trackDays?: number | null;
  }) {
    setMsg('');
    try {
      await api('/platform/sla', {
        method: 'PUT',
        body: JSON.stringify({
          actDays: policy.actDays,
          attendDays: policy.attendDays,
          trackStarDays: policy.trackStarDays ?? null,
          trackDays: policy.trackDays ?? null,
        }),
      });
      setMsg('SLA saved.');
      load();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Save failed');
    }
  }

  async function setKill(enabled: boolean) {
    setMsg('');
    try {
      await api('/platform/response/kill-switch', { method: 'PUT', body: JSON.stringify({ enabled }) });
      setMsg(enabled ? 'Kill switch ON.' : 'Kill switch off.');
      load();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Failed');
    }
  }

  async function connectIntegration(provider: 'jira' | 'slack') {
    setMsg('');
    setWebhookToken('');
    try {
      const r = await api<{ integration?: IntegrationRow; webhookToken?: string }>('/platform/integrations', {
        method: 'POST',
        body: JSON.stringify({ provider, config: { fake: true } }),
      });
      setWebhookToken(r.webhookToken ?? '');
      setMsg(`${provider} connected (Fake adapter — no live network from this console).`);
      loadIntegrations();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Connect failed');
    }
  }

  async function createApiToken() {
    setMsg('');
    setTokenSecret('');
    setTokenBusy(true);
    try {
      const r = await api<{ token?: string }>('/auth/tokens', {
        method: 'POST',
        body: JSON.stringify({ name: tokenName.trim(), role: tokenRole }),
      });
      setTokenSecret(r.token ?? '');
      setMsg(r.token ? 'API token created — copy now; it is shown once.' : 'API token created.');
      loadTokens();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Token create failed');
    } finally {
      setTokenBusy(false);
    }
  }

  async function revokeApiToken(id: string) {
    setMsg('');
    setTokenBusy(true);
    try {
      await api(`/auth/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' });
      setMsg('API token revoked.');
      loadTokens();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Revoke failed');
    } finally {
      setTokenBusy(false);
    }
  }

  async function mintIngestKey() {
    setMsg('');
    setMintedRaw('');
    try {
      const r = await api<{ rawKey?: string }>('/platform/ingest-keys', {
        method: 'POST',
        body: JSON.stringify({ label: 'settings', environment: 'dev' }),
      });
      setMintedRaw(r.rawKey ?? '');
      setMsg(r.rawKey ? 'Ingest key minted — copy now; it is shown once.' : 'Key minted.');
      loadIntegrations();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : 'Mint failed');
    }
  }

  const tabs: Array<{ id: Tab; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'ai', label: 'AI policy' },
    { id: 'sla', label: 'SLA' },
    { id: 'ownership', label: 'Ownership' },
    { id: 'billing', label: 'Billing' },
    { id: 'response', label: 'Response' },
    { id: 'integrations', label: 'Integrations' },
    { id: 'tokens', label: 'API tokens' },
  ];

  if (!settings && !error) {
    return <RouteSkeleton rows={5} />;
  }

  return (
    <div className="stack-gap">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'flex-start', gap: 16 }}>
        <div>
          <div className="muted" style={{ fontSize: 12, letterSpacing: '0.04em', textTransform: 'uppercase' }}>
            Govern
          </div>
          <h1 className="h1">Settings</h1>
          <p className="muted">Full control for AI, SLA, billing, response, and integrations.</p>
        </div>
        <div className="row" style={{ gap: 8, alignItems: 'center' }}>
          <PhaseManualHelpButton onClick={openHelp} testId="settings-help" />
        </div>
      </div>

      <PhaseManual
        content={MANUALS.settings}
        helpOpen={helpOpen}
        onHelpOpenChange={setHelpOpen}
        testIdPrefix="settings"
      />

      <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            className={tab === t.id ? 'primary-btn btn-small' : 'ghost-btn btn-small'}
            onClick={() => setTab(t.id)}
          >
            {t.label}
          </button>
        ))}
        <button type="button" className="ghost-btn btn-small" onClick={() => void load()}>
          Refresh
        </button>
      </div>

      {error && <div className="error">{error}</div>}
      {msg && <p className="muted">{msg}</p>}

      {tab === 'overview' && settings && (
        <div className="panel stack-gap">
          <div className="row" style={{ gap: 16, flexWrap: 'wrap' }}>
            <div className="stack-gap" style={{ minWidth: 140 }}>
              <div className="metric-label">Billing plan</div>
              <p style={{ margin: 0 }} data-testid="overview-billing-plan">
                {billingAccount?.plan ?? settings.billing?.plan ?? settings.billing?.account?.plan ?? '—'}
              </p>
            </div>
            <div className="stack-gap" style={{ minWidth: 140 }}>
              <div className="metric-label">SLA</div>
              <p style={{ margin: 0 }} data-testid="overview-sla">
                Act {settings.sla?.act_days ?? settings.sla?.actDays ?? '—'}d · Attend{' '}
                {settings.sla?.attend_days ?? settings.sla?.attendDays ?? '—'}d
                {(settings.sla?.track_star_days ?? settings.sla?.trackStarDays) != null
                  ? ` · Track* ${settings.sla?.track_star_days ?? settings.sla?.trackStarDays}d`
                  : ''}
                {(settings.sla?.track_days ?? settings.sla?.trackDays) != null
                  ? ` · Track ${settings.sla?.track_days ?? settings.sla?.trackDays}d`
                  : ''}
              </p>
            </div>
            <div className="stack-gap" style={{ minWidth: 140 }}>
              <div className="metric-label">Kill switch</div>
              <p style={{ margin: 0 }} data-testid="overview-kill">
                {settings.response?.kill_switch ? 'ON' : 'off'}
              </p>
            </div>
          </div>
        </div>
      )}

      {tab === 'ai' && ai && (
        <div className="panel stack-gap" data-testid="settings-ai">
          <p className="muted" style={{ margin: 0 }}>
            When LLM is off, triage stays heuristic / needs_human. Network models require QUARANTINE-GATE.
          </p>
          <label className="row" style={{ gap: 8, alignItems: 'center' }}>
            <input
              type="checkbox"
              checked={Boolean(ai.llm_enabled)}
              onChange={(e) => saveAi({ llmEnabled: e.target.checked })}
            />
            LLM enabled for this tenant
          </label>
          <label className="row" style={{ gap: 8, alignItems: 'center' }}>
            <input
              type="checkbox"
              checked={Boolean(ai.debug_retain_prompts)}
              onChange={(e) => saveAi({ debugRetainPrompts: e.target.checked })}
            />
            Debug retain prompts (7 days)
          </label>
          <label className="stack-gap">
            <span className="muted">Preferred model class</span>
            <select
              className="input"
              value={ai.preferred_model_class ?? 'small'}
              onChange={(e) => saveAi({ preferredModelClass: e.target.value })}
              style={{ maxWidth: 200 }}
            >
              <option value="small">small</option>
              <option value="large">large</option>
            </select>
          </label>
        </div>
      )}

      {tab === 'sla' && (
        <SlaPanel
          sla={settings?.sla}
          onSave={saveSla}
          onReset={() => saveSla({ actDays: 7, attendDays: 30, trackStarDays: null, trackDays: null })}
        />
      )}

      {tab === 'ownership' && (
        <div className="panel stack-gap" data-testid="settings-ownership">
          <p className="muted" style={{ margin: 0 }}>
            Tenant-wide ownership assignments (per-finding panel still owns assign / CODEOWNERS).
          </p>
          <button type="button" className="ghost-btn btn-small" onClick={loadOwnership}>
            Refresh ownership
          </button>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>Owner</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                {ownershipRows.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="muted">
                      No ownership rows yet.
                    </td>
                  </tr>
                ) : (
                  ownershipRows.map((row, i) => {
                    const fid = row.finding_id ?? row.findingId ?? '';
                    return (
                      <tr key={fid || i}>
                        <td style={{ fontFamily: 'monospace', fontSize: 12 }}>
                          {fid ? `${fid.slice(0, 12)}…` : '—'}
                        </td>
                        <td>{row.owner_handle ?? row.ownerHandle ?? '—'}</td>
                        <td className="muted">{row.source ?? '—'}</td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'billing' && (
        <div className="panel stack-gap" data-testid="settings-billing">
          <p className="muted" style={{ margin: 0 }}>
            Entitlements use integer minor units. Stripe webhooks use resolved_tenant (TEN-09). Live Stripe
            checkout is available when Stripe is configured.
          </p>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <button type="button" className="ghost-btn btn-small" onClick={() => loadBilling()} data-testid="billing-refresh">
              Refresh billing
            </button>
          </div>
          {(billingAccount?.plan ?? settings?.billing?.plan ?? settings?.billing?.account?.plan) === 'free' ? (
            <div className="notice" data-testid="entitlement-banner">
              Free plan: 1 private repo. Fix PRs, Jira, and Slack require Team or Enterprise.
            </div>
          ) : null}
          <div className="row" style={{ gap: 24, flexWrap: 'wrap' }}>
            <div className="stack-gap">
              <div className="metric-label">Plan</div>
              <p style={{ margin: 0 }} data-testid="billing-plan">
                {billingAccount?.plan ?? settings?.billing?.plan ?? settings?.billing?.account?.plan ?? '—'}
              </p>
            </div>
            <div className="stack-gap">
              <div className="metric-label">Provider</div>
              <p style={{ margin: 0 }} data-testid="billing-provider">
                {billingAccount?.provider ?? settings?.billing?.provider ?? settings?.billing?.account?.provider ?? '—'}
              </p>
            </div>
            <div className="stack-gap">
              <div className="metric-label">Currency</div>
              <p style={{ margin: 0 }} data-testid="billing-currency">
                {billingAccount?.currency ?? settings?.billing?.currency ?? settings?.billing?.account?.currency ?? '—'}
              </p>
            </div>
            <div className="stack-gap">
              <div className="metric-label">Stripe customer</div>
              <p style={{ margin: 0 }} data-testid="billing-stripe">
                {billingAccount?.stripeCustomerId ??
                  billingAccount?.stripe_customer_id ??
                  settings?.billing?.stripeCustomerId ??
                  settings?.billing?.account?.stripeCustomerId ??
                  settings?.billing?.stripe_customer_id ??
                  'not linked'}
              </p>
            </div>
          </div>
        </div>
      )}

      {tab === 'response' && (
        <div className="panel stack-gap" data-testid="settings-response">
          {settings?.response?.kill_switch ? (
            <div className="notice" data-testid="kill-switch-banner">
              Kill switch is ON — live playbook apply is blocked; dry-run preview still works.
            </div>
          ) : (
            <p className="muted" style={{ margin: 0 }}>
              Kill switch is off. Enabling it blocks live playbook apply for this tenant.
            </p>
          )}
          <div className="row" style={{ gap: 8, alignItems: 'center' }}>
            <span className="metric-label" data-testid="kill-switch-state">
              State: {settings?.response?.kill_switch ? 'ON' : 'off'}
            </span>
            <button type="button" className="primary-btn btn-small" onClick={() => setKill(true)} disabled={Boolean(settings?.response?.kill_switch)}>
              Enable kill switch
            </button>
            <button type="button" className="ghost-btn btn-small" onClick={() => setKill(false)} disabled={!settings?.response?.kill_switch}>
              Disable
            </button>
          </div>
        </div>
      )}

      {tab === 'tokens' && (
        <div className="panel stack-gap" data-testid="settings-api-tokens">
          <p className="muted" style={{ margin: 0 }}>
            Tenant API tokens for automation (Bearer). Create returns the secret once; revoke ends use. Requires{' '}
            <code>token.manage</code>.
          </p>
          {!canManageTokens ? (
            <div className="notice" data-testid="tokens-denied">
              Your role cannot manage API tokens. Ask an owner for token.manage.
            </div>
          ) : (
            <>
              <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'flex-end' }}>
                <label className="stack-gap" style={{ gap: 6 }}>
                  <span className="muted">Name</span>
                  <input
                    className="input"
                    value={tokenName}
                    onChange={(e) => setTokenName(e.target.value)}
                    data-testid="token-name"
                    style={{ minWidth: 160 }}
                  />
                </label>
                <label className="stack-gap" style={{ gap: 6 }}>
                  <span className="muted">Role</span>
                  <select className="input" value={tokenRole} onChange={(e) => setTokenRole(e.target.value)} data-testid="token-role">
                    <option value="viewer">viewer</option>
                    <option value="developer">developer</option>
                    <option value="admin">admin</option>
                  </select>
                </label>
                <button
                  type="button"
                  className="primary-btn btn-small"
                  disabled={tokenBusy || !tokenName.trim()}
                  data-testid="token-create"
                  onClick={() => void createApiToken()}
                >
                  Create token
                </button>
                <button type="button" className="ghost-btn btn-small" disabled={tokenBusy} onClick={loadTokens}>
                  Refresh
                </button>
              </div>
              {tokenSecret ? (
                <p className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }} data-testid="token-secret-once">
                  Secret (shown once): {tokenSecret}
                </p>
              ) : null}
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Prefix</th>
                      <th>Role</th>
                      <th>Created</th>
                      <th>Last used</th>
                      <th>Status</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {apiTokens.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="muted">
                          No API tokens yet.
                        </td>
                      </tr>
                    ) : (
                      apiTokens.map((t) => (
                        <tr key={t.id} data-testid="api-token-row">
                          <td>{t.name}</td>
                          <td className="muted" style={{ fontFamily: 'monospace' }}>
                            {t.prefix}…
                          </td>
                          <td>{t.role}</td>
                          <td className="muted">{t.createdAt}</td>
                          <td className="muted">{t.lastUsedAt ?? '—'}</td>
                          <td>{t.revokedAt ? <span className="muted">revoked</span> : 'active'}</td>
                          <td>
                            {!t.revokedAt ? (
                              <button
                                type="button"
                                className="ghost-btn btn-small"
                                disabled={tokenBusy}
                                data-testid={`token-revoke-${t.id}`}
                                onClick={() => void revokeApiToken(t.id)}
                              >
                                Revoke
                              </button>
                            ) : null}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'integrations' && (
        <div className="panel stack-gap" data-testid="settings-integrations">
          <p className="muted" style={{ margin: 0 }}>
            Jira and Slack use Fake adapters here (no live network). Ingest keys feed stripped telemetry;
            full EDGEMAP controls stay on the EDGEMAP page. OTLP exporters point at the gateway with the
            same tenant ingest key.
          </p>

          <div className="stack-gap">
            <div className="metric-label">Notification connectors</div>
            <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
              <button type="button" className="primary-btn btn-small" data-testid="connect-jira" onClick={() => connectIntegration('jira')}>
                Connect Jira (Fake)
              </button>
              <button type="button" className="primary-btn btn-small" data-testid="connect-slack" onClick={() => connectIntegration('slack')}>
                Connect Slack (Fake)
              </button>
              <button type="button" className="ghost-btn btn-small" onClick={loadIntegrations}>
                Refresh
              </button>
            </div>
            {webhookToken ? (
              <p className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }} data-testid="integration-webhook-token">
                Webhook token (shown once): {webhookToken}
              </p>
            ) : null}
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Provider</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {integrations.length === 0 ? (
                    <tr>
                      <td colSpan={2} className="muted">
                        No Jira/Slack connectors yet.
                      </td>
                    </tr>
                  ) : (
                    integrations.map((row, i) => (
                      <tr key={row.id ?? i} data-testid="integration-row">
                        <td>{row.provider ?? '—'}</td>
                        <td className="muted">{row.created_at ?? '—'}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="stack-gap">
            <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
              <div className="metric-label">Ingest keys (OTLP / stripped telemetry)</div>
              <button type="button" className="primary-btn btn-small" data-testid="settings-mint-ingest-key" onClick={mintIngestKey}>
                Mint key
              </button>
            </div>
            {mintedRaw ? (
              <p className="muted" style={{ fontFamily: 'monospace', fontSize: 12 }} data-testid="settings-ingest-raw-key">
                {mintedRaw}
              </p>
            ) : null}
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th>Label</th>
                    <th>Environment</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {ingestKeys.length === 0 ? (
                    <tr>
                      <td colSpan={3} className="muted">
                        No ingest keys yet.
                      </td>
                    </tr>
                  ) : (
                    ingestKeys.map((k, i) => (
                      <tr key={k.id ?? i}>
                        <td>{k.label ?? '—'}</td>
                        <td className="muted">{k.environment ?? '—'}</td>
                        <td className="muted">{k.created_at ?? '—'}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            <p className="muted" style={{ margin: 0, fontSize: 13 }}>
              Drift, OpenAPI upload, and verdict maps live on{' '}
              <a href="/edgemap">EDGEMAP</a>.
            </p>
          </div>
        </div>
      )}

      {!settings && !error && (
        <div className="panel">
          <div className="skeleton" style={{ width: '40%', height: 18 }} />
        </div>
      )}

      {debugRaw ? (
        <PhaseConsole
          title="Settings raw"
          subtitle="Optional debug dump (?debug=1). Structured tabs above are the operator surface."
          phase={2}
          badge="Built"
          endpoint="/platform/settings"
        />
      ) : null}
    </div>
  );
}

function SlaPanel(props: {
  sla:
    | {
        act_days?: number;
        attend_days?: number;
        actDays?: number;
        attendDays?: number;
        track_star_days?: number | null;
        track_days?: number | null;
        trackStarDays?: number | null;
        trackDays?: number | null;
      }
    | null
    | undefined;
  onSave: (policy: {
    actDays: number;
    attendDays: number;
    trackStarDays?: number | null;
    trackDays?: number | null;
  }) => Promise<void>;
  onReset: () => void;
}) {
  const optionalDays = (v: number | null | undefined) => (v == null || Number.isNaN(Number(v)) ? '' : String(Number(v)));
  const [actDays, setActDays] = useState(Number(props.sla?.act_days ?? props.sla?.actDays ?? 7));
  const [attendDays, setAttendDays] = useState(Number(props.sla?.attend_days ?? props.sla?.attendDays ?? 30));
  const [trackStarDays, setTrackStarDays] = useState(optionalDays(props.sla?.track_star_days ?? props.sla?.trackStarDays));
  const [trackDays, setTrackDays] = useState(optionalDays(props.sla?.track_days ?? props.sla?.trackDays));
  const [sweepNote, setSweepNote] = useState('');
  const [sweepBusy, setSweepBusy] = useState(false);

  useEffect(() => {
    setActDays(Number(props.sla?.act_days ?? props.sla?.actDays ?? 7));
    setAttendDays(Number(props.sla?.attend_days ?? props.sla?.attendDays ?? 30));
    setTrackStarDays(optionalDays(props.sla?.track_star_days ?? props.sla?.trackStarDays));
    setTrackDays(optionalDays(props.sla?.track_days ?? props.sla?.trackDays));
  }, [props.sla]);

  return (
    <div className="panel stack-gap">
      <p className="muted" style={{ margin: 0 }}>
        Act / attend / Track* / Track clocks for ownership (WP-2.8). Leave Track fields blank to disable those buckets.
      </p>
      <div className="row" style={{ gap: 12, flexWrap: 'wrap' }}>
        <label className="stack-gap" style={{ gap: 6 }}>
          <span className="muted">Act days</span>
          <input
            className="input"
            type="number"
            min={1}
            value={actDays}
            onChange={(e) => setActDays(Number(e.target.value) || 1)}
            style={{ maxWidth: 120 }}
            data-testid="sla-act-days"
          />
        </label>
        <label className="stack-gap" style={{ gap: 6 }}>
          <span className="muted">Attend days</span>
          <input
            className="input"
            type="number"
            min={1}
            value={attendDays}
            onChange={(e) => setAttendDays(Number(e.target.value) || 1)}
            style={{ maxWidth: 120 }}
            data-testid="sla-attend-days"
          />
        </label>
        <label className="stack-gap" style={{ gap: 6 }}>
          <span className="muted">Track* days</span>
          <input
            className="input"
            type="number"
            min={1}
            placeholder="optional"
            value={trackStarDays}
            onChange={(e) => setTrackStarDays(e.target.value)}
            style={{ maxWidth: 120 }}
            data-testid="sla-track-star-days"
          />
        </label>
        <label className="stack-gap" style={{ gap: 6 }}>
          <span className="muted">Track days</span>
          <input
            className="input"
            type="number"
            min={1}
            placeholder="optional"
            value={trackDays}
            onChange={(e) => setTrackDays(e.target.value)}
            style={{ maxWidth: 120 }}
            data-testid="sla-track-days"
          />
        </label>
      </div>
      <div className="row" style={{ gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <button
          type="button"
          className="primary-btn btn-small"
          data-testid="sla-save"
          onClick={() =>
            props.onSave({
              actDays,
              attendDays,
              trackStarDays: trackStarDays.trim() === '' ? null : Math.max(1, Number(trackStarDays) || 1),
              trackDays: trackDays.trim() === '' ? null : Math.max(1, Number(trackDays) || 1),
            })
          }
        >
          Save SLA
        </button>
        <button type="button" className="ghost-btn btn-small" onClick={props.onReset}>
          Reset to 7 / 30 days
        </button>
        <button
          type="button"
          className="ghost-btn btn-small"
          disabled={sweepBusy}
          data-testid="sla-sweep"
          onClick={async () => {
            setSweepBusy(true);
            setSweepNote('');
            try {
              const r = await api<{ sweep?: { checked?: number; inserted?: number } }>(
                '/platform/sla/sweep',
                { method: 'POST' },
              );
              const s = r.sweep ?? {};
              setSweepNote(
                `Sweep done${s.checked != null ? ` · checked ${s.checked}` : ''}${
                  s.inserted != null ? ` · inserted ${s.inserted}` : ''
                }.`,
              );
            } catch (e) {
              setSweepNote(e instanceof Error ? e.message : 'Sweep failed');
            } finally {
              setSweepBusy(false);
            }
          }}
        >
          Run SLA sweep
        </button>
        <button
          type="button"
          className="ghost-btn btn-small"
          disabled={sweepBusy}
          data-testid="expire-acceptances"
          onClick={async () => {
            setSweepBusy(true);
            setSweepNote('');
            try {
              const r = await api<{ expired?: number; count?: number }>('/security/findings/expire-acceptances', {
                method: 'POST',
              });
              const n = r.expired ?? r.count ?? 0;
              setSweepNote(`Expire acceptances done · ${n} updated.`);
            } catch (e) {
              setSweepNote(e instanceof Error ? e.message : 'Expire acceptances failed');
            } finally {
              setSweepBusy(false);
            }
          }}
        >
          Expire acceptances
        </button>
        {sweepNote && (
          <span className="muted" data-testid="sla-sweep-note">
            {sweepNote}
          </span>
        )}
      </div>
    </div>
  );
}

