'use client';

/**
 * The live dashboard (Phase 13). Counters from GET /live/summary, the engine's activity from the
 * server-sent stream at GET /live/stream, and the findings of the moment. Every finding is a link
 * to its page. The stream reconnects on its own; the counters refresh when something happens and
 * on a slow timer besides, so a page left open stays true.
 *
 * Observation only happens against hosts the operator allow-listed (SPECTRA_AUTHORIZED_HOSTS); the
 * form below asks the API to start a proxy and shows the refusal when the host is not on the list.
 */

import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { API_URL, api, getToken } from '@/lib/api';
import { SEVERITIES, shortWhen, when, type Finding, type Project } from '@/lib/security';
import { LIFECYCLE_LABEL, lifecyclePill } from '@/lib/intelligence';

interface LiveSummary {
  requestsAnalyzed: number;
  /** Requests that were the tester's own API client sends (counted in requestsAnalyzed, never raising risk). */
  testRequests?: number;
  endpoints: number;
  parameters: number;
  anonymousEndpoints: number;
  potential: number;
  verified: number;
  manualVerificationRequired: number;
  fixed: number;
  resolved: number;
  reopened: number;
  falsePositive: number;
  acceptedRisk: number;
  bySeverity: Record<string, number>;
  lifecycle: Record<string, number>;
  liveSubscribers: number;
  proxies: number;
}

interface LiveEvent {
  id: string;
  type: string;
  at: string;
  projectId?: string;
  summary: string;
  data?: Record<string, unknown>;
  requestId?: string;
  endpointId?: string;
  findingId?: string;
  analyzer?: string;
}

interface RunningProxy {
  id: string;
  projectId: string;
  upstream: string;
  listen: { host: string; port: number };
  startedAt: string;
  stats: Record<string, number>;
}

/** The engine's stages, in the words the mandate uses for them. */
const EVENT_LABEL: Record<string, string> = {
  request_observed: 'Request observed',
  traffic: 'Request observed',
  endpoint_identified: 'Endpoint identified',
  endpoint_new: 'Endpoint identified',
  analyzer_selected: 'Analyzer selected',
  evidence_collected: 'Evidence collected',
  finding_generated: 'Finding generated',
  verification_started: 'Verification started',
  verification_finished: 'Verification finished',
  risk_assessed: 'Risk assessed',
  remediation_generated: 'Remediation generated',
  revalidation_finished: 'Re-check finished',
  finding_state_changed: 'Finding state changed',
  proxy: 'Observer',
  hello: 'Connected',
};

const EVENT_TYPES = Object.keys(EVENT_LABEL).filter((t) => t !== 'hello');
const FEED_LIMIT = 200;
const REFRESH_MS = 10_000;

function LiveInner() {
  const router = useRouter();
  const search = useSearchParams();
  const projectId = search.get('projectId') || '';

  const [projects, setProjects] = useState<Project[]>([]);
  const [summary, setSummary] = useState<LiveSummary | null>(null);
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [proxies, setProxies] = useState<RunningProxy[]>([]);
  const [authorizedHosts, setAuthorizedHosts] = useState<string[]>([]);
  const [connection, setConnection] = useState<'connecting' | 'live' | 'reconnecting'>('connecting');
  const [error, setError] = useState('');
  const [upstream, setUpstream] = useState('');
  const [proxyNotice, setProxyNotice] = useState('');
  const [starting, setStarting] = useState(false);
  const [paused, setPaused] = useState(false);
  const pausedRef = useRef(false);
  pausedRef.current = paused;

  const setProject = (id: string) => {
    const params = new URLSearchParams(search.toString());
    if (id) params.set('projectId', id);
    else params.delete('projectId');
    router.replace(`/live${params.toString() ? `?${params}` : ''}`);
  };

  const query = projectId ? `?projectId=${encodeURIComponent(projectId)}` : '';

  const loadSummary = useCallback(() => {
    api<LiveSummary>(`/live/summary${query}`)
      .then((s) => {
        setSummary(s);
        setError('');
      })
      .catch((e) => setError(e instanceof Error ? e.message : 'Could not load the summary.'));
  }, [query]);

  const loadFindings = useCallback(() => {
    const params = new URLSearchParams({ status: 'open,confirmed,fixed', limit: '25' });
    if (projectId) params.set('projectId', projectId);
    api<{ findings: Finding[] }>(`/security/findings?${params}`)
      .then((r) => setFindings(r.findings))
      .catch(() => undefined);
  }, [projectId]);

  const loadProxies = useCallback(() => {
    api<{ proxies: RunningProxy[]; authorizedHosts: string[] }>('/traffic/proxy')
      .then((r) => {
        setProxies(r.proxies);
        setAuthorizedHosts(r.authorizedHosts);
      })
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    api<{ projects: Project[] }>('/projects')
      .then((r) => setProjects(r.projects))
      .catch(() => setProjects([]));
  }, [router]);

  useEffect(() => {
    if (!getToken()) return;
    loadSummary();
    loadFindings();
    loadProxies();
    const timer = setInterval(() => {
      loadSummary();
      loadFindings();
    }, REFRESH_MS);
    return () => clearInterval(timer);
  }, [loadSummary, loadFindings, loadProxies]);

  // The stream. EventSource cannot send a header, so the token travels as a query parameter to
  // the same authenticate hook. Named events need a listener each; the browser retries by itself.
  // GET /live/events backfills the ring while the socket is connecting.
  useEffect(() => {
    const token = getToken();
    if (!token) return;
    const params = new URLSearchParams({ token, replay: '50' });
    if (projectId) params.set('projectId', projectId);
    setEvents([]);
    setConnection('connecting');
    let cancelled = false;
    api<{ events: LiveEvent[] }>('/live/events?limit=50')
      .then((r) => {
        if (cancelled) return;
        const incoming = (r.events ?? []).filter((e) => e.type && e.type !== 'hello');
        if (incoming.length) setEvents(incoming.slice(0, FEED_LIMIT));
      })
      .catch(() => undefined);
    const source = new EventSource(`${API_URL}/live/stream?${params}`);
    let refresh: ReturnType<typeof setTimeout> | null = null;
    const onEvent = (raw: MessageEvent<string>) => {
      let event: LiveEvent;
      try {
        event = JSON.parse(raw.data) as LiveEvent;
      } catch {
        return;
      }
      if (event.type === 'hello') {
        setConnection('live');
        return;
      }
      if (pausedRef.current) return;
      setEvents((current) => {
        if (current.some((e) => e.id === event.id)) return current;
        const next = [event, ...current];
        return next.length > FEED_LIMIT ? next.slice(0, FEED_LIMIT) : next;
      });
      // A burst of events refreshes the counters once, a moment later.
      if (!refresh) {
        refresh = setTimeout(() => {
          refresh = null;
          loadSummary();
          if (event.findingId || event.type === 'finding_generated' || event.type === 'finding_state_changed') loadFindings();
        }, 400);
      }
    };
    for (const type of ['hello', ...EVENT_TYPES]) source.addEventListener(type, onEvent as EventListener);
    source.onopen = () => setConnection('live');
    source.onerror = () => setConnection('reconnecting');
    return () => {
      cancelled = true;
      if (refresh) clearTimeout(refresh);
      source.close();
    };
  }, [projectId, loadSummary, loadFindings]);

  async function startProxy() {
    if (!projectId || !upstream.trim()) return;
    setStarting(true);
    setProxyNotice('');
    try {
      const started = await api<RunningProxy>('/traffic/proxy', { method: 'POST', body: JSON.stringify({ projectId, upstream: upstream.trim() }) });
      setProxyNotice(`Observing ${started.upstream} on ${started.listen.host}:${started.listen.port}. Point a browser or client at that address.`);
      setUpstream('');
      loadProxies();
    } catch (e) {
      setProxyNotice(e instanceof Error ? e.message : 'The proxy did not start.');
    } finally {
      setStarting(false);
    }
  }

  async function stopProxy(id: string) {
    try {
      await api(`/traffic/proxy/${encodeURIComponent(id)}`, { method: 'DELETE' });
      loadProxies();
    } catch (e) {
      setProxyNotice(e instanceof Error ? e.message : 'The proxy did not stop.');
    }
  }

  const projectName = projects.find((p) => p.id === projectId)?.name;
  const counters = useMemo(() => {
    const s = summary;
    const sev = (k: string) => s?.bySeverity?.[k] ?? 0;
    // Each counter opens the findings it counts, with the same states the summary sums.
    const findingsHref = (filters: Record<string, string>) => {
      const params = new URLSearchParams(filters);
      if (projectId) params.set('projectId', projectId);
      return `/security?${params}`;
    };
    const open = 'open,confirmed';
    return [
      { key: 'requests', label: 'Requests analyzed', value: s?.requestsAnalyzed ?? 0, note: `${s?.testRequests ?? 0} your own test send${(s?.testRequests ?? 0) === 1 ? '' : 's'} · ${s?.proxies ?? 0} observer${(s?.proxies ?? 0) === 1 ? '' : 's'} running`, href: projectId ? `/surface?projectId=${encodeURIComponent(projectId)}` : '/surface' },
      { key: 'endpoints', label: 'Endpoints discovered', value: s?.endpoints ?? 0, note: `${s?.anonymousEndpoints ?? 0} anonymous`, href: projectId ? `/surface?projectId=${encodeURIComponent(projectId)}` : '/surface' },
      { key: 'parameters', label: 'Parameters discovered', value: s?.parameters ?? 0, note: 'names and kinds, never values', href: projectId ? `/surface?projectId=${encodeURIComponent(projectId)}` : '/surface' },
      { key: 'potential', label: 'Potential findings', value: s?.potential ?? 0, note: 'observed, analyzed or with evidence', href: findingsHref({ lifecycle: 'observed,potential,analyzed,evidence_collected' }) },
      { key: 'verified', label: 'Verified findings', value: s?.verified ?? 0, note: `${s?.manualVerificationRequired ?? 0} need a person`, href: findingsHref({ lifecycle: 'safely_confirmed,verified,risk_assessed,remediation_generated' }) },
      { key: 'critical', label: 'Critical', value: sev('critical'), sev: 'critical', href: findingsHref({ severity: 'critical', status: open }) },
      { key: 'high', label: 'High', value: sev('high'), sev: 'high', href: findingsHref({ severity: 'high', status: open }) },
      { key: 'medium', label: 'Medium', value: sev('medium'), sev: 'medium', href: findingsHref({ severity: 'medium', status: open }) },
      { key: 'low', label: 'Low', value: sev('low'), sev: 'low', href: findingsHref({ severity: 'low', status: open }) },
      { key: 'info', label: 'Info', value: sev('info'), sev: 'info', href: findingsHref({ severity: 'info', status: open }) },
      { key: 'fixed', label: 'Fixed', value: (s?.fixed ?? 0) + (s?.resolved ?? 0), note: `${s?.resolved ?? 0} resolved, ${s?.fixed ?? 0} awaiting re-check`, href: findingsHref({ lifecycle: 'fixed,rechecked,resolved' }) },
      { key: 'reopened', label: 'Reopened', value: s?.reopened ?? 0, note: 'came back after a fix', href: findingsHref({ lifecycle: 'reopened' }) },
    ];
  }, [summary, projectId]);

  return (
    <div className="page-shell stack-gap">
      <header className="page-head">
        <div>
          <div className="kicker">Overview · real time</div>
          <h1 className="h1">Live security</h1>
          <p className="muted" style={{ margin: 0 }}>
            What the engine sees, decides and proves{projectName ? ` in ${projectName}` : ' across your projects'}, as it happens.{' '}
            <span className={`live-dot live-${connection}`} aria-hidden="true" />
            <span data-testid="live-connection">{connection === 'live' ? 'live' : connection}</span>
          </p>
        </div>
        <div className="filter-field" style={{ flexWrap: 'wrap' }}>
          <label className="filter-field">
            <span>Project</span>
            <select value={projectId} onChange={(e) => setProject(e.target.value)} data-testid="live-project">
              <option value="">All projects</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </label>
          <button type="button" className="btn btn-small" onClick={() => setPaused((p) => !p)} aria-pressed={paused}>
            {paused ? 'Resume feed' : 'Pause feed'}
          </button>
        </div>
      </header>

      {error && <div className="error">{error}</div>}

      <div className="grid grid-4 counters" data-testid="live-counters">
        {counters.map((c) => (
          <Link className="panel counter counter-link" key={c.key} data-counter={c.key} href={c.href} title={`Open: ${c.label.toLowerCase()}`}>
            <div className="metric-label">
              {c.sev ? <span className={`sev sev-${c.sev}`}>{c.label}</span> : c.label}
            </div>
            <div className="metric-value" data-testid={`counter-${c.key}`}>
              {summary ? c.value : <span className="skeleton" style={{ width: 40, height: 28, display: 'inline-block' }} />}
            </div>
            {c.note && <div className="metric-note">{c.note}</div>}
          </Link>
        ))}
      </div>

      <div className="grid grid-2">
        <section className="panel panel-tight" aria-labelledby="feed-title">
          <div className="panel-head" style={{ padding: 'var(--space-3) var(--space-4)' }}>
            <div className="metric-label" id="feed-title">
              Live analysis activity
            </div>
            <span className="muted">
              {events.length} event{events.length === 1 ? '' : 's'}
              {paused ? ' · paused' : ''}
            </span>
          </div>
          <ol className="feed" data-testid="live-feed">
            {events.map((e) => (
              <li className={`feed-item feed-${e.type}`} key={e.id}>
                <span className="feed-time muted" title={when(e.at)}>
                  {shortWhen(e.at)}
                </span>
                <span className="feed-type">{EVENT_LABEL[e.type] ?? e.type}</span>
                <span className="feed-summary">
                  {e.findingId ? (
                    <Link href={`/security/findings/${encodeURIComponent(e.findingId)}`} data-testid="feed-finding-link">
                      {e.summary}
                    </Link>
                  ) : (
                    e.summary
                  )}
                  {e.analyzer && <span className="muted mono"> · {e.analyzer}</span>}
                </span>
              </li>
            ))}
          </ol>
          {!events.length && (
            <div className="empty">
              <strong>Nothing yet</strong>
              <span>
                {connection === 'live'
                  ? 'The feed is connected. Send traffic through an observer, or scan a project, and the stages appear here: request observed, endpoint identified, analyzer selected, evidence collected, finding generated.'
                  : 'Connecting to the feed…'}
              </span>
            </div>
          )}
        </section>

        <div className="stack-gap">
          <section className="panel panel-tight" aria-labelledby="findings-title">
            <div className="panel-head" style={{ padding: 'var(--space-3) var(--space-4)' }}>
              <div className="metric-label" id="findings-title">
                Findings
              </div>
              <Link href={`/security${query}`} className="mono">
                all
              </Link>
            </div>
            <div className="table-wrap">
              <table className="table" data-testid="live-findings">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>State</th>
                    <th>Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <span className={`sev sev-${f.severity}`}>{f.severity}</span>
                      </td>
                      <td>
                        <Link href={`/security/findings/${encodeURIComponent(f.id)}`} className="row-title" data-testid="live-finding-link">
                          {f.title}
                        </Link>
                        <div className="muted mono" style={{ fontSize: 12 }}>
                          {f.occurrence?.path ?? f.ruleId}
                          {f.occurrence?.startLine ? `:${f.occurrence.startLine}` : ''}
                        </div>
                      </td>
                      <td>
                        <span className={lifecyclePill(f.lifecycleState)}>{f.lifecycleState ? LIFECYCLE_LABEL[f.lifecycleState] ?? f.lifecycleState : f.status}</span>
                      </td>
                      <td className="muted" style={{ whiteSpace: 'nowrap' }} title={when(f.lastSeenAt)}>
                        {shortWhen(f.lastSeenAt)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {!findings.length && (
                <div className="empty">
                  <strong>No open finding</strong>
                  <span>Scan a project from the Security page, or let the observer watch one.</span>
                </div>
              )}
            </div>
          </section>

          <section className="panel stack-gap" aria-labelledby="observe-title">
            <div className="panel-head">
              <div className="metric-label" id="observe-title">
                Observers
              </div>
              <span className="muted">
                authorised hosts: {authorizedHosts.length ? authorizedHosts.join(', ') : 'none configured'}
              </span>
            </div>
            {proxies.length > 0 && (
              <ul className="proxy-list" data-testid="proxies">
                {proxies.map((p) => (
                  <li key={p.id}>
                    <span className="mono">
                      {p.listen.host}:{p.listen.port} → {p.upstream}
                    </span>
                    <span className="muted">
                      {' '}
                      · {p.stats?.requests ?? 0} requests{p.stats?.errors ? `, ${p.stats.errors} errors` : ''} · since {shortWhen(p.startedAt)}
                    </span>
                    <button type="button" className="btn btn-small" style={{ marginLeft: 8 }} onClick={() => stopProxy(p.id)}>
                      Stop
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <div className="filter-field" style={{ flexWrap: 'wrap' }}>
              <input
                type="url"
                className="input"
                style={{ flex: 1, minWidth: 240 }}
                placeholder="http://localhost:5001: a local, staging or lab application you are authorised to test"
                value={upstream}
                onChange={(e) => setUpstream(e.target.value)}
                disabled={!projectId}
                data-testid="proxy-upstream"
              />
              <button type="button" className="btn btn-primary btn-small" onClick={startProxy} disabled={!projectId || !upstream.trim() || starting} title={projectId ? 'Start an observing proxy in front of this application' : 'Choose a project first'}>
                {starting ? 'Starting…' : 'Observe'}
              </button>
            </div>
            <p className="muted" style={{ margin: 0, fontSize: 12 }}>
              Observation is passive and only for hosts on the allow-list. Headers, cookies, tokens and bodies are hashed or dropped before anything is stored.
            </p>
            {proxyNotice && (
              <p className="notice" role="status" style={{ margin: 0 }}>
                {proxyNotice}
              </p>
            )}
          </section>
        </div>
      </div>

      {summary && (
        <section className="panel" aria-labelledby="lifecycle-title">
          <div className="panel-head">
            <div className="metric-label" id="lifecycle-title">
              Finding lifecycle
            </div>
            <span className="muted">{SEVERITIES.map((s) => `${summary.bySeverity[s] ?? 0} ${s}`).join(' · ')}</span>
          </div>
          <div className="lifecycle-row" data-testid="lifecycle">
            {Object.entries(LIFECYCLE_LABEL).map(([state, label]) => (
              <span key={state} className={lifecyclePill(state as keyof typeof LIFECYCLE_LABEL)} title={label} data-state={state}>
                {label} <b className="mono">{summary.lifecycle?.[state] ?? 0}</b>
              </span>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

export default function LivePage() {
  return (
    <Suspense fallback={<div className="muted">Loading</div>}>
      <LiveInner />
    </Suspense>
  );
}
