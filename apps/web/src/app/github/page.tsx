'use client';

import { FormEvent, useCallback, useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';

type Onboarding = {
  configured: boolean;
  source: 'env' | 'database' | null;
  slug: string | null;
  appUrl: string | null;
  canCreateApp: boolean;
  verifiedInstall: boolean;
  webhookUrl: string;
  webhooksReachable: boolean;
  requiredPermissions: Record<string, string>;
  events: string[];
  deniedPermissions: string[];
  installUrl: string | null;
  note: string;
};
type Installation = { installationId: string; accountLogin: string | null; createdAt: string; suspended: boolean };
type Repo = { fullName: string; private: boolean; defaultBranch: string; htmlUrl: string; projectId: string | null };

const PENDING_CLAIM = 'aisec_github_pending_claim';

export default function GithubPage() {
  const router = useRouter();
  const [info, setInfo] = useState<Onboarding | null>(null);
  const [installations, setInstallations] = useState<Installation[]>([]);
  const [repos, setRepos] = useState<Record<string, Repo[] | 'loading'>>({});
  const [appName, setAppName] = useState('');
  const [organization, setOrganization] = useState('');
  const [installationId, setInstallationId] = useState('');
  const [accountLogin, setAccountLogin] = useState('');
  const [repoFullName, setRepoFullName] = useState('');
  const [stagingUrl, setStagingUrl] = useState('');
  const [busy, setBusy] = useState('');
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');
  const claimed = useRef(false);

  const refresh = useCallback(async () => {
    const [onboarding, list] = await Promise.all([
      api<Onboarding>('/github/onboarding'),
      api<{ installations: Installation[] }>('/github/installations'),
    ]);
    setInfo(onboarding);
    setInstallations(list.installations);
    return list.installations;
  }, []);

  const loadRepos = useCallback(async (id: string) => {
    setRepos((r) => ({ ...r, [id]: 'loading' }));
    try {
      const r = await api<{ repositories: Repo[] }>(`/github/installations/${encodeURIComponent(id)}/repositories`);
      setRepos((all) => ({ ...all, [id]: r.repositories }));
    } catch (e: any) {
      setRepos((all) => {
        const next = { ...all };
        delete next[id];
        return next;
      });
      setError(`Could not list the repositories of installation ${id}: ${e.message}`);
    }
  }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const code = params.get('code');
    const fromGithub = params.get('installation_id');
    if (!getToken()) {
      if (code && fromGithub) sessionStorage.setItem(PENDING_CLAIM, JSON.stringify({ code, installationId: fromGithub }));
      router.replace('/login');
      return;
    }
    const pending = (() => {
      if (code && fromGithub) return { code, installationId: fromGithub };
      try {
        return JSON.parse(sessionStorage.getItem(PENDING_CLAIM) || 'null') as { code: string; installationId: string } | null;
      } catch {
        return null;
      }
    })();
    sessionStorage.removeItem(PENDING_CLAIM);
    if (fromGithub && !code) setInstallationId(fromGithub);
    if (params.toString()) window.history.replaceState(null, '', '/github');

    (async () => {
      try {
        await refresh();
        if (pending && !claimed.current) {
          claimed.current = true;
          setBusy('claim');
          setMsg(`Checking that you installed the App (installation ${pending.installationId})...`);
          const r = await api<{ installation: { installationId: string; accountLogin: string | null } }>('/github/installations/claim', {
            method: 'POST',
            body: JSON.stringify(pending),
          });
          setMsg(`Installation ${r.installation.installationId}${r.installation.accountLogin ? ` on ${r.installation.accountLogin}` : ''} is connected. Pick a repository below.`);
          await refresh();
          await loadRepos(r.installation.installationId);
        }
      } catch (e: any) {
        setMsg('');
        setError(e.message);
      } finally {
        setBusy('');
      }
    })();
  }, [router, refresh, loadRepos]);

  async function createApp() {
    setError('');
    setBusy('create');
    try {
      const r = await api<{ postUrl: string; manifest: unknown }>('/github/app/manifest', {
        method: 'POST',
        body: JSON.stringify({ name: appName.trim() || undefined, organization: organization.trim() || undefined }),
      });
      const form = document.createElement('form');
      form.method = 'POST';
      form.action = r.postUrl;
      const field = document.createElement('input');
      field.type = 'hidden';
      field.name = 'manifest';
      field.value = JSON.stringify(r.manifest);
      form.appendChild(field);
      document.body.appendChild(form);
      form.submit();
    } catch (e: any) {
      setError(e.message);
      setBusy('');
    }
  }

  async function connectAndScan(input: { installationId: string; repoFullName: string; defaultBranch?: string; stagingUrl?: string; accountLogin?: string }, manual = false) {
    setError('');
    setMsg('');
    setBusy(input.repoFullName);
    try {
      if (manual) {
        await api('/github/installations', {
          method: 'POST',
          body: JSON.stringify({ installationId: input.installationId, accountLogin: input.accountLogin || undefined }),
        });
      }
      const r = await api('/github/repos', {
        method: 'POST',
        body: JSON.stringify({
          repoFullName: input.repoFullName,
          installationId: input.installationId,
          defaultBranch: input.defaultBranch,
          stagingUrl: input.stagingUrl || undefined,
          name: input.repoFullName,
        }),
      });
      setMsg(`Connected ${r.project.name}. Fetching the repository from GitHub...`);
      let sync: { commitSha: string; files: number };
      try {
        sync = await api(`/github/projects/${r.project.id}/sync`, { method: 'POST', body: JSON.stringify({}) });
      } catch (err: any) {
        setMsg(`Connected ${r.project.name}.`);
        setError(`The repository could not be fetched: ${err.message || 'unknown error'}`);
        return;
      }
      setMsg(`Connected ${r.project.name}. Fetched ${sync.files} files at ${sync.commitSha.slice(0, 7)}. Scanning...`);
      try {
        await api(`/security/projects/${r.project.id}/scan`, { method: 'POST', body: JSON.stringify({ commitSha: sync.commitSha, isDefaultBranch: true }) });
      } catch (err: any) {
        setError(`Fetched, but the scan failed: ${err.message || 'unknown error'}`);
        return;
      }
      setMsg(`Connected ${r.project.name}. Fetched ${sync.files} files at ${sync.commitSha.slice(0, 7)} and scanned them.`);
      router.push(`/security?projectId=${encodeURIComponent(r.project.id)}`);
    } catch (err: any) {
      setError(err.message || 'Failed to connect repository');
    } finally {
      setBusy('');
    }
  }

  function connectManually(e: FormEvent) {
    e.preventDefault();
    if (!installationId.trim() || !repoFullName.trim()) {
      setError('Installation ID and org/repo are required');
      return;
    }
    void connectAndScan(
      { installationId: installationId.trim(), repoFullName: repoFullName.trim(), stagingUrl: stagingUrl.trim(), accountLogin: accountLogin.trim() },
      true
    );
  }

  return (
    <div className="stack-gap">
      <div>
        <h1 className="h1">GitHub Onboarding</h1>
        <p className="muted">Least privilege: contents (fix branches only), pull requests and metadata. No admin, never merges, never pushes to the default branch.</p>
      </div>
      {error && <div className="error" data-testid="github-error">{error}</div>}
      {msg && <div className="muted" data-testid="github-msg">{msg}</div>}

      {info && !info.configured && info.canCreateApp && (
        <div className="panel stack-gap" data-testid="github-create-app">
          <div className="metric-label">1. Create the GitHub App</div>
          <p className="muted">
            One click creates a private GitHub App for this server with exactly the permissions below. GitHub shows you what it asks for before you confirm, and
            its keys come back to this server only, stored sealed. Nothing to copy.
          </p>
          <input className="input" value={appName} onChange={(e) => setAppName(e.target.value)} placeholder="App name (optional, must be unique on GitHub)" maxLength={34} />
          <input className="input" value={organization} onChange={(e) => setOrganization(e.target.value)} placeholder="Create it in this organisation (optional; blank = your account)" />
          <button className="btn" type="button" onClick={() => void createApp()} disabled={busy === 'create'} data-testid="github-create-app-button">
            {busy === 'create' ? 'Opening GitHub...' : 'Create GitHub App'}
          </button>
        </div>
      )}

      {info && (
        <div className="panel stack-gap">
          <div>
            App configured: <strong data-testid="github-configured">{String(info.configured)}</strong>
            {info.source && <span className="muted"> ({info.source === 'env' ? 'from environment variables' : 'created from this console'})</span>}
          </div>
          {info.slug && (
            <div className="muted">
              App:{' '}
              {info.appUrl ? (
                <a href={info.appUrl} target="_blank" rel="noreferrer">
                  {info.slug}
                </a>
              ) : (
                info.slug
              )}
            </div>
          )}
          <pre className="pre">{JSON.stringify(info.requiredPermissions, null, 2)}</pre>
          <div className="muted">Events: {info.events?.join(', ')}</div>
          <div className="muted">Denied: {info.deniedPermissions?.join(', ')}</div>
          <div className="muted">
            Webhook: {info.webhookUrl}
            {!info.webhooksReachable && ' (GitHub cannot reach a local address, so pushes are not scanned automatically here; pull request state is refreshed on request)'}
          </div>
          {info.installUrl && (
            <a className="btn" href={info.installUrl} data-testid="github-install-app">
              {installations.length ? 'Install on more repositories' : '2. Install GitHub App'}
            </a>
          )}
        </div>
      )}

      {installations.length > 0 && (
        <div className="panel stack-gap" data-testid="github-installations">
          <div className="metric-label">3. Pick a repository to download and scan</div>
          {installations.map((inst) => {
            const list = repos[inst.installationId];
            return (
              <div key={inst.installationId} className="stack-gap">
                <div>
                  Installation <strong>{inst.installationId}</strong>
                  {inst.accountLogin && <span className="muted"> on {inst.accountLogin}</span>}
                  {inst.suspended && <span className="muted"> (suspended)</span>}{' '}
                  {list === undefined && (
                    <button className="btn btn-small" type="button" onClick={() => void loadRepos(inst.installationId)}>
                      Show repositories
                    </button>
                  )}
                </div>
                {list === 'loading' && <div className="muted">Loading repositories...</div>}
                {Array.isArray(list) && list.length === 0 && <div className="muted">This installation was given no repositories. Use the Install button to add some.</div>}
                {Array.isArray(list) &&
                  list.map((repo) => (
                    <div key={repo.fullName} className="row" style={{ display: 'flex', gap: 12, alignItems: 'center' }} data-testid="github-repo">
                      <span>
                        {repo.fullName} <span className="muted">({repo.private ? 'private' : 'public'}, {repo.defaultBranch})</span>
                      </span>
                      <button
                        className="btn btn-small"
                        type="button"
                        disabled={Boolean(busy)}
                        onClick={() => void connectAndScan({ installationId: inst.installationId, repoFullName: repo.fullName, defaultBranch: repo.defaultBranch })}
                      >
                        {busy === repo.fullName ? 'Working...' : repo.projectId ? 'Download again and scan' : 'Connect and scan'}
                      </button>
                    </div>
                  ))}
              </div>
            );
          })}
        </div>
      )}

      <details className="panel">
        <summary className="metric-label">Enter an installation ID manually</summary>
        <form className="stack-gap" onSubmit={connectManually} style={{ marginTop: 12 }}>
          {info?.verifiedInstall && <div className="muted">This App checks who installed it, so use the Install button above instead.</div>}
          <input className="input" value={installationId} onChange={(e) => setInstallationId(e.target.value)} placeholder="Installation ID" required />
          <input className="input" value={accountLogin} onChange={(e) => setAccountLogin(e.target.value)} placeholder="GitHub org or user" />
          <input className="input" value={repoFullName} onChange={(e) => setRepoFullName(e.target.value)} placeholder="org/repo" required />
          <input className="input" value={stagingUrl} onChange={(e) => setStagingUrl(e.target.value)} placeholder="Staging URL (optional)" />
          <button className="btn" type="submit" disabled={Boolean(busy)}>
            Record install + connect repo
          </button>
        </form>
      </details>
    </div>
  );
}
