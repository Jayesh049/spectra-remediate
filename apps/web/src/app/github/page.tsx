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
type Connection = { configured: boolean; connected: boolean; login: string | null };
type ProjectOption = { id: string; name: string };
type CreatedRepo = { fullName: string; htmlUrl: string; files: number; installUrl: string | null };

const PENDING_CLAIM = 'aisec_github_pending_claim';
const ORG_LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;

/** Short why-lines for the App permission table (Choice 1.A polish). */
const GITHUB_PERMISSION_WHY: Record<string, string> = {
  contents: 'Read source to download and scan; write only when opening a fix pull request.',
  metadata: 'List installations and repositories you granted.',
  pull_requests: 'Open and update remediation pull requests.',
  checks: 'Post scan results as check runs when webhooks reach this server.',
  statuses: 'Mark commit status for scanned heads.',
  security_events: 'Read code-scanning alerts when correlating findings.',
  members: 'Resolve org members for ownership hints when CODEOWNERS is incomplete.',
  administration: 'Not requested — create-app flow uses the least privilege manifest.',
};

/** The login out of what was typed: `acme-corp`, `@acme-corp` or `https://github.com/acme-corp` all give `acme-corp`. */
function orgLogin(raw: string): string {
  return raw
    .trim()
    .replace(/^https?:\/\/(www\.)?github\.com\/(orgs\/)?/i, '')
    .replace(/^@/, '')
    .split(/[/?#]/)[0];
}

function orgLoginProblem(raw: string): string | null {
  const login = orgLogin(raw);
  if (!login) return null;
  if (/\s/.test(login)) return `"${raw.trim()}" has a space. An organisation login has none: it is the part after github.com/ (e.g. acme-corp). Leave this blank to use your own account.`;
  if (!ORG_LOGIN.test(login)) return `"${login}" is not an organisation login: use letters, digits and hyphens only, up to 39 characters, as in github.com/acme-corp.`;
  return null;
}

export default function GithubPage() {
  const router = useRouter();
  const [info, setInfo] = useState<Onboarding | null>(null);
  const [installations, setInstallations] = useState<Installation[]>([]);
  const [repos, setRepos] = useState<Record<string, Repo[] | 'loading'>>({});
  const [appName, setAppName] = useState('');
  const [organization, setOrganization] = useState('');
  const orgProblem = orgLoginProblem(organization);
  const [installationId, setInstallationId] = useState('');
  const [accountLogin, setAccountLogin] = useState('');
  const [repoFullName, setRepoFullName] = useState('');
  const [stagingUrl, setStagingUrl] = useState('');
  const [busy, setBusy] = useState('');
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');
  const [connection, setConnection] = useState<Connection | null>(null);
  const [projects, setProjects] = useState<ProjectOption[]>([]);
  const [newProjectId, setNewProjectId] = useState('');
  const [newRepoName, setNewRepoName] = useState('');
  const [created, setCreated] = useState<CreatedRepo | null>(null);
  const claimed = useRef(false);

  const refresh = useCallback(async () => {
    const [onboarding, list, account, projectList] = await Promise.all([
      api<Onboarding>('/github/onboarding'),
      api<{ installations: Installation[] }>('/github/installations'),
      api<Connection>('/github/connection'),
      api<{ projects: ProjectOption[] }>('/projects'),
    ]);
    setInfo(onboarding);
    setInstallations(list.installations);
    setConnection(account);
    setProjects(projectList.projects);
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
    if (params.get('github') === 'connected') setMsg('GitHub account connected. Create a repository from a project below.');
    if (params.get('github_error')) setError(`GitHub sign-in did not complete: ${params.get('github_error')}`);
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
        body: JSON.stringify({ name: appName.trim() || undefined, organization: orgLogin(organization) || undefined }),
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

  async function connectGithub() {
    setError('');
    setBusy('connect');
    try {
      const r = await api<{ url: string }>('/github/connection/start', { method: 'POST', body: JSON.stringify({}) });
      window.location.href = r.url;
    } catch (e: any) {
      setError(e.message);
      setBusy('');
    }
  }

  async function disconnectGithub() {
    setError('');
    setCreated(null);
    try {
      await api('/github/connection/disconnect', { method: 'POST', body: JSON.stringify({}) });
      setMsg('GitHub account disconnected.');
      await refresh();
    } catch (e: any) {
      setError(e.message);
    }
  }

  async function createRepo(e: FormEvent) {
    e.preventDefault();
    setError('');
    setMsg('');
    setCreated(null);
    setBusy('repo');
    try {
      const r = await api<{ repo: { fullName: string; htmlUrl: string; files: number }; installUrl: string | null }>('/github/user/repos', {
        method: 'POST',
        body: JSON.stringify({ name: newRepoName.trim(), projectId: newProjectId }),
      });
      setCreated({ ...r.repo, installUrl: r.installUrl });
      setMsg(`Created ${r.repo.fullName} as a private repository with ${r.repo.files} files.`);
      setNewRepoName('');
    } catch (err: any) {
      setError(err.message || 'Could not create the repository');
    } finally {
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
    <div className="page-shell stack-gap">
      <div>
        <h1 className="h1">GitHub Onboarding</h1>
        <p className="muted">Least privilege: contents (fix branches only), pull requests and metadata. No admin, never merges, never pushes to the default branch.</p>
      </div>
      {error && <div className="error" data-testid="github-error">{error}</div>}
      {msg && <div className="muted" data-testid="github-msg">{msg}</div>}

      {connection && (
        <div className="panel stack-gap" data-testid="github-user">
          <div className="metric-label">Your GitHub account</div>
          {!connection.configured && (
            <p className="muted">
              GitHub sign-in is not set up on this server yet. Whoever runs SPECTRA needs to add GITHUB_OAUTH_CLIENT_ID and GITHUB_OAUTH_CLIENT_SECRET.
            </p>
          )}
          {connection.configured && !connection.connected && (
            <>
              <p className="muted">
                Sign in with GitHub so SPECTRA can create a private repository on your account and fill it with a project. SPECTRA only uses this to create
                repositories; it does not merge or push to repositories you did not create here.
              </p>
              <button className="btn" type="button" onClick={() => void connectGithub()} disabled={Boolean(busy)} data-testid="github-connect">
                {busy === 'connect' ? 'Opening GitHub...' : 'Connect GitHub'}
              </button>
            </>
          )}
          {connection.connected && (
            <>
              <div>
                Signed in as <strong data-testid="github-login">{connection.login}</strong>{' '}
                <button className="btn btn-small" type="button" onClick={() => void disconnectGithub()} disabled={Boolean(busy)}>
                  Disconnect
                </button>
              </div>
              <form className="stack-gap" onSubmit={createRepo} data-testid="github-create-repo">
                <label className="stack-gap">
                  <span className="muted">Project to put in the new repository (upload its ZIP first if it is not listed)</span>
                  <select className="input" value={newProjectId} onChange={(e) => setNewProjectId(e.target.value)} required>
                    <option value="">Choose a project</option>
                    {projects.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </select>
                </label>
                <input
                  className="input"
                  value={newRepoName}
                  onChange={(e) => setNewRepoName(e.target.value)}
                  placeholder="New repository name, e.g. shop-security"
                  maxLength={100}
                  required
                  data-testid="github-new-repo-name"
                />
                <div className="muted">
                  The repository is private, created on {connection.login}&apos;s account, and gets the project&apos;s files as its first commit.
                </div>
                <button className="btn" type="submit" disabled={Boolean(busy) || !newProjectId || !newRepoName.trim()} data-testid="github-create-repo-button">
                  {busy === 'repo' ? 'Creating repository...' : 'Create repository from project'}
                </button>
              </form>
              {created && (
                <div className="notice" data-testid="github-created">
                  Created{' '}
                  <a href={created.htmlUrl} target="_blank" rel="noreferrer">
                    {created.fullName}
                  </a>
                  . Next: {created.installUrl ? <a href={created.installUrl}>install the GitHub App on it</a> : 'install the GitHub App on it (the install link appears once the App exists)'}
                  , then pick the repository in step 3 below to download and scan it.
                </div>
              )}
            </>
          )}
        </div>
      )}

      {info && !info.configured && info.canCreateApp && (
        <div className="panel stack-gap" data-testid="github-create-app">
          <div className="metric-label">1. Create the GitHub App</div>
          <p className="muted">
            One click creates a private GitHub App for this server with exactly the permissions below. GitHub shows you what it asks for before you confirm, and
            its keys come back to this server only, stored sealed. Nothing to copy.
          </p>
          <div className="notice" data-testid="github-create-app-sample">
            <strong>What to enter</strong>
            <div>
              App name: anything up to 34 characters, for example <code>SPECTRA Remediate Jayesh</code>. It must not already exist on GitHub.
            </div>
            <div>
              Organisation: <strong>leave it empty.</strong> The App is then created on your own GitHub account and nobody else needs access. Only fill it in
              if you own a real GitHub organisation, using the name from its address (github.com/<em>name</em>). Do not copy any example text into it.
            </div>
          </div>
          <label className="stack-gap">
            <span className="muted">App name (optional)</span>
            <input
              className="input"
              value={appName}
              onChange={(e) => setAppName(e.target.value)}
              placeholder="e.g. SPECTRA Remediate Jayesh"
              maxLength={34}
              data-testid="github-app-name"
            />
          </label>
          <label className="stack-gap">
            <span className="muted">GitHub organisation login (optional, blank = your own account)</span>
            <input
              className="input"
              value={organization}
              onChange={(e) => setOrganization(e.target.value)}
              onBlur={() => setOrganization((v) => orgLogin(v))}
              placeholder="leave empty to use your own account"
              maxLength={100}
              aria-invalid={Boolean(orgProblem)}
              data-testid="github-app-org"
            />
            {orgProblem && (
              <span className="error" role="alert" data-testid="github-app-org-error">
                {orgProblem}
              </span>
            )}
          </label>
          <button className="btn" type="button" onClick={() => void createApp()} disabled={busy === 'create' || Boolean(orgProblem)} data-testid="github-create-app-button">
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
          {info.requiredPermissions && typeof info.requiredPermissions === 'object' ? (
            <div className="table-wrap" data-testid="github-permissions">
              <table className="table">
                <thead>
                  <tr>
                    <th>Permission</th>
                    <th>Level</th>
                    <th>Why</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(info.requiredPermissions as Record<string, unknown>).map(([k, v]) => {
                    const why = GITHUB_PERMISSION_WHY[k] ?? 'Required by the GitHub App manifest for this server.';
                    const level = String(v);
                    return (
                      <tr key={k}>
                        <td>
                          <code>{k}</code>
                        </td>
                        <td>
                          <span className="pill" data-testid={`github-perm-${k}`}>
                            {level}
                          </span>
                        </td>
                        <td className="muted">{why}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : null}
          <div className="muted">Events: {info.events?.join(', ')}</div>
          <div className="muted">Denied: {info.deniedPermissions?.join(', ') || 'none'}</div>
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
