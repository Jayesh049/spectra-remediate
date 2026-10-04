'use client';

import { FormEvent, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';

export default function GithubPage() {
  const router = useRouter();
  const [info, setInfo] = useState<any>(null);
  const [installationId, setInstallationId] = useState('');
  const [accountLogin, setAccountLogin] = useState('');
  const [repoFullName, setRepoFullName] = useState('');
  const [stagingUrl, setStagingUrl] = useState('');
  const [msg, setMsg] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    api('/github/onboarding')
      .then(setInfo)
      .catch((e) => setError(e.message));
  }, [router]);

  async function connectRepo(e: FormEvent) {
    e.preventDefault();
    setError('');
    setMsg('');
    if (!installationId.trim() || !repoFullName.trim()) {
      setError('Installation ID and org/repo are required');
      return;
    }
    try {
      await api('/github/installations', {
        method: 'POST',
        body: JSON.stringify({
          installationId: installationId.trim(),
          accountLogin: accountLogin.trim() || undefined,
        }),
      });
      const r = await api('/github/repos', {
        method: 'POST',
        body: JSON.stringify({
          repoFullName: repoFullName.trim(),
          installationId: installationId.trim(),
          stagingUrl: stagingUrl.trim() || undefined,
          name: repoFullName.trim(),
        }),
      });
      setMsg(`Connected ${r.project.name}.`);
    } catch (err: any) {
      setError(err.message || 'Failed to connect repository');
    }
  }

  return (
    <div className="stack-gap">
      <div>
        <h1 className="h1">GitHub Onboarding</h1>
        <p className="muted">Least privilege — contents:read, pull_requests:write — no admin</p>
      </div>
      {error && <div className="error">{error}</div>}
      {info && (
        <div className="panel stack-gap">
          <div>
            App configured: <strong>{String(info.configured)}</strong>
          </div>
          {info.slug && <div className="muted">Slug: {info.slug}</div>}
          <pre className="pre">{JSON.stringify(info.requiredPermissions, null, 2)}</pre>
          <div className="muted">Denied: {info.deniedPermissions?.join(', ')}</div>
          {info.installUrl && (
            <a className="btn" href={info.installUrl} target="_blank" rel="noreferrer">
              Install GitHub App
            </a>
          )}
        </div>
      )}
      <form className="panel stack-gap" onSubmit={connectRepo}>
        <div className="metric-label">Connect installation</div>
        <input
          className="input"
          value={installationId}
          onChange={(e) => setInstallationId(e.target.value)}
          placeholder="Installation ID"
          required
        />
        <input
          className="input"
          value={accountLogin}
          onChange={(e) => setAccountLogin(e.target.value)}
          placeholder="GitHub org or user"
        />
        <input
          className="input"
          value={repoFullName}
          onChange={(e) => setRepoFullName(e.target.value)}
          placeholder="org/repo"
          required
        />
        <input
          className="input"
          value={stagingUrl}
          onChange={(e) => setStagingUrl(e.target.value)}
          placeholder="Staging URL (optional)"
        />
        <button className="btn" type="submit">
          Record install + connect repo
        </button>
        {msg && <div className="muted">{msg}</div>}
      </form>
    </div>
  );
}
