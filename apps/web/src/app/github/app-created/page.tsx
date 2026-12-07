'use client';

import { useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getToken } from '@/lib/api';

type Created = { id: string; slug: string; name: string; htmlUrl: string; installUrl: string };

/** GitHub sends the browser here after the App is created, with a one-time code the API exchanges for the App's keys. */
export default function GithubAppCreatedPage() {
  const router = useRouter();
  const [created, setCreated] = useState<Created | null>(null);
  const [error, setError] = useState('');
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    if (!getToken()) {
      router.replace('/login');
      return;
    }
    const params = new URLSearchParams(window.location.search);
    const code = params.get('code');
    const state = params.get('state');
    window.history.replaceState(null, '', '/github/app-created');
    if (!code || !state) {
      setError('GitHub did not send back a code. Start again from the GitHub page.');
      return;
    }
    api<{ app: Created }>('/github/app/manifest/convert', { method: 'POST', body: JSON.stringify({ code, state }) })
      .then((r) => setCreated(r.app))
      .catch((e) => setError(e.message));
  }, [router]);

  return (
    <div className="page-shell stack-gap">
      <h1 className="h1">GitHub App</h1>
      {!created && !error && <div className="panel muted">Saving the App GitHub just created...</div>}
      {error && (
        <div className="panel stack-gap">
          <div className="error" data-testid="github-app-created-error">{error}</div>
          <a className="btn" href="/github">
            Back to GitHub onboarding
          </a>
        </div>
      )}
      {created && (
        <div className="panel stack-gap" data-testid="github-app-created">
          <div>
            Created{' '}
            <a href={created.htmlUrl} target="_blank" rel="noreferrer">
              <strong>{created.name || created.slug}</strong>
            </a>{' '}
            (App ID {created.id}). Its keys are stored sealed on this server.
          </div>
          <p className="muted">Next, install it on the repositories SPECTRA should scan. GitHub brings you back here to pick one.</p>
          <a className="btn" href={created.installUrl} data-testid="github-app-install">
            Install GitHub App
          </a>
        </div>
      )}
    </div>
  );
}
