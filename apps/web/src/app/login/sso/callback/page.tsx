'use client';

import { Suspense, useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { api, setToken } from '@/lib/api';

const SSO_PENDING_KEY = 'spectra_sso_pending';

function safeNext(raw: string | null | undefined): string {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.includes('://')) return '/';
  return raw;
}

function SsoCallbackInner() {
  const router = useRouter();
  const search = useSearchParams();
  const [error, setError] = useState('');
  const [status, setStatus] = useState('Finishing SSO…');

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const code = search.get('code') || undefined;
        const state = search.get('state') || undefined;
        const idToken = search.get('id_token') || undefined;
        const err = search.get('error');
        if (err) {
          throw new Error(search.get('error_description') || err);
        }

        let pending: { state?: string; nonce?: string; next?: string; stub?: boolean } = {};
        try {
          pending = JSON.parse(sessionStorage.getItem(SSO_PENDING_KEY) || '{}');
        } catch {
          pending = {};
        }

        if (pending.stub) {
          throw new Error(
            'Live RP stub mode cannot finish a real IdP redirect. Turn off SPECTRA_OIDC_LIVE_RP_STUB or use mock Sign in with SSO.',
          );
        }

        if (!code && !idToken) {
          throw new Error('Missing code or id_token from IdP callback.');
        }
        if (pending.state && state && pending.state !== state) {
          throw new Error('SSO state mismatch — start again from /login.');
        }

        const res = await api<{ token: string }>('/auth/sso/callback', {
          method: 'POST',
          body: JSON.stringify({
            code,
            idToken,
            state: state || pending.state,
            nonce: pending.nonce,
          }),
        });
        if (cancelled) return;
        sessionStorage.removeItem(SSO_PENDING_KEY);
        setToken(res.token);
        setStatus('Signed in — opening console…');
        router.replace(safeNext(pending.next));
      } catch (e) {
        if (cancelled) return;
        setError(e instanceof Error ? e.message : 'SSO callback failed');
        setStatus('');
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [router, search]);

  return (
    <div className="panel login-card stack-gap" data-testid="sso-callback-panel">
      <div className="h1">SSO callback</div>
      {status && !error && <p className="muted">{status}</p>}
      {error && (
        <>
          <div className="error" data-testid="sso-callback-error">
            {error}
          </div>
          <Link className="btn" href="/login">
            Back to login
          </Link>
        </>
      )}
    </div>
  );
}

export default function SsoCallbackPage() {
  return (
    <div className="login-wrap">
      <Suspense
        fallback={
          <div className="panel login-card auth-suspense">
            <div className="auth-loader-ring" aria-hidden="true" />
            <p className="muted">Loading callback…</p>
          </div>
        }
      >
        <SsoCallbackInner />
      </Suspense>
    </div>
  );
}
