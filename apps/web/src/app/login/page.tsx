'use client';

import { FormEvent, Suspense, useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { api, setToken } from '@/lib/api';

/** Only same-origin app paths are allowed after sign-in (from the marketing hero `next=`). */
function safeNext(raw: string | null): string {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.includes('://')) return '/';
  return raw;
}

function domainFromEmail(email: string): string {
  const at = email.trim().toLowerCase().indexOf('@');
  if (at < 0) return '';
  return email.trim().toLowerCase().slice(at + 1);
}

const SSO_PENDING_KEY = 'spectra_sso_pending';

function LoginForm() {
  const router = useRouter();
  const search = useSearchParams();
  const next = useMemo(() => safeNext(search.get('next')), [search]);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [ssoLoading, setSsoLoading] = useState(false);
  const marketing = process.env.NEXT_PUBLIC_MARKETING_URL || 'http://localhost:8080';
  const signupHref = `/signup?next=${encodeURIComponent(next)}`;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError('');
    try {
      const res = await api<{ token: string }>('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      });
      setToken(res.token);
      router.push(next);
    } catch (err: any) {
      setError(err.message || 'Login failed');
      setLoading(false);
    }
  }

  async function onSso() {
    const domain = domainFromEmail(email);
    if (!domain) {
      setError('Enter your work email so we know which SSO domain to use.');
      return;
    }
    setSsoLoading(true);
    setError('');
    try {
      const started = await api<{
        mock?: boolean;
        live?: boolean;
        stub?: boolean;
        authorizeUrl?: string;
        state?: string;
        nonce?: string;
        redirectUri?: string;
      }>(`/auth/sso/start?domain=${encodeURIComponent(domain)}`);

      if (started.mock) {
        const res = await api<{ token: string }>('/auth/sso/mock-complete', {
          method: 'POST',
          body: JSON.stringify({ email: email.trim().toLowerCase() }),
        });
        setToken(res.token);
        router.push(next);
        return;
      }

      if (started.authorizeUrl && started.state && started.nonce) {
        sessionStorage.setItem(
          SSO_PENDING_KEY,
          JSON.stringify({
            state: started.state,
            nonce: started.nonce,
            next,
            stub: !!started.stub,
          }),
        );
        window.location.assign(started.authorizeUrl);
        return;
      }

      setError('SSO start did not return an authorize URL.');
      setSsoLoading(false);
    } catch (err: any) {
      setError(err.message || 'SSO failed');
      setSsoLoading(false);
    }
  }

  const busy = loading || ssoLoading;

  return (
    <form className="panel login-card stack-gap" onSubmit={onSubmit} aria-busy={busy}>
      {busy && (
        <div className="auth-loader" role="status" aria-live="polite">
          <div className="auth-loader-ring" aria-hidden="true" />
          <p className="auth-loader-title">{ssoLoading ? 'Starting SSO' : 'Signing you in'}</p>
          <p className="auth-loader-sub">
            {ssoLoading
              ? 'Mock IdP completes in-console; live RP redirects to your identity provider.'
              : 'Waking the backend if it was asleep — this can take up to a minute.'}
          </p>
        </div>
      )}
      <div>
        <div className="h1">SPECTRA Remediate</div>
        <p className="muted">Sign in to your tenant command center</p>
      </div>
      <label className="stack-gap">
        <span className="muted">Email</span>
        <input
          className="input"
          type="email"
          autoComplete="username"
          placeholder="you@company.com"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          required
          disabled={busy}
          data-testid="login-email"
        />
      </label>
      <label className="stack-gap">
        <span className="muted">Password</span>
        <input
          className="input"
          type="password"
          autoComplete="current-password"
          placeholder="Password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
          disabled={busy}
          data-testid="login-password"
        />
      </label>
      {error && (
        <div className="error" data-testid="login-error">
          {error}
        </div>
      )}
      <button className="btn" type="submit" disabled={busy || !email || !password} data-testid="login-password-submit">
        {loading ? 'Signing in…' : 'Enter console'}
      </button>
      <div className="row" style={{ alignItems: 'center', gap: 8 }}>
        <div style={{ flex: 1, height: 1, background: 'var(--border, #ddd)' }} />
        <span className="muted" style={{ fontSize: 12 }}>
          or
        </span>
        <div style={{ flex: 1, height: 1, background: 'var(--border, #ddd)' }} />
      </div>
      <button
        type="button"
        className="ghost-btn"
        disabled={busy || !email.includes('@')}
        onClick={onSso}
        data-testid="login-sso-submit"
      >
        {ssoLoading ? 'Starting SSO…' : 'Sign in with SSO'}
      </button>
      <p className="muted" style={{ margin: 0, fontSize: 12 }}>
        Uses the domain after @ (must be verified on Enterprise). Mock IdP completes here; live RP opens your IdP.
      </p>
      <p className="muted auth-switch">
        New here? <Link href={signupHref}>Create an account</Link>
      </p>
      <p className="muted" style={{ margin: 0, fontSize: 13 }}>
        <a href={marketing}>← Back to the home page</a>
      </p>
      <p className="login-footer">
        © {new Date().getFullYear()} AI Security / SPECTRA Remediate. All rights reserved.
      </p>
    </form>
  );
}

export default function LoginPage() {
  return (
    <div className="login-wrap">
      <Suspense
        fallback={
          <div className="panel login-card auth-suspense">
            <div className="auth-loader-ring" aria-hidden="true" />
            <p className="muted">Loading…</p>
          </div>
        }
      >
        <LoginForm />
      </Suspense>
    </div>
  );
}
