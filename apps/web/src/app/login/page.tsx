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

function LoginForm() {
  const router = useRouter();
  const search = useSearchParams();
  const next = useMemo(() => safeNext(search.get('next')), [search]);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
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

  return (
    <form className="panel login-card stack-gap" onSubmit={onSubmit} aria-busy={loading}>
      {loading && (
        <div className="auth-loader" role="status" aria-live="polite">
          <div className="auth-loader-ring" aria-hidden="true" />
          <p className="auth-loader-title">Signing you in</p>
          <p className="auth-loader-sub">Waking the backend if it was asleep — this can take up to a minute.</p>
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
          disabled={loading}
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
          disabled={loading}
        />
      </label>
      {error && <div className="error">{error}</div>}
      <button className="btn" disabled={loading || !email || !password}>
        {loading ? 'Signing in…' : 'Enter console'}
      </button>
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
