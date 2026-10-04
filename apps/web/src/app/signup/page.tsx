'use client';

import { FormEvent, Suspense, useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { api, setToken } from '@/lib/api';

function safeNext(raw: string | null): string {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.includes('://')) return '/remediate';
  return raw;
}

function slugPreview(org: string): string {
  return org
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

function SignupForm() {
  const router = useRouter();
  const search = useSearchParams();
  const next = useMemo(() => safeNext(search.get('next')), [search]);
  const [organization, setOrganization] = useState('');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const marketing = process.env.NEXT_PUBLIC_MARKETING_URL || 'http://localhost:8080';
  const loginHref = `/login?next=${encodeURIComponent(next)}`;
  const slug = slugPreview(organization);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError('');
    try {
      const res = await api<{ token: string }>('/auth/signup', {
        method: 'POST',
        body: JSON.stringify({ organization, name, email, password }),
      });
      setToken(res.token);
      router.push(next);
    } catch (err: any) {
      setError(err.message || 'Sign up failed');
      setLoading(false);
    }
  }

  const ready = organization.trim() && name.trim() && email.trim() && password.length >= 8 && slug.length >= 2;

  return (
    <form className="panel login-card stack-gap" onSubmit={onSubmit} aria-busy={loading}>
      {loading && (
        <div className="auth-loader" role="status" aria-live="polite">
          <div className="auth-loader-ring" aria-hidden="true" />
          <p className="auth-loader-title">Creating your workspace</p>
          <p className="auth-loader-sub">Setting up your tenant and signing you in…</p>
        </div>
      )}
      <div>
        <div className="h1">Create your account</div>
        <p className="muted">Sign up for SPECTRA Remediate — then open the console</p>
      </div>
      <label className="stack-gap">
        <span className="muted">Organization</span>
        <input
          className="input"
          type="text"
          autoComplete="organization"
          placeholder="Acme Security"
          value={organization}
          onChange={(e) => setOrganization(e.target.value)}
          required
          disabled={loading}
        />
        {slug ? <span className="auth-slug-hint">Workspace id: {slug}</span> : null}
      </label>
      <label className="stack-gap">
        <span className="muted">Your name</span>
        <input
          className="input"
          type="text"
          autoComplete="name"
          placeholder="Ada Lovelace"
          value={name}
          onChange={(e) => setName(e.target.value)}
          required
          disabled={loading}
        />
      </label>
      <label className="stack-gap">
        <span className="muted">Work email</span>
        <input
          className="input"
          type="email"
          autoComplete="email"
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
          autoComplete="new-password"
          placeholder="At least 8 characters"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          minLength={8}
          required
          disabled={loading}
        />
      </label>
      {error && <div className="error">{error}</div>}
      <button className="btn" disabled={loading || !ready}>
        {loading ? 'Creating account…' : 'Create account & enter'}
      </button>
      <p className="muted auth-switch">
        Already have an account? <Link href={loginHref}>Sign in</Link>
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

export default function SignupPage() {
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
        <SignupForm />
      </Suspense>
    </div>
  );
}
