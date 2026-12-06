'use client';

/**
 * The console frame: a rail on the left with the pages grouped by what a person is doing (seeing
 * the state of things, finding problems, fixing them, connecting code, answering for it), and the
 * page on the right. Below 1000px the rail folds into a bar across the top (console.css).
 */

import { Fragment, useEffect, useRef, useState, useTransition } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { api, getToken, setToken } from '@/lib/api';
import { forgetAllSecrets } from '@/lib/apiClientApi';
import { forgetAllPlaces } from '@/lib/resume';

const NAV: Array<{
  group: string;
  links: Array<{ href: string; label: string }>;
}> = [
  {
    group: 'Overview',
    links: [
      { href: '/', label: 'Posture' },
      { href: '/live', label: 'Live' },
      { href: '/api-client', label: 'API client' },
      { href: '/surface', label: 'Surface Map' },
    ],
  },
  {
    group: 'Detect',
    links: [
      { href: '/security', label: 'Security' },
      { href: '/findings', label: 'Findings' },
      { href: '/edgemap', label: 'EDGEMAP' },
      { href: '/alerts', label: 'Runtime alerts' },
    ],
  },
  {
    group: 'Correlate',
    links: [
      { href: '/incidents', label: 'Incidents' },
      { href: '/entities', label: 'Entities' },
    ],
  },
  {
    group: 'Fix',
    links: [
      { href: '/remediate', label: 'Remediate' },
      { href: '/agent', label: 'Agent' },
      { href: '/approvals', label: 'Approvals' },
      { href: '/response', label: 'Response' },
      { href: '/downloads', label: 'Downloads' },
    ],
  },
  {
    group: 'Connect',
    links: [
      { href: '/upload', label: 'Upload' },
      { href: '/github', label: 'GitHub' },
    ],
  },
  {
    group: 'Govern',
    links: [
      { href: '/audit', label: 'Audit' },
      { href: '/shield', label: 'Shield' },
      { href: '/enterprise', label: 'Enterprise' },
      { href: '/settings', label: 'Settings' },
    ],
  },
];

function RouteTransitionOverlay({ label }: { label?: string }) {
  return (
    <div className="route-overlay" data-testid="route-overlay" aria-busy="true" aria-live="polite">
      <div className="route-overlay-inner">
        <div className="route-overlay-spinner" aria-hidden="true" />
        <div className="route-overlay-copy">
          <strong>{label || 'Loading section'}</strong>
          <span className="muted">Preparing the console…</span>
        </div>
        <div className="route-overlay-bars" aria-hidden="true">
          <div className="skeleton" style={{ height: 18, width: '42%' }} />
          <div className="skeleton" style={{ height: 12, width: '68%', marginTop: 10 }} />
          <div className="route-overlay-tiles">
            <div className="skeleton" style={{ height: 56, borderRadius: 8 }} />
            <div className="skeleton" style={{ height: 56, borderRadius: 8 }} />
            <div className="skeleton" style={{ height: 56, borderRadius: 8 }} />
          </div>
          <div className="skeleton" style={{ height: 120, width: '100%', marginTop: 14, borderRadius: 8 }} />
        </div>
      </div>
    </div>
  );
}

export function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const year = new Date().getFullYear();
  const [tenant, setTenant] = useState('');
  const [routeBusy, setRouteBusy] = useState(false);
  const [pendingLabel, setPendingLabel] = useState<string | undefined>();
  const [pendingHref, setPendingHref] = useState<string | null>(null);
  const [isPending, startTransition] = useTransition();
  const clearTimer = useRef<number | null>(null);
  const shownAt = useRef(0);

  useEffect(() => {
    if (pathname === '/login' || pathname === '/signup' || !getToken() || tenant) return;
    api<{ tenant?: { name?: string } }>('/posture')
      .then((r) => setTenant(r.tenant?.name ?? ''))
      .catch(() => undefined);
  }, [pathname, tenant]);

  useEffect(() => {
    if (pathname === '/login' || pathname === '/signup') return;
    setRouteBusy(true);
    shownAt.current = Date.now();
    if (clearTimer.current) window.clearTimeout(clearTimer.current);
    // Hold the overlay briefly so fast navigations still feel intentional.
    clearTimer.current = window.setTimeout(() => {
      setRouteBusy(false);
      setPendingHref(null);
      setPendingLabel(undefined);
    }, 420);
    return () => {
      if (clearTimer.current) window.clearTimeout(clearTimer.current);
    };
  }, [pathname]);

  useEffect(() => {
    if (!pendingHref) return;
    const active = pendingHref === '/' ? pathname === '/' : pathname.startsWith(pendingHref);
    if (!active) return;
    const elapsed = Date.now() - shownAt.current;
    const wait = Math.max(0, 360 - elapsed);
    const t = window.setTimeout(() => {
      setRouteBusy(false);
      setPendingHref(null);
      setPendingLabel(undefined);
    }, wait);
    return () => window.clearTimeout(t);
  }, [pathname, pendingHref]);

  const navigating = routeBusy || isPending || Boolean(pendingHref);

  function go(href: string, label: string) {
    const already = href === '/' ? pathname === '/' : pathname.startsWith(href);
    if (already) return;
    setPendingHref(href);
    setPendingLabel(label);
    setRouteBusy(true);
    shownAt.current = Date.now();
    startTransition(() => {
      router.push(href);
    });
  }

  if (pathname === '/login' || pathname === '/signup') return <>{children}</>;

  return (
    <div className="shell">
      <div className={`route-progress${navigating ? ' route-progress-active' : ''}`} aria-hidden="true" />
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            S
          </span>
          <div>
            <div className="brand-name">SPECTRA Remediate</div>
            <div className="brand-sub">AI Security · Command</div>
          </div>
        </div>

        <nav className="nav" aria-label="Console">
          {NAV.map((section) => (
            <Fragment key={section.group}>
              <div className="nav-group">{section.group}</div>
              {section.links.map((link) => {
                const active = link.href === '/' ? pathname === '/' : pathname.startsWith(link.href);
                const pending = pendingHref === link.href;
                return (
                  <Link
                    key={link.href}
                    href={link.href}
                    className={[active ? 'nav-active' : '', pending ? 'nav-pending' : ''].filter(Boolean).join(' ')}
                    aria-current={active ? 'page' : undefined}
                    onClick={(e) => {
                      // Keep cmd/ctrl/middle-click as normal browser navigation.
                      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
                      e.preventDefault();
                      go(link.href, link.label);
                    }}
                  >
                    <span>{link.label}</span>
                  </Link>
                );
              })}
            </Fragment>
          ))}
        </nav>

        <div className="rail-foot">
          {tenant && (
            <div className="rail-tenant" title={tenant}>
              <span className="rail-dot" aria-hidden="true" />
              <b>{tenant}</b>
            </div>
          )}
          <button
            type="button"
            className="ghost-btn btn-small"
            onClick={() => {
              forgetAllPlaces();
              setToken(null);
              forgetAllSecrets();
              setTenant('');
              router.push('/login');
            }}
          >
            Sign out
          </button>
        </div>
      </header>

      <main className={`main${navigating ? ' main-navigating' : ' main-ready'}`}>
        {navigating ? <RouteTransitionOverlay label={pendingLabel} /> : null}
        <div className={navigating ? 'main-content-dim' : 'main-content-in'}>{children}</div>
      </main>

      <footer className="app-footer">
        <span>© {year} AI Security / SPECTRA Remediate. All rights reserved.</span>
      </footer>
    </div>
  );
}
