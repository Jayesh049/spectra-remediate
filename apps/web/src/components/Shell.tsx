'use client';

/**
 * The console frame: a rail on the left with the pages grouped by what a person is doing (seeing
 * the state of things, finding problems, fixing them, connecting code, answering for it), and the
 * page on the right. Below 1000px the rail folds into a bar across the top (console.css).
 */

import { Fragment, useEffect, useState } from 'react';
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

export function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const year = new Date().getFullYear();
  const [tenant, setTenant] = useState('');
  const [routeBusy, setRouteBusy] = useState(false);

  useEffect(() => {
    if (pathname === '/login' || pathname === '/signup' || !getToken() || tenant) return;
    api<{ tenant?: { name?: string } }>('/posture')
      .then((r) => setTenant(r.tenant?.name ?? ''))
      .catch(() => undefined);
  }, [pathname, tenant]);

  useEffect(() => {
    if (pathname === '/login' || pathname === '/signup') return;
    setRouteBusy(true);
    const t = window.setTimeout(() => setRouteBusy(false), 280);
    return () => window.clearTimeout(t);
  }, [pathname]);

  if (pathname === '/login' || pathname === '/signup') return <>{children}</>;

  return (
    <div className="shell">
      <div className={`route-progress${routeBusy ? ' route-progress-active' : ''}`} aria-hidden="true" />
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
                return (
                  <Link
                    key={link.href}
                    href={link.href}
                    className={active ? 'nav-active' : ''}
                    aria-current={active ? 'page' : undefined}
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

      <main className="main">{children}</main>

      <footer className="app-footer">
        <span>© {year} AI Security / SPECTRA Remediate. All rights reserved.</span>
      </footer>
    </div>
  );
}
