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

const NAV: Array<{ group: string; links: Array<{ href: string; label: string }> }> = [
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
    ],
  },
  {
    group: 'Fix',
    links: [
      { href: '/remediate', label: 'Remediate' },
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
    ],
  },
];

export function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const year = new Date().getFullYear();
  const [tenant, setTenant] = useState('');

  // The workspace name, for the rail. A failure here is not worth an error on every page.
  useEffect(() => {
    if (pathname === '/login' || pathname === '/signup' || !getToken() || tenant) return;
    api<{ tenant?: { name?: string } }>('/posture')
      .then((r) => setTenant(r.tenant?.name ?? ''))
      .catch(() => undefined);
  }, [pathname, tenant]);

  if (pathname === '/login' || pathname === '/signup') return <>{children}</>;

  return (
    <div className="shell">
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
                  <Link key={link.href} href={link.href} className={active ? 'nav-active' : ''} aria-current={active ? 'page' : undefined}>
                    {link.label}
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
              // Secret variable values typed in the API client never outlive the sign-in they were typed in.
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
