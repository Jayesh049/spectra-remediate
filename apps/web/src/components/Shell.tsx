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
import { usePhasesMap } from '@/hooks/usePhaseStatus';
import { defaultPhaseStatus, phaseStatusLabel } from '@/lib/phases';

const NAV: Array<{
  group: string;
  links: Array<{ href: string; label: string; phaseId?: number }>;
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
      { href: '/security', label: 'Security', phaseId: 2 },
      { href: '/findings', label: 'Findings', phaseId: 2 },
      { href: '/edgemap', label: 'EDGEMAP', phaseId: 3 },
      { href: '/alerts', label: 'Runtime alerts', phaseId: 3 },
    ],
  },
  {
    group: 'Correlate',
    links: [
      { href: '/incidents', label: 'Incidents', phaseId: 4 },
      { href: '/entities', label: 'Entities', phaseId: 4 },
    ],
  },
  {
    group: 'Fix',
    links: [
      { href: '/remediate', label: 'Remediate', phaseId: 2 },
      { href: '/agent', label: 'Agent', phaseId: 5 },
      { href: '/approvals', label: 'Approvals', phaseId: 5 },
      { href: '/response', label: 'Response', phaseId: 6 },
      { href: '/downloads', label: 'Downloads', phaseId: 2 },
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
      { href: '/audit', label: 'Audit', phaseId: 0 },
      { href: '/shield', label: 'Shield', phaseId: 3 },
      { href: '/enterprise', label: 'Enterprise', phaseId: 7 },
      { href: '/exit', label: 'Exit', phaseId: 8 },
      { href: '/settings', label: 'Settings', phaseId: 2 },
    ],
  },
];

export function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const year = new Date().getFullYear();
  const [tenant, setTenant] = useState('');
  const phases = usePhasesMap();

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
                const status =
                  link.phaseId === undefined
                    ? null
                    : phases.get(link.phaseId) ?? defaultPhaseStatus(link.phaseId);
                return (
                  <Link
                    key={link.href}
                    href={link.href}
                    className={active ? 'nav-active' : ''}
                    aria-current={active ? 'page' : undefined}
                  >
                    <span>{link.label}</span>
                    {status ? (
                      <span
                        className={`nav-count nav-phase nav-phase-${status}`}
                        data-testid="nav-phase-chip"
                        data-status={status}
                        title={phaseStatusLabel(status)}
                      >
                        {phaseStatusLabel(status)}
                      </span>
                    ) : null}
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
