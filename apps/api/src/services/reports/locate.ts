/**
 * Finding a reported issue in the code (5 Oct 2026).
 *
 * The issue is searched for the way a person would: by its name and its CWE list, through the
 * Remediate search. Findings of the same kind are linked to it, each with the line it is on, checked
 * against the file as it is now. When none is found, SPECTRA says why as far as it can tell: no route
 * in this code answers the address the tester used (it belongs to another application), or the kind
 * is not in the code it checks (it may come from the server in front). It never links a finding only
 * because it shares a word with the issue.
 */
import type { RemediationRepository, SessionRecord } from '../remediation/repository';
import { searchSession, type ProjectResult } from '../remediation/search';
import { ProjectWorkspace } from '../remediation/workspace';
import { pathOf } from './requestParse';
import { routeFor, routesOf } from './routes';
import type { ReportedIssue, ReportStatus } from './store';

export interface LocatedFinding {
  ref: ProjectResult['ref'];
  title: string;
  cwe: number[];
  file: string | null;
  line: number | null;
  location: ProjectResult['location'];
  reasons: string[];
}

export interface LocateResult {
  status: Extract<ReportStatus, 'located' | 'not_in_code' | 'open'>;
  findings: LocatedFinding[];
  /** In plain words, what was found or why nothing was. */
  reason: string;
  /** The address the tester used, and whether this code declares a route for it. */
  route: { address: string; host: string | null; declared: string | null; source: string | null; determinable: boolean } | null;
  query: string;
}

/** The search text for an issue: its name and its CWE ids, as the audit report wrote them. */
export function issueQuery(issue: Pick<ReportedIssue, 'title' | 'cwe'>): string {
  return [issue.title, ...issue.cwe.map((id) => `CWE-${id}`)].join(' ').slice(0, 200);
}

function addressOf(issue: Pick<ReportedIssue, 'url' | 'request'>): { address: string; host: string | null } | null {
  const line = issue.request?.split('\n')[0] ?? '';
  const fromRequest = /^[A-Z]+\s+(\S+)/.exec(line)?.[1];
  const host = issue.request ? /^Host:\s*(\S+)/im.exec(issue.request)?.[1] ?? null : null;
  if (fromRequest) return { address: pathOf(fromRequest), host };
  if (issue.url) {
    try {
      const u = new URL(issue.url);
      return { address: `${u.pathname}${u.search}`, host: u.host };
    } catch {
      return { address: pathOf(issue.url), host };
    }
  }
  return null;
}

export async function locateIssue(repo: RemediationRepository, session: SessionRecord, issue: ReportedIssue): Promise<LocateResult> {
  const query = issueQuery(issue);
  const search = await searchSession(repo, session, query, { limit: 25 });
  // The issue's name says more than its CWE list: "Server Banner Grabbing" names one kind, while the
  // CWE-200 an audit files it under covers every disclosure. Findings of the named kind are linked
  // when there are any; the CWE list decides only when the name named nothing.
  const named = search.project.results.filter((r) => r.namedMatch);
  const findings: LocatedFinding[] = (named.length ? named : search.project.results.filter((r) => r.kindMatch))
    .map((r) => ({ ref: r.ref, title: r.title, cwe: r.cwe, file: r.file, line: r.line, location: r.location, reasons: r.reasons }));

  const at = addressOf(issue);
  let route: LocateResult['route'] = null;
  if (at) {
    const ws = new ProjectWorkspace(session.tenantId, session.projectId);
    const map = ws.hasSource() ? routesOf(ws.readSources()) : { determinable: false, routes: [] };
    const declared = map.determinable ? routeFor(map, at.address) : null;
    route = { address: at.address, host: at.host, declared: declared?.template ?? null, source: declared?.source ?? null, determinable: map.determinable };
  }

  if (findings.length) {
    const places = findings.slice(0, 3).map((f) => (f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : f.title));
    return {
      status: 'located',
      findings,
      reason: `${findings.length === 1 ? 'One finding' : `${findings.length} findings`} of this kind in the code: ${places.join(', ')}${findings.length > 3 ? ', ...' : ''}.`,
      route,
      query,
    };
  }

  const host = route?.host ? ` on ${route.host}` : '';
  if (route?.determinable && !route.declared && route.address !== '/') {
    return {
      status: 'not_in_code',
      findings,
      reason: `No route in this code answers ${route.address}${host}, so the issue belongs to another application or to the server in front of this one.`,
      route,
      query,
    };
  }
  return {
    status: 'open',
    findings,
    reason:
      'SPECTRA found no finding of this kind in the code. It may come from the server in front of the application (IIS, a proxy) or be a kind SPECTRA does not check yet; the catalogue entry says how to fix it by hand.',
    route,
    query,
  };
}
