/**
 * What to ask the running application, before and after a fix, to retest it (5 Oct 2026).
 *
 * Two sources, never a request SPECTRA makes up to attack anything:
 *   - the request the tester sent, from their evidence, replayed against the local copy only, and
 *     only when it is a reading method (GET, HEAD, OPTIONS, TRACE), with credentials left out;
 *   - for each kind of finding, the plain question that shows whether it is fixed: is the Server
 *     header there, does an error show the ASP.NET page, is TRACE refused.
 * Plus behaviour checks: the application still answers without a server error.
 */
import type { ProjectCheck } from '../../verification/runtimeCheck';
import { REDACTED } from './requestParse';
import { routesOf } from './routes';

/** Methods that only read; anything else is never replayed against a running copy. */
export const REPLAYED_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE']);

/** Text the ASP.NET error page shows; none of it may reach a caller once the error page is fixed. */
const ERROR_PAGE_TEXT = ["Server Error in '/' Application", 'Runtime Error', 'customErrors', 'Stack Trace:'];

/** A path ASP.NET itself answers (a Web API route), so its own headers are on the answer. */
function aspNetPath(files: Readonly<Record<string, string>>): { api: string | null; mvc: string | null } {
  const map = routesOf(files);
  const concrete = (template: string) => `/${template.replace(/\/?\{[^}]*\?\}/g, '').replace(/\{[^}]*\}/g, '1')}`.replace(/\/+$/, '') || '/';
  const api = map.routes.find((r) => /^api\//i.test(r.template));
  const mvc = map.routes.find((r) => !/^api\//i.test(r.template) && r.template !== '');
  return { api: api ? concrete(api.template) : null, mvc: mvc ? concrete(mvc.template) : null };
}

/** The checks that show whether one kind of missing protection is fixed. */
export function checksForKey(key: string, files: Readonly<Record<string, string>>, detail: { missingHeaders?: string[] } = {}): ProjectCheck[] {
  const paths = aspNetPath(files);
  const app = paths.api ?? '/';
  const security = (id: string, title: string, method: string, path: string, expect: ProjectCheck['expect']): ProjectCheck => ({ id, title, kind: 'security', request: { method, path, headers: {} }, expect });
  switch (key) {
    case 'customErrors.page':
      return [security('error-page', 'An error shows the plain page, not the ASP.NET one', 'GET', '/spectra-retest-missing-page.aspx', { bodyExcludes: ERROR_PAGE_TEXT })];
    case 'httpRuntime.enableVersionHeader':
      return [security('no-aspnet-version', 'No X-AspNet-Version header', 'GET', app, { headersAbsent: ['X-AspNet-Version'] })];
    case 'customHeaders.X-Powered-By':
      return [security('no-powered-by', 'No X-Powered-By header', 'GET', app, { headersAbsent: ['X-Powered-By'] })];
    case 'serverHeader':
      return [security('no-server-header', 'No Server header', 'GET', app, { headersAbsent: ['Server'] })];
    case 'mvc.versionHeader':
      return paths.mvc ? [security('no-mvc-version', 'No X-AspNetMvc-Version header', 'GET', paths.mvc, { headersAbsent: ['X-AspNetMvc-Version'] })] : [];
    case 'securityHeaders': {
      const headers = detail.missingHeaders?.length ? detail.missingHeaders : ['X-Content-Type-Options', 'X-Frame-Options', 'Strict-Transport-Security', 'Content-Security-Policy', 'Referrer-Policy', 'Permissions-Policy'];
      return [security('security-headers', 'The security headers are sent', 'GET', app, { headersPresent: headers })];
    }
    case 'httpMethods.trace':
      return [security('trace-refused', 'TRACE is refused', 'TRACE', '/', { status: [400, 403, 404, 405, 501] })];
    default:
      return [];
  }
}

/** The application still works: it answers without a server error, where it answered before. */
export function behaviourChecks(files: Readonly<Record<string, string>>): ProjectCheck[] {
  const paths = aspNetPath(files);
  const checks: ProjectCheck[] = [{ id: 'answers-root', title: 'The application answers at /', kind: 'behaviour', request: { method: 'GET', path: '/', headers: {} }, expect: { statusBelow: 500 } }];
  if (paths.api) checks.push({ id: 'answers-api', title: `The API answers at ${paths.api}`, kind: 'behaviour', request: { method: 'GET', path: paths.api, headers: {} }, expect: { statusBelow: 500 } });
  if (paths.mvc) checks.push({ id: 'answers-mvc', title: `The pages answer at ${paths.mvc}`, kind: 'behaviour', request: { method: 'GET', path: paths.mvc, headers: {} }, expect: { statusBelow: 500 } });
  return checks;
}

/**
 * The tester's own request, as a check, when it may be replayed: a reading method, credentials
 * left out (they were never stored), sent to the local copy with the path it had on the live site.
 */
export function evidenceCheck(issue: { id: string; title: string; request: string | null }, expect: ProjectCheck['expect'] | null): ProjectCheck | null {
  if (!issue.request || !expect) return null;
  const [first, ...rest] = issue.request.split('\n');
  const line = /^([A-Z]+)\s+(\S+)/.exec(first.trim());
  if (!line || !REPLAYED_METHODS.has(line[1])) return null;
  const headers: Record<string, string> = {};
  for (const h of rest) {
    const at = h.indexOf(':');
    if (at <= 0) break;
    const name = h.slice(0, at).trim();
    const value = h.slice(at + 1).trim();
    if (!value || value === REDACTED || /^(host|cookie|content-length|connection|postman-token|authorization)$/i.test(name)) continue;
    headers[name] = value;
  }
  const path = line[2].startsWith('/') ? line[2] : new URL(line[2]).pathname;
  return { id: `evidence-${issue.id}`.slice(0, 64), title: `The tester's request: ${line[1]} ${path}`, kind: 'security', request: { method: line[1], path: encodeURI(decodeURI(path)), headers }, expect };
}
