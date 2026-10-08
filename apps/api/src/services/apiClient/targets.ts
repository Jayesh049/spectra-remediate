/**
 * Where the API client may send (7 October 2026).
 *
 * Three sources of permission, checked before a byte leaves and again on every redirect hop:
 *   1. the running copy of an upload (an app run), matched by its origin;
 *   2. the machine SPECTRA runs on, and the hosts SPECTRA_AUTHORIZED_HOSTS lists (traffic/authorizedScope);
 *   3. hosts an owner or admin of the tenant authorised in the console after confirming ownership,
 *      kept in authorized_hosts and audit-logged when added or removed.
 * Anything else is refused with the same UnauthorizedTargetError the traffic engine uses.
 */
import { nanoid } from 'nanoid';
import { exec, q, q1 } from '../../db/client';
import { UnauthorizedTargetError, authorizationSource, authorizedHosts, isAuthorizedHost } from '../../traffic/authorizedScope';
import { writeAudit } from '../audit';
import { ApiClientError } from './errors';

export type TargetKind = 'loopback' | 'env_allowlist' | 'tenant_allowlist' | 'app_run';

/** A running copy of an upload: requests to its origin, or to the proxy in front of it, are allowed. */
export interface AppRunTarget {
  id: string;
  projectId: string;
  origin: string;
  proxyOrigin?: string;
}

export interface AuthorizedHost {
  id: string;
  host: string;
  note: string;
  addedBy: string;
  addedAt: string;
}

export interface TargetScope {
  tenantHosts: AuthorizedHost[];
  appRuns: AppRunTarget[];
  /** Origins of other tenants' running copies on this computer: refused even though loopback is allowed. */
  blockedOrigins?: string[];
}

export interface TargetDescription {
  loopback: string[];
  envHosts: string[];
  tenantHosts: AuthorizedHost[];
  appRuns: AppRunTarget[];
}

const HOST_LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const HOST_NAME = new RegExp(`^(?:\\*\\.)?${HOST_LABEL}(?:\\.${HOST_LABEL})*$`);
const MAX_NOTE = 500;

/**
 * Suffixes under which anyone can register a name, so a wildcard over one of them would authorise
 * strangers' hosts. Not the whole Public Suffix List (that is a download): the multi-label suffixes and
 * hosting platforms a person is most likely to type. Single-label top-level domains are caught by the
 * two-label rule.
 */
const PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'co.jp', 'ne.jp', 'or.jp',
  'com.au', 'net.au', 'org.au', 'gov.au', 'edu.au', 'co.nz', 'org.nz', 'com.br', 'com.cn', 'com.mx', 'com.sg', 'com.tr', 'co.za', 'co.kr', 'com.ar',
  'github.io', 'gitlab.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'onrender.com', 'fly.dev', 'azurewebsites.net',
  'cloudapp.net', 'cloudfront.net', 'amazonaws.com', 'appspot.com', 'web.app', 'firebaseapp.com', 'ngrok.io', 'ngrok-free.app', 'trycloudflare.com',
  'blogspot.com', 'nip.io', 'sslip.io', 'localtest.me',
]);

/** Four numbers written the usual way, after the URL parser has read whatever form was typed. */
function ipv4Of(host: string): number[] | null {
  let canonical: string;
  try {
    canonical = new URL(`http://${host}/`).hostname;
  } catch {
    return null;
  }
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(canonical);
  return m ? m.slice(1).map(Number) : null;
}

/** Loopback, private, link-local, shared, documentation, multicast and reserved IPv4 ranges: never a host a tenant owns on the internet. */
export function isInternalIpv4([a, b]: number[]): boolean {
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 168 || b === 0)) ||
    (a === 198 && (b === 18 || b === 19))
  );
}

/** The same for an IPv6 address as the resolver gives it. */
export function isInternalIpv6(address: string): boolean {
  const a = address.toLowerCase().replace(/^\[|\]$/g, '');
  if (a === '::' || a === '::1') return true;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  if (mapped) return isInternalIpv4(mapped[1].split('.').map(Number));
  return /^f[cd]/.test(a) || /^fe[89ab]/.test(a) || /^ff/.test(a);
}

export function isInternalAddress(address: string): boolean {
  const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(address);
  return v4 ? isInternalIpv4(v4.slice(1).map(Number)) : address.includes(':') ? isInternalIpv6(address) : false;
}

/**
 * A host entry as a person typed it, made canonical: lower-case, no scheme, port or path. A wildcard
 * `*.suffix` needs at least two labels after the star (a tenant can own `*.lab.example`, not `*.com`)
 * and may not cover a public suffix such as `co.uk`. Refused as well: names for this computer (always
 * allowed already), hosts the server's own list already allows, and IP addresses in internal ranges or
 * written in unusual forms (a tenant authorises hosts its organisation owns on the internet; the
 * server's internal network is the operator's to open, in SPECTRA_AUTHORIZED_HOSTS).
 */
export function normaliseHostEntry(input: unknown): string {
  if (typeof input !== 'string') throw new ApiClientError(400, 'INVALID_HOST', 'Give the host name as text.');
  const host = input.trim().toLowerCase().replace(/\.$/, '');
  if (!host) throw new ApiClientError(400, 'INVALID_HOST', 'Give the host name.');
  if (host.includes('://')) throw new ApiClientError(400, 'INVALID_HOST', 'Give the host name only, without http:// or https://.');
  if (host.includes('/')) throw new ApiClientError(400, 'INVALID_HOST', 'Give the host name only, without a path.');
  if (authorizationSource(host) === 'lab' || host === 'localhost.localdomain' || host.endsWith('.localhost')) {
    throw new ApiClientError(400, 'HOST_ALWAYS_ALLOWED', `${host} is this computer and is always allowed.`);
  }
  if (host.startsWith('[') || (host.match(/:/g) ?? []).length >= 2) {
    throw new ApiClientError(400, 'INVALID_HOST', 'IPv6 addresses cannot be authorised here. Authorise the host name instead.');
  }
  if (host.includes(':')) throw new ApiClientError(400, 'INVALID_HOST', 'Give the host name only, without a port. The port never matters, the name does.');
  if (host === '*' || host === '*.') throw new ApiClientError(400, 'INVALID_HOST', 'A bare wildcard is not a host your organisation owns.');
  if (host.length > 253 || !HOST_NAME.test(host)) throw new ApiClientError(400, 'INVALID_HOST', `${host} is not a valid host name.`);

  const name = host.startsWith('*.') ? host.slice(2) : host;
  const topLabel = name.split('.').pop() ?? '';
  if (/^\d+$/.test(topLabel) || /^0x[0-9a-f]+$/.test(topLabel)) {
    if (host.startsWith('*.')) throw new ApiClientError(400, 'INVALID_HOST', 'A wildcard covers names under a domain, not IP addresses.');
    const ip = ipv4Of(host);
    if (!ip || ip.join('.') !== host) throw new ApiClientError(400, 'INVALID_HOST', `${host} is not an address written as four numbers, such as 203.0.113.10.`);
    if (isInternalIpv4(ip)) {
      throw new ApiClientError(400, 'INTERNAL_ADDRESS', `${host} is an internal or reserved address. Only the server's operator can allow those, in SPECTRA_AUTHORIZED_HOSTS.`);
    }
  }
  if (host.startsWith('*.')) {
    if (name.split('.').length < 2) {
      throw new ApiClientError(400, 'INVALID_HOST', `${host} would cover a whole top-level domain. Use at least two labels after the star, such as *.lab.example.`);
    }
    if (PUBLIC_SUFFIXES.has(name)) throw new ApiClientError(400, 'INVALID_HOST', `${host} would cover every name anyone registers under ${name}. Authorise your own domain under it, such as *.yourname.${name}.`);
  }
  if (isAuthorizedHost(host)) throw new ApiClientError(400, 'HOST_ALWAYS_ALLOWED', `${host} is already allowed by the server's own list (SPECTRA_AUTHORIZED_HOSTS).`);
  return host;
}

type HostRow = { id: string; host: string; note: string; added_by: string; added_at: string };

function rowToHost(r: HostRow): AuthorizedHost {
  return { id: r.id, host: r.host, note: r.note, addedBy: r.added_by, addedAt: r.added_at };
}

/** The caller is inside the tenant scope. */
export async function listAuthorizedHosts(tenantId: string): Promise<AuthorizedHost[]> {
  const rows = await q<HostRow>(`SELECT id, host, note, added_by, added_at FROM authorized_hosts WHERE tenant_id = $1 ORDER BY added_at, host`, [tenantId]);
  return rows.map(rowToHost);
}

export async function addAuthorizedHost(tenantId: string, userId: string, input: { host?: unknown; note?: unknown; confirmOwnership?: unknown }): Promise<AuthorizedHost> {
  if (input.confirmOwnership !== true) {
    throw new ApiClientError(400, 'CONFIRMATION_REQUIRED', 'Confirm that your organisation owns this host before it is authorised for everyone in the tenant.');
  }
  const host = normaliseHostEntry(input.host);
  if (input.note !== undefined && input.note !== null && typeof input.note !== 'string') throw new ApiClientError(400, 'INVALID_NOTE', 'The note must be text.');
  const note = typeof input.note === 'string' ? input.note.trim().slice(0, MAX_NOTE) : '';
  if (note.includes('\u0000')) throw new ApiClientError(400, 'INVALID_NOTE', 'The note contains a NUL character.');
  const existing = await q1<{ id: string }>(`SELECT id FROM authorized_hosts WHERE tenant_id = $1 AND host = $2`, [tenantId, host]);
  if (existing) throw new ApiClientError(409, 'HOST_EXISTS', `${host} is already authorised.`);
  const row: HostRow = { id: nanoid(), host, note, added_by: userId, added_at: new Date().toISOString() };
  await exec(`INSERT INTO authorized_hosts (id, tenant_id, host, note, added_by, added_at) VALUES ($1,$2,$3,$4,$5,$6)`, [row.id, tenantId, host, note, userId, row.added_at]);
  await writeAudit({ tenantId, actorUserId: userId, action: 'target.host_authorized', resourceType: 'authorized_host', resourceId: row.id, metadata: { host, note } });
  return rowToHost(row);
}

export async function removeAuthorizedHost(tenantId: string, userId: string, id: string): Promise<AuthorizedHost> {
  const row = await q1<HostRow>(`DELETE FROM authorized_hosts WHERE tenant_id = $1 AND id = $2 RETURNING id, host, note, added_by, added_at`, [tenantId, id]);
  if (!row) throw new ApiClientError(404, 'HOST_NOT_FOUND', 'That authorised host does not exist.');
  await writeAudit({ tenantId, actorUserId: userId, action: 'target.host_revoked', resourceType: 'authorized_host', resourceId: id, metadata: { host: row.host } });
  return rowToHost(row);
}

/** A live copy of an upload, as the run sessions report it: whose it is, and where it listens. */
export interface LiveAppRun extends AppRunTarget {
  tenantId: string;
}

/**
 * Every running copy on this server. Run sessions register the provider; until they do there are none.
 * An injected function, so this file never depends on the runner.
 */
let appRunProvider: () => LiveAppRun[] = () => [];

export function setAppRunProvider(provider: () => LiveAppRun[]): void {
  appRunProvider = provider;
}

/** The copies this tenant may send to. */
export function appRunTargets(tenantId: string): AppRunTarget[] {
  return appRunProvider()
    .filter((r) => r.tenantId === tenantId)
    .map(({ tenantId: _tenant, ...run }) => run);
}

/**
 * Where other tenants' copies listen. They are on this computer's loopback, which is otherwise always
 * allowed, so without this one tenant could send to another tenant's running copy.
 */
export function foreignAppRunOrigins(tenantId: string): string[] {
  return appRunProvider()
    .filter((r) => r.tenantId !== tenantId)
    .flatMap((r) => [r.origin, ...(r.proxyOrigin ? [r.proxyOrigin] : [])]);
}

/** Everything the tenant may send to right now. The caller is inside the tenant scope. */
export async function loadTargetScope(tenantId: string, appRuns: AppRunTarget[] = appRunTargets(tenantId)): Promise<TargetScope> {
  return { tenantHosts: await listAuthorizedHosts(tenantId), appRuns, blockedOrigins: foreignAppRunOrigins(tenantId) };
}

function hostMatches(entry: string, host: string): boolean {
  if (entry === host) return true;
  return entry.startsWith('*.') && host.endsWith(entry.slice(1));
}

const LOOPBACK_NAMES = new Set(['localhost', '127.0.0.1', '::1', '0.0.0.0', 'host.docker.internal']);

function portOf(url: URL): string {
  return url.port || (url.protocol === 'https:' ? '443' : '80');
}

/** The same listener: the same origin, or any loopback name on the same port. */
function sameListener(url: URL, origin: string): boolean {
  if (url.origin === origin) return true;
  let other: URL;
  try {
    other = new URL(origin);
  } catch {
    return false;
  }
  const host = url.hostname.replace(/^\[(.*)\]$/, '$1').toLowerCase();
  const otherHost = other.hostname.replace(/^\[(.*)\]$/, '$1').toLowerCase();
  return (LOOPBACK_NAMES.has(host) || host.startsWith('127.')) && (LOOPBACK_NAMES.has(otherHost) || otherHost.startsWith('127.')) && portOf(url) === portOf(other);
}

/** A refusal with its own words, for the cases the traffic engine's message does not fit. */
export class RefusedTargetError extends UnauthorizedTargetError {
  constructor(host: string, message: string) {
    super(host);
    this.message = message;
  }
}

export interface AllowedTarget {
  url: URL;
  kind: TargetKind;
  appRun?: AppRunTarget;
}

/**
 * The one gate. Throws UnauthorizedTargetError for a host nobody authorised, and INVALID_URL for an
 * address that is not http or https. Called before the first byte and on every redirect hop.
 */
export function assertTargetAllowed(target: string | URL, scope: TargetScope): AllowedTarget {
  let url: URL;
  try {
    url = typeof target === 'string' ? new URL(target) : target;
  } catch {
    // The address itself is not repeated: it may carry a secret variable's value.
    throw new ApiClientError(400, 'INVALID_URL', 'That is not a complete address. Start it with http:// or https:// and a host name.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ApiClientError(400, 'INVALID_URL', `Only http and https addresses can be sent, not ${url.protocol.replace(/:$/, '')}.`);
  }
  const host = url.hostname.replace(/^\[(.*)\]$/, '$1').toLowerCase();

  for (const run of scope.appRuns) {
    if (url.origin === run.origin || (run.proxyOrigin && url.origin === run.proxyOrigin)) return { url, kind: 'app_run', appRun: run };
  }
  if ((scope.blockedOrigins ?? []).some((origin) => sameListener(url, origin))) {
    throw new RefusedTargetError(host, `${url.host} is a running copy that belongs to another workspace. Nothing was sent to it.`);
  }
  if (isAuthorizedHost(host)) return { url, kind: authorizationSource(host) === 'lab' ? 'loopback' : 'env_allowlist' };
  if (scope.tenantHosts.some((entry) => hostMatches(entry.host, host))) return { url, kind: 'tenant_allowlist' };
  throw new RefusedTargetError(host, `${host} is not a host this workspace may send to. An owner or admin can authorise a host your organisation owns in the Targets panel. Nothing was sent to it.`);
}

/** What the console shows as the allow-list, and what a refusal answers with. */
export function describeTargets(scope: TargetScope): TargetDescription {
  const all = authorizedHosts();
  return {
    loopback: all.filter((h) => authorizationSource(h) === 'lab'),
    envHosts: all.filter((h) => authorizationSource(h) !== 'lab'),
    tenantHosts: scope.tenantHosts,
    appRuns: scope.appRuns,
  };
}
