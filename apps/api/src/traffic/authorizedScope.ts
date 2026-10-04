/**
 * The authorised scope (Phase 2; mandate sections 3 and 16).
 *
 * The engine forwards traffic to, and sends probes at, only hosts on an allow-list. The default
 * list is the local machine. `SPECTRA_AUTHORIZED_HOSTS` extends it with development, staging or
 * dedicated test hosts, each written down on purpose. A host that is not listed is refused before
 * a single byte is sent, and the refusal is a fact the caller can audit.
 */

export class UnauthorizedTargetError extends Error {
  readonly host: string;
  constructor(host: string) {
    super(`${host} is not in the authorised scope. Add it to SPECTRA_AUTHORIZED_HOSTS if you own it and it is a test, development or staging system.`);
    this.name = 'UnauthorizedTargetError';
    this.host = host;
  }
}

const LOOPBACK = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0', 'host.docker.internal']);

function configured(): Set<string> {
  const list = (process.env.SPECTRA_AUTHORIZED_HOSTS ?? '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  return new Set(list);
}

/** Hosts currently authorised: the local machine plus the configured list. */
export function authorizedHosts(): string[] {
  return [...new Set([...LOOPBACK, ...configured()])];
}

/** `host` may carry a port; the port never matters, the name does. A wildcard entry `*.lab.local` matches subdomains. */
export function isAuthorizedHost(hostWithPort: string): boolean {
  const host = hostWithPort.replace(/^\[(.*)\](?::\d+)?$/, '$1').replace(/:\d+$/, '').toLowerCase();
  if (LOOPBACK.has(host)) return true;
  for (const entry of configured()) {
    if (entry === host) return true;
    if (entry.startsWith('*.') && host.endsWith(entry.slice(1))) return true;
    if (entry === '*') return false; // a bare wildcard is not an authorisation
  }
  return false;
}

export function assertAuthorizedUrl(url: string | URL): URL {
  const parsed = typeof url === 'string' ? new URL(url) : url;
  if (!isAuthorizedHost(parsed.hostname)) throw new UnauthorizedTargetError(parsed.hostname);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new UnauthorizedTargetError(`${parsed.protocol}//${parsed.hostname}`);
  return parsed;
}

/** How the scope was granted, for the verification record. */
export function authorizationSource(hostname: string): 'allowlist' | 'lab' {
  const host = hostname.toLowerCase();
  return LOOPBACK.has(host) ? 'lab' : 'allowlist';
}
