/**
 * Talking to GitHub as an App (Phase 1, WP-1.7).
 *
 * Two credentials, and neither is a password. The App signs a short-lived JWT with its private key
 * to prove who it is, then exchanges that for an installation token scoped to the one repository it
 * is about to read. The installation token is the only thing that ever touches repository content,
 * it lasts an hour, and it never leaves the trusted runner: the analysis step receives files, never
 * credentials.
 */
import crypto from 'node:crypto';

export interface AppCredentials {
  appId: string;
  /** PEM private key. Read from configuration, never from a repository. */
  privateKey: string;
  clientId?: string;
}

export interface InstallationTokenRequest {
  installationId: string;
  /** The repositories the token may read. One, for the scan about to run. */
  repositories: string[];
  permissions: Record<string, 'read' | 'write'>;
}

/** What the App asks for, and nothing more. */
export const SCAN_PERMISSIONS: Record<string, 'read' | 'write'> = {
  contents: 'read',
  metadata: 'read',
  pull_requests: 'write',
  checks: 'write',
};

export function appCredentialsFromEnv(): AppCredentials | null {
  const appId = process.env.GITHUB_APP_ID;
  const privateKey = process.env.GITHUB_APP_PRIVATE_KEY?.replace(/\\n/g, '\n');
  if (!appId || !privateKey) return null;
  return { appId, privateKey, clientId: process.env.GITHUB_APP_CLIENT_ID };
}

function base64url(input: Buffer | string): string {
  return Buffer.from(input).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export interface AppJwtOptions {
  /** Seconds. GitHub refuses anything over ten minutes, so this is capped at nine. */
  lifetimeSeconds?: number;
  now?: number;
}

/**
 * A signed assertion that we are this App. Short lived on purpose: if one leaks it is useless in
 * minutes, and it can only be used to ask for installation tokens.
 */
export function createAppJwt(credentials: AppCredentials, options: AppJwtOptions = {}): string {
  const now = Math.floor((options.now ?? Date.now()) / 1000);
  const lifetime = Math.min(options.lifetimeSeconds ?? 540, 600);

  const header = { alg: 'RS256', typ: 'JWT' };
  const payload = {
    // A minute in the past, because GitHub compares against its own clock.
    iat: now - 60,
    exp: now + lifetime,
    iss: credentials.appId,
  };

  const signingInput = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`;
  const signature = crypto.sign('RSA-SHA256', Buffer.from(signingInput), credentials.privateKey);
  return `${signingInput}.${base64url(signature)}`;
}

export function decodeJwtPayload(token: string): Record<string, unknown> {
  const part = token.split('.')[1];
  if (!part) throw new Error('not a token');
  return JSON.parse(Buffer.from(part.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
}

/** The body of the installation-token request: scoped to one repository, with the least access. */
export function installationTokenBody(request: InstallationTokenRequest): { repositories: string[]; permissions: Record<string, string> } {
  if (!request.repositories.length) throw new Error('an installation token must name the repository it is for');
  return { repositories: request.repositories, permissions: request.permissions };
}

export interface RateLimit {
  remaining: number;
  limit: number;
  /** Seconds since the epoch. */
  resetAt: number;
}

export function readRateLimit(headers: Record<string, string | string[] | undefined>): RateLimit | null {
  const get = (name: string) => {
    const value = headers[name] ?? headers[name.toLowerCase()];
    return Array.isArray(value) ? value[0] : value;
  };
  const remaining = Number(get('x-ratelimit-remaining'));
  const limit = Number(get('x-ratelimit-limit'));
  const resetAt = Number(get('x-ratelimit-reset'));
  if (!Number.isFinite(remaining) || !Number.isFinite(resetAt)) return null;
  return { remaining, limit: Number.isFinite(limit) ? limit : 0, resetAt };
}

/**
 * How long to wait before the next call. Stopping before the limit is reached matters: running a
 * customer's rate limit to zero breaks their other integrations, not just ours.
 */
export function backoffMs(rate: RateLimit | null, options: { floor?: number; now?: number } = {}): number {
  if (!rate) return 0;
  const floor = options.floor ?? 100;
  const now = options.now ?? Date.now();
  if (rate.remaining > floor) return 0;
  const waitMs = rate.resetAt * 1000 - now;
  return Math.max(0, Math.min(waitMs, 60 * 60 * 1000));
}

/** The URL of a repository tarball at an exact commit. */
export function tarballUrl(repoFullName: string, commitSha: string): string {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repoFullName)) throw new Error(`not a repository name: ${repoFullName}`);
  if (!/^[0-9a-f]{7,40}$/.test(commitSha)) throw new Error(`not a commit: ${commitSha}`);
  return `https://api.github.com/repos/${repoFullName}/tarball/${commitSha}`;
}
