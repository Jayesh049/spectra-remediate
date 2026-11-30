/**
 * A GitHub account connected by sign-in, so SPECTRA can create a repository in it and fill it with a project.
 *
 * This is a different thing from the GitHub App. The App is installed on repositories and works with
 * installation tokens; it has no permission to create repositories, and that permission is kept off on purpose.
 * Creating a repository needs the signed-in person's own token with the `repo` scope, which is what this uses.
 *
 * The token is sealed at rest (services/secrets/box), read only to make these calls, and never returned to the
 * browser. Disconnecting deletes it.
 */
import crypto from 'node:crypto';
import { exec, q1 } from '../../db/client';
import { open, seal, secretKey } from '../secrets/box';
import { publicApiUrl, publicWebUrl } from './appConfig';
import { failure, GithubFetchError, headers, type Fetcher } from './fetch';

const API = 'https://api.github.com';
const TIMEOUT_MS = 30_000;
const STATE_TTL_MS = 10 * 60_000;
export const MAX_PUSH_FILES = 5_000;
export const MAX_PUSH_BYTES = 25 * 1024 * 1024;

export const OAUTH_NOT_CONFIGURED =
  'GitHub sign-in is not set up on this server: create a GitHub OAuth App and set GITHUB_OAUTH_CLIENT_ID and GITHUB_OAUTH_CLIENT_SECRET';

export interface OAuthConfig {
  clientId: string;
  clientSecret: string;
}

export function oauthConfig(env: NodeJS.ProcessEnv = process.env): OAuthConfig | null {
  const clientId = env.GITHUB_OAUTH_CLIENT_ID?.trim();
  const clientSecret = env.GITHUB_OAUTH_CLIENT_SECRET?.trim();
  return clientId && clientSecret ? { clientId, clientSecret } : null;
}

/** Where GitHub sends the browser back to after sign-in. It has to match the OAuth App's callback URL exactly. */
export function callbackUrl(env: NodeJS.ProcessEnv = process.env): string {
  return `${publicApiUrl(env)}/github/oauth/callback`;
}

const stateHmac = (body: string) => crypto.createHmac('sha256', secretKey()).update(`spectra.github-user-oauth.${body}`).digest('base64url');

/** A short-lived, signed state: it says which workspace and person started the sign-in, and nothing else. */
export function signOAuthState(tenantId: string, userId: string, now = Date.now()): string {
  const body = Buffer.from(JSON.stringify({ t: tenantId, u: userId, e: now + STATE_TTL_MS, n: crypto.randomBytes(8).toString('hex') })).toString('base64url');
  return `${body}.${stateHmac(body)}`;
}

export function verifyOAuthState(state: string, now = Date.now()): { tenantId: string; userId: string } {
  const [body, sig] = String(state ?? '').split('.');
  if (!body || !sig) throw new GithubFetchError('the sign-in link is malformed: start again from the GitHub page');
  const expected = stateHmac(body);
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
    throw new GithubFetchError('the sign-in link was not issued by this server: start again from the GitHub page');
  }
  let claims: { t?: string; u?: string; e?: number };
  try {
    claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    throw new GithubFetchError('the sign-in link is malformed: start again from the GitHub page');
  }
  if (!claims.t || !claims.u || typeof claims.e !== 'number') throw new GithubFetchError('the sign-in link is malformed: start again from the GitHub page');
  if (now > claims.e) throw new GithubFetchError('the sign-in link has expired: start again from the GitHub page');
  return { tenantId: claims.t, userId: claims.u };
}

export function authorizeUrl(config: OAuthConfig, state: string, env: NodeJS.ProcessEnv = process.env): string {
  const url = new URL('https://github.com/login/oauth/authorize');
  url.searchParams.set('client_id', config.clientId);
  url.searchParams.set('redirect_uri', callbackUrl(env));
  url.searchParams.set('scope', 'repo');
  url.searchParams.set('state', state);
  return url.toString();
}

/** The one-time code GitHub sends back, exchanged for the person's token and their login. */
export async function exchangeCode(config: OAuthConfig, code: string, fetcher: Fetcher = fetch, env: NodeJS.ProcessEnv = process.env): Promise<{ token: string; login: string }> {
  if (!/^[A-Za-z0-9_-]{4,128}$/.test(code)) throw new GithubFetchError('GitHub sent back a sign-in code that is not valid');
  const res = await fetcher('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { accept: 'application/json', 'content-type': 'application/json', 'user-agent': 'spectra-remediate' },
    body: JSON.stringify({ client_id: config.clientId, client_secret: config.clientSecret, code, redirect_uri: callbackUrl(env) }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw await failure(res, 'exchanging the GitHub sign-in code');
  const j = (await res.json()) as { access_token?: string; error?: string; error_description?: string };
  if (!j.access_token) throw new GithubFetchError(`GitHub did not accept the sign-in code: ${j.error_description || j.error || 'no token returned'}`, 401);

  const me = await fetcher(`${API}/user`, { headers: headers(j.access_token), signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!me.ok) throw await failure(me, 'reading your GitHub account');
  const login = ((await me.json()) as { login?: string }).login;
  if (!login) throw new GithubFetchError('GitHub did not say which account signed in');
  return { token: j.access_token, login };
}

/** Keep (or replace) the person's connection in this workspace. The token is sealed before it is written. */
export async function saveConnection(tenantId: string, userId: string, login: string, token: string): Promise<void> {
  await exec(
    `INSERT INTO github_user_connections (tenant_id, user_id, github_login, token_enc, created_at)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (tenant_id, user_id) DO UPDATE SET github_login = EXCLUDED.github_login, token_enc = EXCLUDED.token_enc, created_at = EXCLUDED.created_at`,
    [tenantId, userId, login, seal(token), new Date().toISOString()]
  );
}

export async function connectionLogin(tenantId: string, userId: string): Promise<string | null> {
  const row = await q1<{ github_login: string }>('SELECT github_login FROM github_user_connections WHERE tenant_id = $1 AND user_id = $2', [tenantId, userId]);
  return row?.github_login ?? null;
}

/** The sealed token, opened for one call. Null when this person has not connected GitHub. */
export async function connectionToken(tenantId: string, userId: string): Promise<{ login: string; token: string } | null> {
  const row = await q1<{ github_login: string; token_enc: string }>('SELECT github_login, token_enc FROM github_user_connections WHERE tenant_id = $1 AND user_id = $2', [tenantId, userId]);
  return row ? { login: row.github_login, token: open(row.token_enc) } : null;
}

export async function removeConnection(tenantId: string, userId: string): Promise<void> {
  await exec('DELETE FROM github_user_connections WHERE tenant_id = $1 AND user_id = $2', [tenantId, userId]);
}

async function call<T>(fetcher: Fetcher, token: string, method: string, path: string, what: string, body?: unknown): Promise<T> {
  const res = await fetcher(`${API}${path}`, {
    method,
    headers: { ...headers(token), ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw await failure(res, what);
  return (await res.json()) as T;
}

export interface CreatedRepo {
  fullName: string;
  htmlUrl: string;
  defaultBranch: string;
}

const REPO_NAME = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$/;

/** A new private repository on the signed-in person's account, with a first commit so it has a branch to push to. */
export async function createRepo(token: string, name: string, fetcher: Fetcher = fetch): Promise<CreatedRepo> {
  if (!REPO_NAME.test(name) || name.endsWith('.git')) {
    throw new GithubFetchError('a repository name uses letters, digits, dots, hyphens and underscores, and is up to 100 characters');
  }
  const res = await fetcher(`${API}/user/repos`, {
    method: 'POST',
    headers: { ...headers(token), 'content-type': 'application/json' },
    body: JSON.stringify({ name, private: true, auto_init: true, description: 'Created by SPECTRA Remediate' }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (res.status === 422) throw new GithubFetchError(`GitHub would not create "${name}": a repository with that name probably exists on your account already`, 422);
  if (!res.ok) throw await failure(res, 'creating the repository');
  const j = (await res.json()) as { full_name: string; html_url: string; default_branch?: string };
  return { fullName: j.full_name, htmlUrl: j.html_url, defaultBranch: j.default_branch || 'main' };
}

function safeRepoPath(p: string): string {
  if (!p || p.startsWith('/') || p.includes('\\') || p.split('/').some((s) => s === '' || s === '.' || s === '..' || s === '.git')) {
    throw new GithubFetchError(`refusing to push ${JSON.stringify(p)} into a repository`);
  }
  return p;
}

/**
 * The files as one commit on top of the branch's current commit. The commit is made from the branch's own tree, so
 * files the project does not have (a README from the first commit, say) are kept; files it has replace theirs.
 */
export async function pushFiles(
  token: string,
  repoFullName: string,
  branch: string,
  files: Readonly<Record<string, string>>,
  message: string,
  fetcher: Fetcher = fetch
): Promise<{ commitSha: string; files: number }> {
  const entries = Object.entries(files);
  if (!entries.length) throw new GithubFetchError('the project has no files to push');
  if (entries.length > MAX_PUSH_FILES) throw new GithubFetchError(`the project has ${entries.length} files; at most ${MAX_PUSH_FILES} can be pushed at once`);
  const bytes = entries.reduce((n, [, content]) => n + Buffer.byteLength(content, 'utf8'), 0);
  if (bytes > MAX_PUSH_BYTES) throw new GithubFetchError(`the project is ${Math.round(bytes / 1e6)} MB; at most ${MAX_PUSH_BYTES / 1e6} MB can be pushed at once`);
  const tree = entries.map(([p, content]) => ({ path: safeRepoPath(p), mode: '100644', type: 'blob', content }));

  const ref = await call<{ object: { sha: string } }>(fetcher, token, 'GET', `/repos/${repoFullName}/git/ref/heads/${branch}`, `reading branch ${branch}`);
  const head = ref.object.sha;
  const commit = await call<{ tree: { sha: string } }>(fetcher, token, 'GET', `/repos/${repoFullName}/git/commits/${head}`, 'reading the first commit');
  const newTree = await call<{ sha: string }>(fetcher, token, 'POST', `/repos/${repoFullName}/git/trees`, 'writing the files', { base_tree: commit.tree.sha, tree });
  const newCommit = await call<{ sha: string }>(fetcher, token, 'POST', `/repos/${repoFullName}/git/commits`, 'writing the commit', {
    message,
    tree: newTree.sha,
    parents: [head],
  });
  await call(fetcher, token, 'PATCH', `/repos/${repoFullName}/git/refs/heads/${branch}`, `updating branch ${branch}`, { sha: newCommit.sha, force: false });
  return { commitSha: newCommit.sha, files: entries.length };
}

export function oauthRedirect(outcome: { ok: true } | { ok: false; reason: string }, env: NodeJS.ProcessEnv = process.env): string {
  const base = `${publicWebUrl(env)}/github`;
  return outcome.ok ? `${base}?github=connected` : `${base}?github_error=${encodeURIComponent(outcome.reason)}`;
}
