/**
 * Proving who installed the App before an installation is tied to a tenant.
 *
 * An installation id is a public number: anyone could type someone else's. With "request user authorization
 * during installation" on, GitHub sends the person back with a one-time OAuth code. It is exchanged for a
 * user token, the token lists the installations that person can reach, and only an installation in that list
 * is recorded. The user token is revoked straight after and never stored.
 */
import { createAppJwt, type AppCredentials } from './app';
import { failure, GithubFetchError, headers, type Fetcher } from './fetch';

const API = 'https://api.github.com';
const TIMEOUT_MS = 30_000;

export interface OAuthApp extends AppCredentials {
  clientId?: string;
  clientSecret: string | null;
}

export interface VerifiedInstallation {
  installationId: string;
  accountLogin: string | null;
  accountType: string | null;
}

async function exchangeCode(app: OAuthApp, code: string, fetcher: Fetcher): Promise<string> {
  const res = await fetcher('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { accept: 'application/json', 'content-type': 'application/json', 'user-agent': 'spectra-remediate' },
    body: JSON.stringify({ client_id: app.clientId, client_secret: app.clientSecret, code }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw await failure(res, 'exchanging the GitHub sign-in code');
  const j = (await res.json()) as { access_token?: string; error?: string; error_description?: string };
  if (!j.access_token) throw new GithubFetchError(`GitHub did not accept the sign-in code: ${j.error_description || j.error || 'no token returned'}`, 401);
  return j.access_token;
}

async function revoke(app: OAuthApp, userToken: string, fetcher: Fetcher): Promise<void> {
  try {
    await fetcher(`${API}/applications/${app.clientId}/token`, {
      method: 'DELETE',
      headers: {
        authorization: `Basic ${Buffer.from(`${app.clientId}:${app.clientSecret}`).toString('base64')}`,
        accept: 'application/vnd.github+json',
        'content-type': 'application/json',
        'user-agent': 'spectra-remediate',
      },
      body: JSON.stringify({ access_token: userToken }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch {
    // The token expires on its own in eight hours; failing to revoke it early must not fail the claim.
  }
}

/** The installation, if the person behind this OAuth code can reach it. Throws with the reason otherwise. */
export async function verifyInstallationOwner(app: OAuthApp, code: string, installationId: string, fetcher: Fetcher = fetch): Promise<VerifiedInstallation> {
  if (!/^\d+$/.test(installationId)) throw new GithubFetchError(`installation id must be a number, not ${JSON.stringify(installationId)}`);
  if (!app.clientId || !app.clientSecret) throw new GithubFetchError('this App has no client secret, so who installed it cannot be checked: enter the installation manually');
  if (!/^[A-Za-z0-9_-]{4,128}$/.test(code)) throw new GithubFetchError('GitHub sent back a sign-in code that is not valid');

  const userToken = await exchangeCode(app, code, fetcher);
  try {
    for (let page = 1; page <= 10; page++) {
      const res = await fetcher(`${API}/user/installations?per_page=100&page=${page}`, { headers: headers(userToken), signal: AbortSignal.timeout(TIMEOUT_MS) });
      if (!res.ok) throw await failure(res, 'listing your GitHub App installations');
      const j = (await res.json()) as { installations?: Array<{ id: number; account?: { login?: string; type?: string } }> };
      const list = j.installations ?? [];
      const hit = list.find((i) => String(i.id) === installationId);
      if (hit) return { installationId, accountLogin: hit.account?.login ?? null, accountType: hit.account?.type ?? null };
      if (list.length < 100) break;
    }
    throw new GithubFetchError('the GitHub account that signed in cannot reach this installation, so it was not connected', 403);
  } finally {
    await revoke(app, userToken, fetcher);
  }
}

export interface InstallationRepo {
  fullName: string;
  private: boolean;
  defaultBranch: string;
  htmlUrl: string;
}

/** The repositories an installation was given, read with a metadata-only installation token. */
export async function listInstallationRepos(app: AppCredentials, installationId: string, fetcher: Fetcher = fetch): Promise<InstallationRepo[]> {
  if (!/^\d+$/.test(installationId)) throw new GithubFetchError(`installation id must be a number, not ${JSON.stringify(installationId)}`);
  const tokenRes = await fetcher(`${API}/app/installations/${installationId}/access_tokens`, {
    method: 'POST',
    headers: { ...headers(createAppJwt(app)), 'content-type': 'application/json' },
    body: JSON.stringify({ permissions: { metadata: 'read' } }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!tokenRes.ok) throw await failure(tokenRes, 'asking GitHub for an installation token');
  const token = ((await tokenRes.json()) as { token?: string }).token;
  if (!token) throw new GithubFetchError('GitHub returned no installation token');

  const repos: InstallationRepo[] = [];
  for (let page = 1; page <= 10; page++) {
    const res = await fetcher(`${API}/installation/repositories?per_page=100&page=${page}`, { headers: headers(token), signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (!res.ok) throw await failure(res, 'listing the repositories of this installation');
    const j = (await res.json()) as { repositories?: Array<{ full_name: string; private: boolean; default_branch: string; html_url: string }> };
    const list = j.repositories ?? [];
    for (const r of list) repos.push({ fullName: r.full_name, private: Boolean(r.private), defaultBranch: r.default_branch || 'main', htmlUrl: r.html_url });
    if (list.length < 100) break;
  }
  return repos;
}
