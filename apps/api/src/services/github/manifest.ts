/**
 * Creating this deployment's GitHub App from the console (GitHub's App manifest flow).
 *
 * The console posts a manifest to GitHub; the person confirms on github.com; GitHub sends the browser back
 * with a one-time code, and the code is exchanged here for the App's id, private key, client secret and
 * webhook secret, which are stored sealed. Nobody copies a key by hand, and the key never reaches a browser.
 * The state is signed for the tenant and user who started it and lasts ten minutes, so a code cannot be
 * planted by someone else.
 */
import crypto from 'node:crypto';
import { secretKey } from '../secrets/box';
import { APP_EVENTS, APP_PERMISSIONS } from '../github';
import { isLocalUrl, publicApiUrl, publicWebUrl, type StoredApp } from './appConfig';
import { GithubFetchError, type Fetcher } from './fetch';

const STATE_TTL_MS = 10 * 60_000;
const API = 'https://api.github.com';
/** Never called: the webhook it names is created switched off. It only has to be an address GitHub accepts. */
const PLACEHOLDER_HOOK_URL = 'https://example.com/spectra-webhook-not-used';

export interface AppManifest {
  name: string;
  url: string;
  description: string;
  hook_attributes: { url: string; active: boolean };
  redirect_url: string;
  callback_urls: string[];
  setup_url: string;
  setup_on_update: boolean;
  request_oauth_on_install: boolean;
  public: boolean;
  default_permissions: Record<string, string>;
  default_events: string[];
}

export function buildManifest(opts: { name?: string; env?: NodeJS.ProcessEnv } = {}): AppManifest {
  const env = opts.env ?? process.env;
  const api = publicApiUrl(env);
  const web = publicWebUrl(env);
  const name = (opts.name?.trim() || `SPECTRA Remediate ${crypto.randomBytes(3).toString('hex')}`).slice(0, 34);
  return {
    name,
    url: web,
    description: 'Scans connected repositories and opens human-approved, verified fix pull requests. Never merges, never pushes to the default branch.',
    // GitHub needs a webhook address in the manifest, and rejects one it cannot reach over the internet (localhost)
    // even when the webhook is off. A local server therefore sends a placeholder address, switched off; pull
    // requests are refreshed on request instead. Edit the webhook in the App's settings once there is a public API.
    hook_attributes: isLocalUrl(api) ? { url: PLACEHOLDER_HOOK_URL, active: false } : { url: `${api}/webhooks/github`, active: true },
    redirect_url: `${web}/github/app-created`,
    callback_urls: [`${web}/github`],
    setup_url: `${web}/github`,
    setup_on_update: true,
    request_oauth_on_install: true,
    public: false,
    default_permissions: { ...APP_PERMISSIONS },
    default_events: [...APP_EVENTS],
  };
}

/** Where the manifest form is posted: the person's own account, or an organisation they administer. */
export function manifestPostUrl(state: string, organization?: string | null): string {
  if (organization && !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(organization)) throw new GithubFetchError(
      `"${organization}" is not a GitHub organisation login. Use the part after github.com/ (letters, digits and hyphens, no spaces), e.g. acme-corp, or leave it blank to create the App on your own account.`
    );
  const base = organization ? `https://github.com/organizations/${organization}/settings/apps/new` : 'https://github.com/settings/apps/new';
  return `${base}?state=${encodeURIComponent(state)}`;
}

function hmac(data: string): string {
  return crypto.createHmac('sha256', secretKey()).update(`spectra.github-manifest.${data}`).digest('base64url');
}

export function signState(tenantId: string, userId: string, now = Date.now()): string {
  const body = Buffer.from(JSON.stringify({ t: tenantId, u: userId, e: now + STATE_TTL_MS, n: crypto.randomBytes(8).toString('hex') })).toString('base64url');
  return `${body}.${hmac(body)}`;
}

/** The state is genuine, unexpired, and was started by this tenant and user. Throws with the reason otherwise. */
export function verifyState(state: string, tenantId: string, userId: string, now = Date.now()): void {
  const [body, sig] = String(state ?? '').split('.');
  if (!body || !sig) throw new GithubFetchError('the setup link is malformed: start again from the GitHub page');
  const expected = hmac(body);
  if (sig.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) {
    throw new GithubFetchError('the setup link was not issued by this server: start again from the GitHub page');
  }
  let claims: { t?: string; u?: string; e?: number };
  try {
    claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    throw new GithubFetchError('the setup link is malformed: start again from the GitHub page');
  }
  if (typeof claims.e !== 'number' || claims.e < now) throw new GithubFetchError('the setup link has expired: start again from the GitHub page');
  if (claims.t !== tenantId || claims.u !== userId) throw new GithubFetchError('the setup link was started by someone else');
}

/** Exchange GitHub's one-time code for the App it just created. */
export async function convertManifestCode(code: string, fetcher: Fetcher = fetch): Promise<StoredApp & { name: string; owner: string | null }> {
  if (!/^[A-Za-z0-9_-]{8,128}$/.test(code)) throw new GithubFetchError('GitHub sent back a code that is not valid');
  const res = await fetcher(`${API}/app-manifests/${code}/conversions`, {
    method: 'POST',
    headers: { accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'user-agent': 'spectra-remediate' },
    signal: AbortSignal.timeout(30_000),
  });
  if (!res.ok) {
    let detail = '';
    try {
      const b = (await res.json()) as { message?: string };
      if (b?.message) detail = `: ${String(b.message).slice(0, 200)}`;
    } catch {
      // not JSON
    }
    throw new GithubFetchError(`GitHub refused the App code with HTTP ${res.status}${detail}. Codes last an hour and work once`, res.status);
  }
  const j = (await res.json()) as Record<string, unknown>;
  const str = (k: string) => (typeof j[k] === 'string' ? (j[k] as string) : '');
  const id = j.id;
  if ((typeof id !== 'number' && typeof id !== 'string') || !str('pem') || !str('client_id') || !str('slug')) {
    throw new GithubFetchError('GitHub returned an App without its id, key or client id');
  }
  const owner = (j.owner as { login?: string } | undefined)?.login ?? null;
  return {
    appId: String(id),
    slug: str('slug'),
    name: str('name'),
    owner,
    clientId: str('client_id'),
    clientSecret: str('client_secret'),
    privateKey: str('pem'),
    webhookSecret: str('webhook_secret'),
    htmlUrl: str('html_url') || `https://github.com/apps/${str('slug')}`,
  };
}
