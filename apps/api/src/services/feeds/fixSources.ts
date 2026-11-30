/**
 * The two network edges of PATCHLENS (Phase 2, WP-2.1, T-P2-ADV-04): GitHub, for a fix commit and the
 * file before it, and the Python sidecar, which says which function each changed line sits in.
 *
 * Both are used only by `npm run feeds:import -- --only fixes --download`. Nothing here runs in a
 * scan. A GitHub rate limit is its own error so the import can stop cleanly instead of failing one
 * advisory after another.
 */
import type { PatchlensDeps } from './patchlens';

const GITHUB_TIMEOUT_MS = 20_000;
const SIDECAR_TIMEOUT_MS = 60_000;

export class GitHubLimitError extends Error {
  constructor(url: string, status: number) {
    super(`GitHub answered ${status} for ${url}: the rate limit may be reached (set GITHUB_TOKEN to raise it)`);
    this.name = 'GitHubLimitError';
  }
}

export function githubDeps(token: string | null): Pick<PatchlensDeps, 'getJson' | 'getText'> {
  const headers = (accept: string): Record<string, string> => ({
    accept,
    'user-agent': 'spectra-feeds',
    'x-github-api-version': '2022-11-28',
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  });
  return {
    async getJson(url) {
      const res = await fetch(url, { headers: headers('application/vnd.github+json'), signal: AbortSignal.timeout(GITHUB_TIMEOUT_MS) });
      if (res.status === 403 || res.status === 429) throw new GitHubLimitError(url, res.status);
      if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
      return res.json();
    },
    async getText(owner, repo, sha, filePath) {
      const encoded = filePath.split('/').map(encodeURIComponent).join('/');
      const url = `https://api.github.com/repos/${owner}/${repo}/contents/${encoded}?ref=${sha}`;
      const res = await fetch(url, { headers: headers('application/vnd.github.raw'), signal: AbortSignal.timeout(GITHUB_TIMEOUT_MS) });
      if (res.status === 404) return null;
      if (res.status === 403 || res.status === 429) throw new GitHubLimitError(url, res.status);
      if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
      return res.text();
    },
  };
}

/** The sidecar's /v1/reach/diff-symbols: the enclosing function of each line, in the file as given. */
export function sidecarLineMapper(url: string, token: string | null): PatchlensDeps['mapLines'] {
  return async (source, lines) => {
    const res = await fetch(`${url}/v1/reach/diff-symbols`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify({ source, lines }),
      signal: AbortSignal.timeout(SIDECAR_TIMEOUT_MS),
    });
    if (!res.ok) throw new Error(`the sidecar answered ${res.status} to diff-symbols`);
    const body = (await res.json()) as { results?: Array<{ line: number; qualname: string | null }> };
    return body.results ?? [];
  };
}
