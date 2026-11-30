/**
 * Fetching a connected repository at one commit (Phase 1, WP-1.7).
 *
 * The App's JWT is exchanged for an installation token that can read only this repository, the branch
 * is resolved to a commit, and the tarball for that commit is streamed to disk under the archive size
 * limit, then unpacked with the same rules as an upload. The token is used for these requests only and
 * is never written anywhere.
 */
import fs from 'node:fs';
import path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createAppJwt, installationTokenBody, tarballUrl, type AppCredentials } from './app';
import { resolveAppCredentials } from './appConfig';
import { safeExtract } from '../scan/safeExtract';
import { limitsFromEnv, UnsafeArchiveError } from '../scan/limits';

const API = 'https://api.github.com';
const TIMEOUT_MS = 30_000;
const DOWNLOAD_TIMEOUT_MS = 10 * 60_000;

export type Fetcher = typeof fetch;

export const NOT_CONFIGURED = 'the GitHub App is not configured on this server: create it from the GitHub page, or set GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY';

export class GithubFetchError extends Error {
  constructor(message: string, readonly status: number | null = null) {
    super(message);
    this.name = 'GithubFetchError';
  }
}

export interface FetchSnapshotInput {
  repoFullName: string;
  installationId: string;
  /** A commit to fetch exactly. When absent, `branch` is resolved to its newest commit. */
  commitSha?: string | null;
  branch?: string | null;
  /** The folder the repository's files end up in; replaced as a whole. */
  dest: string;
}

export interface FetchSnapshotResult {
  commitSha: string;
  files: number;
  bytes: number;
  skipped: number;
}

export function headers(token: string, bearer: 'Bearer' | 'token' = 'Bearer'): Record<string, string> {
  return {
    authorization: `${bearer} ${token}`,
    accept: 'application/vnd.github+json',
    'x-github-api-version': '2022-11-28',
    'user-agent': 'spectra-remediate',
  };
}

export async function failure(res: Response, what: string): Promise<GithubFetchError> {
  let detail = '';
  try {
    const body = (await res.json()) as { message?: string };
    if (typeof body?.message === 'string') detail = `: ${body.message.slice(0, 200)}`;
  } catch {
    // not JSON
  }
  return new GithubFetchError(`${what} failed with HTTP ${res.status}${detail}`, res.status);
}

export const READ_PERMISSIONS: Record<string, 'read' | 'write'> = { contents: 'read', metadata: 'read' };

/** An installation token for this one repository, with these permissions and no others (by default: read only). */
export async function installationToken(
  credentials: AppCredentials,
  installationId: string,
  repoFullName: string,
  fetcher: Fetcher = fetch,
  permissions: Record<string, 'read' | 'write'> = READ_PERMISSIONS
): Promise<string> {
  if (!/^\d+$/.test(installationId)) throw new GithubFetchError(`installation id must be a number, not ${JSON.stringify(installationId)}`);
  const repoName = repoFullName.split('/')[1];
  if (!repoName) throw new GithubFetchError(`not a repository name: ${repoFullName}`);
  const body = installationTokenBody({ installationId, repositories: [repoName], permissions });
  const res = await fetcher(`${API}/app/installations/${installationId}/access_tokens`, {
    method: 'POST',
    headers: { ...headers(createAppJwt(credentials)), 'content-type': 'application/json' },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw await failure(res, 'asking GitHub for an installation token');
  const json = (await res.json()) as { token?: string };
  if (typeof json.token !== 'string' || !json.token) throw new GithubFetchError('GitHub returned no installation token');
  return json.token;
}

/** The newest commit on a branch. */
export async function resolveCommit(token: string, repoFullName: string, branch: string, fetcher: Fetcher = fetch): Promise<string> {
  const res = await fetcher(`${API}/repos/${repoFullName}/commits/${encodeURIComponent(branch)}`, {
    headers: headers(token),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw await failure(res, `reading branch ${branch} of ${repoFullName}`);
  const json = (await res.json()) as { sha?: string };
  if (typeof json.sha !== 'string' || !/^[0-9a-f]{40}$/.test(json.sha)) throw new GithubFetchError(`GitHub returned no commit for ${branch}`);
  return json.sha;
}

/** Stream a response body to a file, refusing it once it passes `maxBytes`. */
async function download(res: Response, file: string, maxBytes: number): Promise<void> {
  const declared = Number(res.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new UnsafeArchiveError('archive_too_large', `the repository tarball is larger than ${maxBytes} bytes`);
  }
  if (!res.body) throw new GithubFetchError('GitHub sent an empty tarball');
  let seen = 0;
  const body = Readable.fromWeb(res.body as import('node:stream/web').ReadableStream<Uint8Array>);
  body.on('data', (chunk: Buffer) => {
    seen += chunk.length;
    if (seen > maxBytes) body.destroy(new UnsafeArchiveError('archive_too_large', `the repository tarball is larger than ${maxBytes} bytes`));
  });
  await pipeline(body, fs.createWriteStream(file, { flags: 'wx', mode: 0o600 }));
}

/** Fetch the repository at a commit into `dest`. The previous contents of `dest` are replaced only when this succeeds. */
export async function fetchSnapshot(input: FetchSnapshotInput, fetcher: Fetcher = fetch, given?: AppCredentials | null): Promise<FetchSnapshotResult> {
  const credentials = given === undefined ? await resolveAppCredentials() : given;
  if (!credentials) throw new GithubFetchError(NOT_CONFIGURED);
  const token = await installationToken(credentials, input.installationId, input.repoFullName, fetcher);
  const commitSha = input.commitSha && /^[0-9a-f]{40}$/.test(input.commitSha) ? input.commitSha : await resolveCommit(token, input.repoFullName, input.branch || 'main', fetcher);

  const limits = limitsFromEnv();
  // Next to the destination, so the final rename never crosses filesystems.
  fs.mkdirSync(path.dirname(input.dest), { recursive: true });
  const work = fs.mkdtempSync(path.join(path.dirname(input.dest), '.fetch-'));
  try {
    const res = await fetcher(tarballUrl(input.repoFullName, commitSha), { headers: headers(token), redirect: 'follow', signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS) });
    if (!res.ok) throw await failure(res, `downloading ${input.repoFullName} at ${commitSha.slice(0, 7)}`);
    const archive = path.join(work, 'repo.tar.gz');
    await download(res, archive, limits.maxArchiveBytes);

    const unpacked = path.join(work, 'unpacked');
    const result = await safeExtract(archive, unpacked, limits);
    const root = result.rootPrefix ? path.join(unpacked, result.rootPrefix) : unpacked;

    fs.rmSync(input.dest, { recursive: true, force: true });
    fs.renameSync(root, input.dest);
    return { commitSha, files: result.files, bytes: result.bytes, skipped: result.skipped };
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}
