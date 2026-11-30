/**
 * Opening a delivered, approved fix as a pull request (GitHubPrClient).
 *
 * The fixed files become one commit on a new `aise/fix/<id>` branch whose parent is the commit the project
 * was downloaded at, so the diff is exactly the delivered change. Then a pull request into the default branch
 * is opened for a person to review. This never pushes to the default branch and never merges: the token it
 * asks for can write contents, and the only ref it ever writes is a branch under aise/fix/.
 * Opening the same fix again finds the branch and pull request it already made.
 */
import { failure, GithubFetchError, headers, installationToken, type Fetcher } from './fetch';
import type { AppCredentials } from './app';

const API = 'https://api.github.com';
const TIMEOUT_MS = 30_000;
const BODY_LIMIT = 60_000;

export const PR_PERMISSIONS: Record<string, 'read' | 'write'> = { contents: 'write', pull_requests: 'write', metadata: 'read' };
export const FIX_BRANCH = /^aise\/fix\/[A-Za-z0-9_-]{4,64}$/;

export interface FixFile {
  path: string;
  content: string;
}

export interface OpenFixPrInput {
  repoFullName: string;
  installationId: string;
  /** The commit the fix was made against. */
  baseSha: string;
  /** The branch the pull request asks to merge into; null asks GitHub for the default branch. */
  baseBranch: string | null;
  branch: string;
  title: string;
  body: string;
  commitMessage: string;
  files: FixFile[];
}

export interface PullRequestState {
  number: number;
  url: string;
  branch: string;
  headSha: string;
  baseBranch: string;
  state: 'open' | 'merged' | 'closed';
  mergedAt: string | null;
  closedAt: string | null;
}

export interface OpenFixPrResult extends PullRequestState {
  reused: boolean;
}

function stateOf(pr: { state?: string; merged?: boolean; merged_at?: string | null }): PullRequestState['state'] {
  if (pr.merged || pr.merged_at) return 'merged';
  return pr.state === 'open' ? 'open' : 'closed';
}

type RawPr = { number: number; html_url: string; state: string; merged?: boolean; merged_at: string | null; closed_at: string | null; head: { ref: string; sha: string }; base: { ref: string } };

function toState(pr: RawPr): PullRequestState {
  return {
    number: pr.number,
    url: pr.html_url,
    branch: pr.head.ref,
    headSha: pr.head.sha,
    baseBranch: pr.base.ref,
    state: stateOf(pr),
    mergedAt: pr.merged_at ?? null,
    closedAt: pr.closed_at ?? null,
  };
}

function safePath(p: string): string {
  const unified = p.replace(/\\/g, '/');
  if (!unified || unified.startsWith('/') || unified.split('/').some((s) => s === '..' || s === '' || s === '.git')) {
    throw new GithubFetchError(`refusing to write ${JSON.stringify(p)} into a repository`);
  }
  return unified;
}

export class GitHubPrClient {
  constructor(
    private readonly app: AppCredentials,
    private readonly fetcher: Fetcher = fetch
  ) {}

  private async call<T>(token: string, method: string, path: string, what: string, body?: unknown, okStatuses: number[] = []): Promise<{ status: number; json: T | null }> {
    const res = await this.fetcher(`${API}${path}`, {
      method,
      headers: { ...headers(token), ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (okStatuses.includes(res.status)) return { status: res.status, json: null };
    if (!res.ok) throw await failure(res, what);
    return { status: res.status, json: (await res.json()) as T };
  }

  async open(input: OpenFixPrInput): Promise<OpenFixPrResult> {
    const repo = input.repoFullName;
    if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) throw new GithubFetchError(`not a repository name: ${repo}`);
    if (!FIX_BRANCH.test(input.branch)) throw new GithubFetchError(`a fix branch must be named aise/fix/<id>, not ${input.branch}`);
    if (!/^[0-9a-f]{40}$/.test(input.baseSha)) throw new GithubFetchError(`not a commit: ${input.baseSha}`);
    if (!input.files.length) throw new GithubFetchError('a fix with no files has nothing to open');
    const files = input.files.map((f) => ({ path: safePath(f.path), content: f.content }));

    const token = await installationToken(this.app, input.installationId, repo, this.fetcher, PR_PERMISSIONS);

    let baseBranch = input.baseBranch;
    if (!baseBranch) {
      const info = await this.call<{ default_branch: string }>(token, 'GET', `/repos/${repo}`, `reading ${repo}`);
      baseBranch = info.json!.default_branch;
    }
    if (input.branch === baseBranch) throw new GithubFetchError('refusing to write to the default branch');

    const owner = repo.split('/')[0];
    const existingPrs = await this.call<RawPr[]>(
      token,
      'GET',
      `/repos/${repo}/pulls?state=all&head=${encodeURIComponent(`${owner}:${input.branch}`)}&per_page=5`,
      'looking for an earlier pull request for this fix'
    );
    const earlier = existingPrs.json?.[0];
    if (earlier) return { ...toState(earlier), reused: true };

    const ref = await this.call<{ object: { sha: string } }>(token, 'GET', `/repos/${repo}/git/ref/heads/${input.branch}`, 'reading the fix branch', undefined, [404]);
    let headSha = ref.json?.object.sha ?? null;
    if (!headSha) {
      const base = await this.call<{ tree: { sha: string } }>(token, 'GET', `/repos/${repo}/git/commits/${input.baseSha}`, `reading commit ${input.baseSha.slice(0, 7)}`);
      const tree = await this.call<{ sha: string }>(token, 'POST', `/repos/${repo}/git/trees`, 'writing the fixed files', {
        base_tree: base.json!.tree.sha,
        tree: files.map((f) => ({ path: f.path, mode: '100644', type: 'blob', content: f.content })),
      });
      const commit = await this.call<{ sha: string }>(token, 'POST', `/repos/${repo}/git/commits`, 'writing the fix commit', {
        message: input.commitMessage,
        tree: tree.json!.sha,
        parents: [input.baseSha],
      });
      headSha = commit.json!.sha;
      await this.call(token, 'POST', `/repos/${repo}/git/refs`, 'creating the fix branch', { ref: `refs/heads/${input.branch}`, sha: headSha });
    }

    const body = input.body.length > BODY_LIMIT ? `${input.body.slice(0, BODY_LIMIT)}\n\n_The change log is longer than GitHub allows here; the full one is in the delivery._` : input.body;
    const pr = await this.call<RawPr>(token, 'POST', `/repos/${repo}/pulls`, 'opening the pull request', {
      title: input.title.slice(0, 250),
      head: input.branch,
      base: baseBranch,
      body,
    });
    return { ...toState(pr.json!), reused: Boolean(ref.json) };
  }

  /** The pull request as GitHub has it now: open, merged, or closed without merging. */
  async read(repoFullName: string, installationId: string, number: number): Promise<PullRequestState> {
    if (!/^[\w.-]+\/[\w.-]+$/.test(repoFullName)) throw new GithubFetchError(`not a repository name: ${repoFullName}`);
    const token = await installationToken(this.app, installationId, repoFullName, this.fetcher, { pull_requests: 'read', metadata: 'read' });
    const pr = await this.call<RawPr>(token, 'GET', `/repos/${repoFullName}/pulls/${Number(number)}`, `reading pull request #${number}`);
    return toState(pr.json!);
  }
}
