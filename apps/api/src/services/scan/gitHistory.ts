/**
 * Reading a repository's history for secrets (Phase 1, WP-1.3).
 *
 * A key deleted in the latest commit still works until somebody rotates it, so onboarding looks at
 * the whole history once and later scans look only at the new commits. Git runs in the trusted
 * runner, never in the analysis step, and only ever reads: no checkout, no hooks, no remotes.
 */
import { spawnSync } from 'node:child_process';
import type { SecretScanInput } from './secrets';

export interface HistoryOptions {
  /** Only look at commits after this one, for a repository that has been scanned before. */
  sinceCommit?: string;
  maxCommits?: number;
  maxBytes?: number;
  timeoutMs?: number;
}

export interface HistoryResult {
  inputs: SecretScanInput[];
  commits: number;
  truncated: boolean;
  available: boolean;
}

function git(repoDir: string, args: string[], timeoutMs: number, maxBuffer: number) {
  return spawnSync('git', ['--no-pager', ...args], {
    cwd: repoDir,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer,
    // Nothing in a customer repository should be able to ask us a question or fetch anything.
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1', GIT_CONFIG_NOSYSTEM: '1' },
  });
}

/**
 * Added lines from the history, as inputs for the secret scanner. Only additions matter: a line
 * that was removed was added by an earlier commit, which this already saw.
 */
export function readHistory(repoDir: string, options: HistoryOptions = {}): HistoryResult {
  const maxCommits = options.maxCommits ?? 2000;
  const maxBytes = options.maxBytes ?? 64 * 1024 ** 2;
  const timeoutMs = options.timeoutMs ?? 120_000;

  const range = options.sinceCommit ? `${options.sinceCommit}..HEAD` : 'HEAD';
  const result = git(
    repoDir,
    ['log', '--no-merges', `--max-count=${maxCommits}`, '--format=%x00commit %H', '--unified=0', '-p', range],
    timeoutMs,
    maxBytes
  );

  if (result.error || result.status !== 0 || typeof result.stdout !== 'string') {
    return { inputs: [], commits: 0, truncated: false, available: false };
  }

  const inputs: SecretScanInput[] = [];
  let commitSha = '';
  let path = '';
  let buffer: string[] = [];
  let commits = 0;

  const flush = () => {
    if (buffer.length && path && commitSha) {
      inputs.push({ path, content: buffer.join('\n'), commitSha, fromHistory: true });
    }
    buffer = [];
  };

  for (const line of result.stdout.split('\n')) {
    if (line.startsWith('\0commit ')) {
      flush();
      commitSha = line.slice('\0commit '.length).trim();
      commits += 1;
      path = '';
      continue;
    }
    if (line.startsWith('+++ b/')) {
      flush();
      path = line.slice('+++ b/'.length).trim();
      continue;
    }
    if (line.startsWith('+') && !line.startsWith('+++')) {
      buffer.push(line.slice(1));
    }
  }
  flush();

  return { inputs, commits, truncated: Boolean(result.stdout.length >= maxBytes), available: true };
}

/** Is this directory a git repository we can read? */
export function isGitRepository(repoDir: string): boolean {
  const result = git(repoDir, ['rev-parse', '--is-inside-work-tree'], 10_000, 1024 * 64);
  return result.status === 0 && String(result.stdout).trim() === 'true';
}
