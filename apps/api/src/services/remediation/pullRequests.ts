/**
 * Delivered fixes as GitHub pull requests, and how many of them get merged.
 *
 * Only a delivery can become a pull request: it was approved before it was generated and every fix in it
 * passed its proof, and the pull request carries that record (the change log) as its description. The merge
 * rate counts what people did with those pull requests on GitHub, which is the number that says whether the
 * fixes were worth opening.
 */
import fs from 'node:fs';
import { nanoid } from 'nanoid';
import { exec, q, q1 } from '../../db/client';
import { writeAudit } from '../audit';
import { resolveAppCredentials } from '../github/appConfig';
import { GithubFetchError, NOT_CONFIGURED, type Fetcher } from '../github/fetch';
import { GitHubPrClient, type PullRequestState } from '../github/pr';
import { CHANGELOG_NAME } from './deliveryService';
import { WorkflowError } from './errors';
import { ProjectWorkspace } from './workspace';

export interface FixPullRequestView {
  id: string;
  projectId: string;
  /** Null for a pull request opened from one finding rather than a delivery. */
  sessionId: string | null;
  deliveryId: string;
  findingId: string | null;
  repoFullName: string;
  number: number;
  url: string;
  branch: string;
  headSha: string;
  state: 'open' | 'merged' | 'closed';
  openedAt: string;
  mergedAt: string | null;
  closedAt: string | null;
  acceptedWithoutEdits: boolean | null;
}

interface Row {
  id: string;
  project_id: string;
  session_id: string | null;
  delivery_id: string;
  finding_id: string | null;
  repo_full_name: string;
  number: number;
  url: string;
  branch: string;
  head_sha: string;
  state: 'open' | 'merged' | 'closed';
  opened_at: string;
  merged_at: string | null;
  closed_at: string | null;
  accepted_without_edits: boolean | null;
}

const COLUMNS = 'id, project_id, session_id, delivery_id, finding_id, repo_full_name, number, url, branch, head_sha, state, opened_at, merged_at, closed_at, accepted_without_edits';

function view(r: Row): FixPullRequestView {
  return {
    id: r.id,
    projectId: r.project_id,
    sessionId: r.session_id,
    deliveryId: r.delivery_id,
    findingId: r.finding_id,
    repoFullName: r.repo_full_name,
    number: Number(r.number),
    url: r.url,
    branch: r.branch,
    headSha: r.head_sha,
    state: r.state,
    openedAt: r.opened_at,
    mergedAt: r.merged_at,
    closedAt: r.closed_at,
    acceptedWithoutEdits: r.accepted_without_edits ?? null,
  };
}

export function asWorkflowError(error: unknown): never {
  if (error instanceof WorkflowError) throw error;
  if (error instanceof GithubFetchError) {
    const status = error.status === null ? 400 : error.status === 401 || error.status === 403 ? 403 : 502;
    throw new WorkflowError(status, 'GITHUB_REFUSED', `GitHub: ${error.message}`);
  }
  throw error;
}

export async function client(fetcher?: Fetcher): Promise<GitHubPrClient> {
  const app = await resolveAppCredentials();
  if (!app) throw new WorkflowError(400, 'GITHUB_NOT_CONFIGURED', NOT_CONFIGURED);
  return new GitHubPrClient(app, fetcher);
}

export async function pullRequestForDelivery(tenantId: string, deliveryId: string): Promise<FixPullRequestView | null> {
  const row = await q1<Row>(`SELECT ${COLUMNS} FROM fix_pull_requests WHERE tenant_id = $1 AND delivery_id = $2`, [tenantId, deliveryId]);
  return row ? view(row) : null;
}

export async function pullRequestByUrl(tenantId: string, url: string): Promise<FixPullRequestView | null> {
  const row = await q1<Row>(`SELECT ${COLUMNS} FROM fix_pull_requests WHERE tenant_id = $1 AND url = $2`, [tenantId, url]);
  return row ? view(row) : null;
}

export async function listPullRequests(tenantId: string, projectId?: string | null): Promise<FixPullRequestView[]> {
  const rows = projectId
    ? await q<Row>(`SELECT ${COLUMNS} FROM fix_pull_requests WHERE tenant_id = $1 AND project_id = $2 ORDER BY opened_at DESC LIMIT 200`, [tenantId, projectId])
    : await q<Row>(`SELECT ${COLUMNS} FROM fix_pull_requests WHERE tenant_id = $1 ORDER BY opened_at DESC LIMIT 200`, [tenantId]);
  return rows.map(view);
}

/** Open the session's delivery as a pull request. Opening it again returns the same one. */
export async function openPullRequest(
  tenantId: string,
  userId: string,
  sessionId: string,
  requestedDeliveryId: string | null,
  fetcher?: Fetcher
): Promise<{ pullRequest: FixPullRequestView; reused: boolean }> {
  const session = await q1<{ id: string; project_id: string; stage: string; current_delivery_id: string | null; approved_at: string | null }>(
    'SELECT id, project_id, stage, current_delivery_id, approved_at FROM remediation_sessions WHERE id = $1 AND tenant_id = $2',
    [sessionId, tenantId]
  );
  if (!session) throw new WorkflowError(404, 'SESSION_NOT_FOUND', 'No analysis with this id.');
  if (session.stage !== 'delivered' || !session.current_delivery_id) {
    throw new WorkflowError(409, 'NOT_DELIVERED', 'Approve, generate and deliver the fixes before opening a pull request.');
  }
  const deliveryId = requestedDeliveryId || session.current_delivery_id;
  if (deliveryId !== session.current_delivery_id) {
    throw new WorkflowError(409, 'OUTDATED_DELIVERY', 'Only the newest delivery of this analysis can be opened as a pull request.');
  }

  const existing = await pullRequestForDelivery(tenantId, deliveryId);
  if (existing) return { pullRequest: existing, reused: true };

  const bundle = await q1<{ files_changed_json: string }>('SELECT files_changed_json FROM fix_bundles WHERE id = $1 AND tenant_id = $2 AND project_id = $3', [
    deliveryId,
    tenantId,
    session.project_id,
  ]);
  if (!bundle) throw new WorkflowError(404, 'DELIVERY_NOT_FOUND', 'This delivery is no longer recorded.');

  const project = await q1<{
    name: string;
    github_repo_full_name: string | null;
    github_installation_id: string | null;
    default_branch: string | null;
    github_synced_commit: string | null;
  }>('SELECT name, github_repo_full_name, github_installation_id, default_branch, github_synced_commit FROM projects WHERE id = $1 AND tenant_id = $2', [
    session.project_id,
    tenantId,
  ]);
  if (!project) throw new WorkflowError(404, 'PROJECT_NOT_FOUND', 'The project of this analysis no longer exists.');
  if (!project.github_repo_full_name || !project.github_installation_id) {
    throw new WorkflowError(400, 'NOT_A_GITHUB_PROJECT', 'This project was uploaded, not connected from GitHub, so there is no repository to open a pull request in. Download the fixed files instead.');
  }
  if (!project.github_synced_commit) {
    throw new WorkflowError(409, 'NOT_SYNCED', 'Download the repository from GitHub (GitHub page) and analyse it again, so the fix is made against a known commit.');
  }

  const changed = JSON.parse(bundle.files_changed_json) as Array<{ path: string; summary?: string; findingIds?: string[] }>;
  const ws = new ProjectWorkspace(tenantId, session.project_id);
  const files = changed.map((f) => {
    const abs = ws.fixedFilePath(deliveryId, f.path);
    if (!abs) throw new WorkflowError(410, 'DELIVERY_FILES_GONE', 'The delivered files are no longer on this server. Deliver the fixes again, then open the pull request.');
    return { path: f.path, content: fs.readFileSync(abs, 'utf8') };
  });
  const changelogPath = ws.deliveryArtifactPath(deliveryId, CHANGELOG_NAME);
  const changelog = changelogPath ? fs.readFileSync(changelogPath, 'utf8') : '';
  const fixes = changed.reduce((n, f) => n + (f.findingIds?.length ?? 1), 0);
  const title = `SPECTRA: fix ${fixes} security finding${fixes === 1 ? '' : 's'} in ${files.length} file${files.length === 1 ? '' : 's'}`;
  const body = [
    'Opened by SPECTRA Remediate. Every fix here was approved before it was generated and passed its proof checks; review it like any other change. SPECTRA never merges.',
    '',
    changelog,
  ].join('\n');

  const github = await client(fetcher);
  let opened;
  try {
    opened = await github.open({
      repoFullName: project.github_repo_full_name,
      installationId: project.github_installation_id,
      baseSha: project.github_synced_commit,
      baseBranch: project.default_branch,
      branch: `aise/fix/${deliveryId.slice(0, 8)}`,
      title,
      body,
      commitMessage: `${title}\n\nDelivery ${deliveryId}, approved ${session.approved_at ?? 'before generation'}.`,
      files,
    });
  } catch (error) {
    asWorkflowError(error);
  }

  const id = nanoid();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO fix_pull_requests (id, tenant_id, project_id, session_id, delivery_id, repo_full_name, number, url, branch, head_sha, base_sha, state, opened_by, opened_at, merged_at, closed_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
    [
      id,
      tenantId,
      session.project_id,
      sessionId,
      deliveryId,
      project.github_repo_full_name,
      opened!.number,
      opened!.url,
      opened!.branch,
      opened!.headSha,
      project.github_synced_commit,
      opened!.state,
      userId,
      now,
      opened!.mergedAt,
      opened!.closedAt,
    ]
  );
  await writeAudit({
    tenantId,
    actorUserId: userId,
    action: 'remediation.pr_opened',
    resourceType: 'remediation_session',
    resourceId: sessionId,
    metadata: { deliveryId, repo: project.github_repo_full_name, number: opened!.number, branch: opened!.branch, reused: opened!.reused },
  });
  const pullRequest = await pullRequestForDelivery(tenantId, deliveryId);
  return { pullRequest: pullRequest!, reused: opened!.reused };
}

/** Record what GitHub says happened to a fix pull request. Returns the row, or null when it is not one of ours. */
export async function recordPullRequestState(
  tenantId: string,
  repoFullName: string,
  number: number,
  state: Pick<PullRequestState, 'state' | 'mergedAt' | 'closedAt'> & { headSha?: string | null },
  actor: { userId?: string | null; integration?: boolean } = {}
): Promise<FixPullRequestView | null> {
  const row = await q1<Row>(`SELECT ${COLUMNS} FROM fix_pull_requests WHERE tenant_id = $1 AND repo_full_name = $2 AND number = $3`, [tenantId, repoFullName, number]);
  if (!row) return null;
  const acceptedWithoutEdits =
    state.state === 'merged'
      ? state.headSha
        ? state.headSha === row.head_sha
        : row.accepted_without_edits
      : null;
  if (
    row.state === state.state &&
    row.merged_at === state.mergedAt &&
    row.closed_at === state.closedAt &&
    row.accepted_without_edits === acceptedWithoutEdits
  ) {
    return view(row);
  }
  await exec(
    'UPDATE fix_pull_requests SET state = $1, merged_at = $2, closed_at = $3, accepted_without_edits = $4 WHERE id = $5',
    [state.state, state.mergedAt, state.closedAt, acceptedWithoutEdits, row.id]
  );
  if (state.state !== 'open') {
    await writeAudit({
      tenantId,
      actorUserId: actor.userId ?? undefined,
      actorType: actor.integration ? 'integration' : undefined,
      action: state.state === 'merged' ? 'remediation.pr_merged' : 'remediation.pr_closed',
      resourceType: 'fix_pull_request',
      resourceId: row.id,
      metadata: { repo: repoFullName, number, deliveryId: row.delivery_id, acceptedWithoutEdits },
    });
  }
  return view({
    ...row,
    state: state.state,
    merged_at: state.mergedAt,
    closed_at: state.closedAt,
    accepted_without_edits: acceptedWithoutEdits,
  });
}

/** Ask GitHub for the pull request's state, for when its webhooks cannot reach this server. */
export async function refreshPullRequest(tenantId: string, userId: string, id: string, fetcher?: Fetcher): Promise<FixPullRequestView> {
  const row = await q1<Row & { installation: string | null }>(
    `SELECT ${COLUMNS.split(', ').map((c) => `f.${c}`).join(', ')}, p.github_installation_id AS installation
       FROM fix_pull_requests f JOIN projects p ON p.id = f.project_id
      WHERE f.id = $1 AND f.tenant_id = $2`,
    [id, tenantId]
  );
  if (!row) throw new WorkflowError(404, 'PULL_REQUEST_NOT_FOUND', 'No fix pull request with this id.');
  if (!row.installation) throw new WorkflowError(409, 'NOT_A_GITHUB_PROJECT', 'The project is no longer connected to GitHub.');
  const github = await client(fetcher);
  let now: PullRequestState;
  try {
    now = await github.read(row.repo_full_name, row.installation, Number(row.number));
  } catch (error) {
    asWorkflowError(error);
  }
  return (await recordPullRequestState(tenantId, row.repo_full_name, Number(row.number), now!, { userId }))!;
}

export interface PullRequestMetrics {
  opened: number;
  open: number;
  merged: number;
  closedUnmerged: number;
  /** merged / (merged + closed without merging); null until one has been resolved. */
  mergeRate: number | null;
  medianHoursToMerge: number | null;
  /** Median elapsed minutes between finding creation (`findings.created_at`) and PR opening (`opened_at`). */
  medianMinutesDetectToPr: number | null;
  mergedWithoutEdits: number;
  mergedWithEdits: number;
  /** mergedWithoutEdits / (mergedWithoutEdits + mergedWithEdits); null until a merged PR has SHA comparison. */
  uneditedMergeRate: number | null;
}

export function computeMetrics(
  rows: Array<Pick<FixPullRequestView, 'state' | 'openedAt' | 'mergedAt'> & { acceptedWithoutEdits?: boolean | null; detectedAt?: string | null }>
): PullRequestMetrics {
  const merged = rows.filter((r) => r.state === 'merged');
  const closedUnmerged = rows.filter((r) => r.state === 'closed').length;
  const hours = merged
    .map((r) => (r.mergedAt ? (Date.parse(r.mergedAt) - Date.parse(r.openedAt)) / 3_600_000 : NaN))
    .filter((h) => Number.isFinite(h) && h >= 0)
    .sort((a, b) => a - b);
  const median = hours.length ? (hours.length % 2 ? hours[(hours.length - 1) / 2] : (hours[hours.length / 2 - 1] + hours[hours.length / 2]) / 2) : null;
  const detectMinutes = rows
    .map((r) => (r.detectedAt ? (Date.parse(r.openedAt) - Date.parse(r.detectedAt)) / 60_000 : NaN))
    .filter((m) => Number.isFinite(m) && m >= 0)
    .sort((a, b) => a - b);
  const medianDetect = detectMinutes.length
    ? detectMinutes.length % 2
      ? detectMinutes[(detectMinutes.length - 1) / 2]
      : (detectMinutes[detectMinutes.length / 2 - 1] + detectMinutes[detectMinutes.length / 2]) / 2
    : null;
  const resolved = merged.length + closedUnmerged;
  const mergedWithoutEdits = merged.filter((r) => r.acceptedWithoutEdits === true).length;
  const mergedWithEdits = merged.filter((r) => r.acceptedWithoutEdits === false).length;
  const checkedMerges = mergedWithoutEdits + mergedWithEdits;
  return {
    opened: rows.length,
    open: rows.filter((r) => r.state === 'open').length,
    merged: merged.length,
    closedUnmerged,
    mergeRate: resolved ? Math.round((merged.length / resolved) * 1000) / 1000 : null,
    medianHoursToMerge: median === null ? null : Math.round(median * 10) / 10,
    medianMinutesDetectToPr: medianDetect === null ? null : Math.round(medianDetect * 1000) / 1000,
    mergedWithoutEdits,
    mergedWithEdits,
    uneditedMergeRate: checkedMerges ? Math.round((mergedWithoutEdits / checkedMerges) * 1000) / 1000 : null,
  };
}

export async function pullRequestMetrics(tenantId: string, projectId?: string | null): Promise<PullRequestMetrics & { pullRequests: FixPullRequestView[] }> {
  const cols = COLUMNS.split(', ')
    .map((c) => `p.${c}`)
    .join(', ');
  const sql = `
    SELECT ${cols},
      LEAST(
        (SELECT MIN(f.created_at) FROM findings f WHERE f.tenant_id = p.tenant_id AND (f.id = p.finding_id OR f.pr_url = p.url)),
        (SELECT MIN(f.created_at) FROM remediation_findings rf JOIN findings f ON f.id = rf.finding_id WHERE rf.tenant_id = p.tenant_id AND rf.session_id = p.session_id)
      ) AS detected_at
    FROM fix_pull_requests p
    WHERE p.tenant_id = $1${projectId ? ' AND p.project_id = $2' : ''}
    ORDER BY p.opened_at DESC
    LIMIT 200`;
  const rows = projectId ? await q<Row & { detected_at: string | null }>(sql, [tenantId, projectId]) : await q<Row & { detected_at: string | null }>(sql, [tenantId]);
  const pullRequests = rows.map(view);
  const metricInputs = rows.map((r, idx) => ({ ...pullRequests[idx], detectedAt: r.detected_at }));
  return { ...computeMetrics(metricInputs), pullRequests };
}
