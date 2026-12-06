/**
 * Running the scans a webhook queued (Phase 1, WP-1.1).
 *
 * The webhook records the intention inside the same transaction as the event, and this takes it
 * from there. Two steps, and only the first needs anything outside this machine:
 *
 *   fetch     the repository at that exact commit, with an installation token scoped to it. When
 *             there is no App configured, a snapshot already on disk is used instead, which is what
 *             makes the whole loop testable without credentials.
 *   analyse   the same pipeline a manual scan uses: no network, hard limits, the box thrown away.
 */
import path from 'node:path';
import { getArtifactsDir, exec, q1, withTenant, withoutTenant } from '../../db/client';
import { writeAudit } from '../audit';
import { openAutomaticPullRequests } from '../remediate';
import { runFixAttempt, type FixAttemptJobPayload } from '../fixes/runFixAttempt';
import { runScan } from './pipeline';
import { readRepository, type InventoryEntry } from './inventory';
import { isGitRepository, readHistory } from './gitHistory';
import { refreshLedger } from '../algorithms/ledger';
import { algorithmEnabled } from '../algorithms/settings';
import { resolveAppCredentials } from '../github/appConfig';
import { fetchSnapshot } from '../github/fetch';

export interface ScanJobPayload {
  projectId: string;
  repoFullName?: string;
  commitSha: string;
  ref?: string | null;
  trigger: 'push' | 'pull_request' | 'manual' | 'schedule' | 'onboarding';
  prNumber?: number | null;
  isDefaultBranch?: boolean;
  installationId?: string;
}

export type JobPayload = ScanJobPayload | FixAttemptJobPayload;

export interface ClaimedJob {
  id: string;
  tenantId: string;
  type: string;
  payload: JobPayload;
}

/** Take the next queued job. Runs with no tenant: the job row says which tenant it belongs to. */
export async function claimJob(): Promise<ClaimedJob | null> {
  const row = await withoutTenant(null, async () =>
    q1<{ id: string; tenant_id: string; type: string; payload_json: string }>(
      'SELECT id, tenant_id, type, payload_json FROM claim_job()'
    )
  );
  if (!row) return null;

  let payload: JobPayload;
  try {
    payload = JSON.parse(row.payload_json) as JobPayload;
  } catch {
    payload = { projectId: '', commitSha: '', trigger: 'manual' };
  }
  return { id: row.id, tenantId: row.tenant_id, type: row.type, payload };
}

function asScanPayload(payload: JobPayload): ScanJobPayload {
  return payload as ScanJobPayload;
}

function asFixPayload(payload: JobPayload): FixAttemptJobPayload {
  return payload as FixAttemptJobPayload;
}

async function finishJob(job: ClaimedJob, outcome: { status: 'completed'; result: unknown } | { status: 'failed'; error: string }) {
  await withTenant(job.tenantId, null, async () => {
    const now = new Date().toISOString();
    if (outcome.status === 'completed') {
      await exec('UPDATE jobs SET status = $1, result_json = $2, updated_at = $3 WHERE id = $4', [
        'completed',
        JSON.stringify(outcome.result),
        now,
        job.id,
      ]);
    } else {
      await exec('UPDATE jobs SET status = $1, error = $2, updated_at = $3 WHERE id = $4', [
        'failed',
        outcome.error.slice(0, 2000),
        now,
        job.id,
      ]);
    }
  });
}

/**
 * The files to analyse, from whatever snapshot of the repository this machine has: every text file,
 * with a record of what was left out and why.
 */
export function readSnapshot(
  tenantId: string,
  projectId: string
): { files: Record<string, string>; root: string; skipped: InventoryEntry[] } {
  const root = path.join(getArtifactsDir(), tenantId, projectId, 'src');
  const { files, inventory } = readRepository(root);
  return { files, root, skipped: inventory.filter((entry) => entry.kind === 'skipped') };
}

export interface RunJobResult {
  jobId: string;
  tenantId: string;
  handled: boolean;
  scanId?: string;
  counts?: Record<string, unknown>;
  reason?: string;
}

/** Run one claimed job. Failures are recorded on the job, never thrown at the caller. */
export async function runJob(job: ClaimedJob): Promise<RunJobResult> {
  if (job.type === 'fix_attempt') {
    return runFixAttemptJob(job);
  }

  if (job.type !== 'scan') {
    await finishJob(job, { status: 'completed', result: { note: `nothing to do for a ${job.type} job` } });
    return { jobId: job.id, tenantId: job.tenantId, handled: false, reason: `job type ${job.type}` };
  }

  const scanPayload = asScanPayload(job.payload);

  try {
    let { files, root, skipped } = readSnapshot(job.tenantId, scanPayload.projectId);

    // A connected repository whose local copy is missing, or a push to its default branch: fetch this commit
    // with the App's installation token. Other branches (fix pull requests among them) never replace the copy
    // that fixes are made against.
    const credentials = scanPayload.repoFullName && scanPayload.installationId ? await resolveAppCredentials() : null;
    const synced = credentials
      ? await withTenant(job.tenantId, null, () =>
          q1<{ github_synced_commit: string | null; default_branch: string | null }>('SELECT github_synced_commit, default_branch FROM projects WHERE id = $1', [scanPayload.projectId])
        )
      : undefined;
    let syncedCommit = synced?.github_synced_commit ?? null;
    const stale =
      !Object.keys(files).length ||
      (scanPayload.isDefaultBranch === true && /^[0-9a-f]{40}$/.test(scanPayload.commitSha) && synced?.github_synced_commit !== scanPayload.commitSha);
    if (credentials && stale) {
      try {
        const fetched = await fetchSnapshot(
          {
            repoFullName: scanPayload.repoFullName!,
            installationId: scanPayload.installationId!,
            commitSha: scanPayload.commitSha,
            branch: scanPayload.ref?.replace(/^refs\/heads\//, '') ?? null,
            dest: root,
          },
          fetch,
          credentials
        );
        await withTenant(job.tenantId, null, () =>
          exec('UPDATE projects SET github_synced_commit = $1, updated_at = $2 WHERE id = $3', [fetched.commitSha, new Date().toISOString(), scanPayload.projectId])
        );
        syncedCommit = fetched.commitSha;
      } catch (error) {
        const reason = `fetching ${scanPayload.repoFullName} from GitHub failed: ${error instanceof Error ? error.message : String(error)}`;
        await finishJob(job, { status: 'failed', error: reason });
        return { jobId: job.id, tenantId: job.tenantId, handled: false, reason };
      }
      ({ files, root, skipped } = readSnapshot(job.tenantId, scanPayload.projectId));
    }

    if (!Object.keys(files).length) {
      // The repository has to be fetched, which needs an App installation token. Saying so is more
      // useful than a scan that silently found nothing.
      const reason = scanPayload.repoFullName
        ? `no local snapshot of ${scanPayload.repoFullName}: fetching it needs a GitHub App installation token`
        : 'no source to scan for this project';
      await finishJob(job, { status: 'failed', error: reason });
      return { jobId: job.id, tenantId: job.tenantId, handled: false, reason };
    }

    const project = await withTenant(job.tenantId, null, () =>
      q1<{ id: string; name: string }>('SELECT id, name FROM projects WHERE id = $1', [scanPayload.projectId])
    );

    const history = isGitRepository(root) ? readHistory(root, { maxCommits: 500 }).inputs : [];

    // 01 CLEANSE-INFER (P2): the sanitizer ledger, from the Python plane, before the scan.
    const ledger = algorithmEnabled('cleanse-infer')
      ? await withTenant(job.tenantId, null, async () => (await refreshLedger({ tenantId: job.tenantId, projectId: scanPayload.projectId, repoDir: root, files })).confirmed)
      : undefined;

    const summary = await withTenant(job.tenantId, null, () =>
      runScan({
        tenantId: job.tenantId,
        projectId: scanPayload.projectId,
        projectName: project?.name,
        commitSha: scanPayload.commitSha,
        ref: scanPayload.ref ?? null,
        trigger: scanPayload.trigger,
        prNumber: scanPayload.prNumber ?? null,
        isDefaultBranch: scanPayload.isDefaultBranch ?? false,
        files,
        history,
        skipped,
        ledger,
      })
    );

    await withTenant(job.tenantId, null, () =>
      writeAudit({
        tenantId: job.tenantId,
        actorType: 'system',
        action: 'scan.completed',
        resourceType: 'scan',
        resourceId: summary.scan.id,
        metadata: {
          projectId: scanPayload.projectId,
          trigger: scanPayload.trigger,
          counts: summary.counts,
          coverage: summary.stats.coverageSummary,
        },
      })
    );

    // A push to the default branch of a connected repository: its vulnerabilities become findings, and the fixable
    // ones are opened as pull requests for review. A failure here is recorded with the scan, never fails it.
    let automatic: unknown = undefined;
    if (credentials && scanPayload.isDefaultBranch === true && scanPayload.repoFullName && scanPayload.installationId && syncedCommit) {
      try {
        automatic = await withTenant(job.tenantId, null, () =>
          openAutomaticPullRequests({
            tenantId: job.tenantId,
            projectId: scanPayload.projectId,
            files,
            repoFullName: scanPayload.repoFullName!,
            installationId: scanPayload.installationId!,
            baseSha: syncedCommit!,
            baseBranch: synced?.default_branch ?? null,
          })
        );
      } catch (error) {
        automatic = { error: error instanceof Error ? error.message : String(error) };
      }
    }

    await finishJob(job, { status: 'completed', result: { scanId: summary.scan.id, counts: summary.counts, automatic } });
    return { jobId: job.id, tenantId: job.tenantId, handled: true, scanId: summary.scan.id, counts: summary.counts };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    await finishJob(job, { status: 'failed', error: message });
    return { jobId: job.id, tenantId: job.tenantId, handled: false, reason: message };
  }
}

async function runFixAttemptJob(job: ClaimedJob): Promise<RunJobResult> {
  const payload = asFixPayload(job.payload);
  if (!payload.fixAttemptId) {
    const reason = 'fix_attempt job missing fixAttemptId';
    await finishJob(job, { status: 'failed', error: reason });
    return { jobId: job.id, tenantId: job.tenantId, handled: false, reason };
  }

  try {
    const result = await withTenant(job.tenantId, null, () =>
      runFixAttempt({
        tenantId: job.tenantId,
        fixAttemptId: payload.fixAttemptId,
      }),
    );
    await finishJob(job, {
      status: 'completed',
      result: {
        fixAttemptId: result.attempt.id,
        state: result.attempt.state,
        classification: result.attempt.classification,
        twinReportId: result.twinReportId,
      },
    });
    return {
      jobId: job.id,
      tenantId: job.tenantId,
      handled: true,
      reason: `fix_attempt ${result.attempt.state}`,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    await finishJob(job, { status: 'failed', error: message });
    return { jobId: job.id, tenantId: job.tenantId, handled: false, reason: message };
  }
}

/** Take and run whatever is queued, one at a time. Returns what it did. */
export async function drainScanJobs(limit = 10): Promise<RunJobResult[]> {
  const done: RunJobResult[] = [];
  for (let i = 0; i < limit; i++) {
    const job = await claimJob();
    if (!job) break;
    done.push(await runJob(job));
  }
  return done;
}

export interface RunnerHandle {
  stop(): void;
}

/**
 * Poll for queued scans. Off by default in tests, on in development, and in production this is the
 * worker's job rather than the API's.
 */
export function startScanJobRunner(options: { intervalMs?: number; log?: (message: string) => void } = {}): RunnerHandle {
  const intervalMs = options.intervalMs ?? 5000;
  const log = options.log ?? (() => undefined);
  let running = false;

  const timer = setInterval(async () => {
    if (running) return;
    running = true;
    try {
      const done = await drainScanJobs(5);
      for (const result of done) {
        log(result.handled ? `scan ${result.scanId} finished for job ${result.jobId}` : `job ${result.jobId}: ${result.reason}`);
      }
    } catch (error) {
      log(`scan runner: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      running = false;
    }
  }, intervalMs);

  timer.unref?.();
  return { stop: () => clearInterval(timer) };
}
