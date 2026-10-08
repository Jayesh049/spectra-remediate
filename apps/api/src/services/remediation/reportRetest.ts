/**
 * Retesting a reported issue on the application as uploaded, without fixing anything (5 Oct 2026).
 *
 * The application runs once, from a throwaway copy, and is asked the same questions a fix is retested
 * with: for each finding the issue was found to be, the kind's checks (is the header still sent, is the
 * ASP.NET error page shown), and the tester's own request replayed. A check that fails means the
 * problem is there on this copy; when every check passes, it is not reproduced here, which is said as
 * that and never as fixed. Nothing is changed, and nothing is sent anywhere but the local copy.
 */
import { checksForKey, evidenceCheck } from '../reports/retestChecks';
import type { CheckOutcome, ProjectCheck } from '../../verification/runtimeCheck';
import type { RuntimeVerifier } from './fixJob';
import type { ScanCandidate } from './search/candidates';

export interface ReportRetestResult {
  /** reproduced: a check failed on the copy as uploaded; not_reproduced: every check passed. */
  verdict: 'reproduced' | 'not_reproduced' | 'not_run';
  detail: string;
  results: CheckOutcome[];
}

/** The checks for what an issue was found to be: each kind's own, and the tester's request. */
export function retestChecksFor(
  issue: { id: string; title: string; request: string | null; linkedFindings: readonly string[] },
  candidates: readonly ScanCandidate[],
  files: Readonly<Record<string, string>>
): ProjectCheck[] {
  const checks = new Map<string, ProjectCheck>();
  for (const findingId of issue.linkedFindings) {
    const key = candidates.find((c) => c.ref.id === findingId)?.evidence.configKey;
    if (!key) continue;
    const kind = checksForKey(key, files);
    for (const check of kind) checks.set(check.id, check);
    const own = evidenceCheck({ id: issue.id, title: issue.title, request: issue.request }, kind[0]?.expect ?? null);
    if (own) checks.set(`${own.id}:${key}`.slice(0, 64), { ...own, id: `${own.id}:${key}`.slice(0, 64) });
  }
  return [...checks.values()];
}

export async function retestReport(
  input: { checks: ProjectCheck[]; files: Readonly<Record<string, string>>; jobId: string },
  runtime: RuntimeVerifier | null
): Promise<ReportRetestResult> {
  if (!input.checks.length) {
    return { verdict: 'not_run', detail: 'There is no retest check for what this issue was found to be in the code, so it cannot be retested here.', results: [] };
  }
  if (!runtime) return { verdict: 'not_run', detail: 'No way to run this application is set up on this machine, so it was not run.', results: [] };
  if (!runtime.probe) {
    return { verdict: 'not_run', detail: 'A retest without a fix is run only for Windows applications under IIS Express. Fix and retest runs this application before and after the fix instead.', results: [] };
  }
  const probe = await runtime.probe({ files: input.files, checks: input.checks, jobId: input.jobId });
  if (!probe.ran) return { verdict: 'not_run', detail: probe.detail, results: probe.results };

  const security = probe.results.filter((r) => r.kind === 'security' && r.status !== 'not_run');
  const failed = security.filter((r) => r.status === 'failed');
  if (failed.length) {
    return { verdict: 'reproduced', detail: `The problem is there on the application as uploaded: ${failed.map((r) => `${r.title} (${r.detail})`).join('; ')}. ${probe.detail}`, results: probe.results };
  }
  if (security.length) {
    return { verdict: 'not_reproduced', detail: `Every check passed on the application as uploaded, so the problem is not reproduced on this copy. It may come from the server in front of the live site. ${probe.detail}`, results: probe.results };
  }
  return { verdict: 'not_run', detail: `None of the checks could be run. ${probe.detail}`, results: probe.results };
}
