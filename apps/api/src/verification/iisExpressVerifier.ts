/**
 * Retesting a fix on the running application, under IIS Express on this computer (5 Oct 2026).
 *
 * The application runs twice from throwaway copies: as uploaded, and with the fix. The same questions
 * are asked of both: the retest checks for this fix (the tester's own request, and for each kind of
 * finding whether it is still there), and whether the application still answers without a server
 * error. A check that failed before and passes after is the evidence the fix changed the running
 * application; one that already passed before is reported as not reproduced on this copy, never as
 * proof. See iisExpressRunner.ts for what each run is allowed to touch.
 */
import type { RuntimeProbe, RuntimeVerifier } from '../services/remediation/fixJob';
import { behaviourChecks } from '../services/reports/retestChecks';
import { readProjectChecks } from './containerVerifier';
import { frameworkWebApp, startIisRun, type IisTools, type RunNotes, type StartProcess } from './iisExpressRunner';
import type { CommandRunner } from './dotnetBuildVerify';
import { compareRetest, compareRuns, retestEvidence, runProjectChecks, type ProjectCheck, type RunOutcome, type RuntimeEvidence } from './runtimeCheck';

export class IisExpressVerifier implements RuntimeVerifier {
  constructor(
    private readonly srcDir: string,
    private readonly tools: IisTools,
    private readonly deps: { run?: CommandRunner; start?: StartProcess; fetchImpl?: typeof fetch; startTimeoutMs?: number } = {}
  ) {}

  async verify(input: Parameters<RuntimeVerifier['verify']>[0]): Promise<RuntimeEvidence[]> {
    const app = frameworkWebApp(input.files);
    if (!app) return [{ check: 'app-answers', status: 'not_run', detail: 'This is not a classic ASP.NET application (no Global.asax beside a web.config), so it is not run under IIS Express.' }];
    const changes = input.changes ?? { [input.file]: input.fixed };
    const retest: ProjectCheck[] = [...behaviourChecks(input.files), ...(input.checks ?? [])];
    const own = readProjectChecks(input.files);

    const before = await this.once(app, {}, `${input.jobId}-b`, own.checks, retest, own.detail);
    const after = await this.once(app, changes, `${input.jobId}-a`, own.checks, retest, own.detail);

    const evidence = compareRuns(before.outcome, after.outcome);
    const answers = evidence.find((e) => e.check === 'app-answers');
    if (answers && after.notes.built === 'source_does_not_build') {
      // The upload does not build without the fix either: the fixed copy not answering says nothing about the fix.
      Object.assign(answers, { status: 'not_run', detail: 'The copy with the fix could not be run.', evidence: { cause: 'source_does_not_build', problem: after.problem } });
    }
    if (answers) answers.detail = `${answers.detail} ${describe(before.notes, after.notes, before.problem, after.problem)}`.trim();
    evidence.push(retestEvidence(before.problem || after.problem ? [] : compareRetest(before.outcome.retest ?? [], after.outcome.retest ?? [])));
    if (before.problem || after.problem) {
      const last = evidence[evidence.length - 1];
      last.detail = `The retest could not run: ${after.problem ?? before.problem}`;
    }
    return evidence;
  }

  /** The application as uploaded, run once: does it show the reported problem now? */
  async probe(input: Parameters<NonNullable<RuntimeVerifier['probe']>>[0]): Promise<RuntimeProbe> {
    const app = frameworkWebApp(input.files);
    if (!app) return { ran: false, detail: 'This is not a classic ASP.NET application (no Global.asax beside a web.config), so it is not run under IIS Express.', results: [] };
    const run = await this.once(app, {}, `${input.jobId}-p`, [], input.checks, '');
    const parts = [run.notes.port ? `Ran under IIS Express on localhost (port ${run.notes.port}), as uploaded` : 'IIS Express did not start'];
    if (run.notes.connectionStrings) parts.push(`${run.notes.connectionStrings} connection string(s) pointed at nothing, so no real database could be reached`);
    if (run.notes.leftover) parts.push(run.notes.leftover);
    if (run.problem) parts.push(run.problem);
    return { ran: run.outcome.answered, detail: `${parts.join('; ')}.`, results: run.outcome.retest ?? [] };
  }

  private async once(
    app: NonNullable<ReturnType<typeof frameworkWebApp>>,
    changes: Readonly<Record<string, string>>,
    label: string,
    own: ProjectCheck[],
    retest: ProjectCheck[],
    ownDetail: string
  ): Promise<{ outcome: RunOutcome; notes: RunNotes; problem: string | null }> {
    const outcome: RunOutcome = {
      answered: false,
      tests: 'not_run',
      testDetail: "A .NET Framework project's own tests are not run under IIS Express here; the retest checks and the application's answers are.",
      checks: [],
      checksDetail: ownDetail,
      retest: [],
    };
    const run = await startIisRun({ tools: this.tools, srcDir: this.srcDir, app, changes, label: label.replace(/[^\w-]/g, '').slice(0, 40), run: this.deps.run, start: this.deps.start, fetchImpl: this.deps.fetchImpl, startTimeoutMs: this.deps.startTimeoutMs });
    try {
      if (!run.url) {
        outcome.checksDetail = `${ownDetail} ${run.problem ?? ''}`.trim();
        return { outcome, notes: run.notes, problem: run.problem };
      }
      outcome.answered = true;
      if (own.length) outcome.checks = await runProjectChecks(run.url, own, { fetchImpl: this.deps.fetchImpl });
      outcome.retest = await runProjectChecks(run.url, retest, { fetchImpl: this.deps.fetchImpl });
      return { outcome, notes: run.notes, problem: null };
    } finally {
      await run.stop();
    }
  }
}

function describe(before: RunNotes, after: RunNotes, beforeProblem: string | null, afterProblem: string | null): string {
  const parts = [`Ran under IIS Express on localhost (ports ${before.port ?? '-'} and ${after.port ?? '-'})`];
  if (after.connectionStrings) parts.push(`${after.connectionStrings} connection string(s) pointed at nothing, so no real database could be reached`);
  if (after.built === 'built') parts.push('the fixed C# was built with MSBuild');
  else if (after.built === 'not_needed') parts.push('the uploaded bin/ was used as it was');
  else if (after.built !== 'source_does_not_build') parts.push(`the build: ${after.buildDetail}`);
  for (const leftover of [before.leftover, after.leftover]) if (leftover) parts.push(leftover);
  if (beforeProblem) parts.push(`before the fix: ${beforeProblem}`);
  if (afterProblem) parts.push(`after the fix: ${afterProblem}`);
  return `${parts.join('; ')}.`;
}
