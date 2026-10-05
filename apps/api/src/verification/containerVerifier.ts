/**
 * Running the project before and after a fix, in containers (Remediate search, 4 Oct 2026).
 *
 * This is what joins the container runner to the fix job: for one proposed change it runs the project
 * twice, once as it is and once with the change, and reports what the application itself said. Every
 * request sent comes from the project's own spectra.checks.json; SPECTRA sends none of its own.
 *
 * Both runs happen in throwaway copies. The project on this computer is never written to, and every
 * container, network and working copy is removed when the run ends, whatever happened.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  ContainerSession,
  DEFAULT_LIMITS,
  probeLimits,
  waitForApp,
  type EngineInfo,
  type EngineLimitSupport,
  type Exec,
  type Limits,
  spawnExec,
} from './containerRunner';
import type { RunProfile } from './runProfile';
import {
  compareRuns,
  parseProjectChecks,
  runProjectChecks,
  type CheckOutcome,
  type ProjectCheck,
  type RuntimeEvidence,
  type RunOutcome,
} from './runtimeCheck';
import type { RuntimeVerifier } from '../services/remediation/fixJob';

export const CHECKS_FILE = 'spectra.checks.json';

/** The project's own checks, or why there are none. */
export function readProjectChecks(files: Readonly<Record<string, string>>): { checks: ProjectCheck[]; detail: string } {
  const found = Object.keys(files).find((p) => p === CHECKS_FILE || p.endsWith(`/${CHECKS_FILE}`));
  if (!found) return { checks: [], detail: `This project carries no ${CHECKS_FILE}, so it has no checks of its own to run.` };
  const parsed = parseProjectChecks(files[found]);
  if ('error' in parsed) return { checks: [], detail: `${found} could not be read: ${parsed.error}` };
  return { checks: parsed.checks, detail: `${parsed.checks.length} check(s) from ${found}.` };
}

export class ContainerRuntimeVerifier implements RuntimeVerifier {
  constructor(
    private readonly engine: EngineInfo,
    private readonly profile: RunProfile,
    /** Values a person typed for this run. Never stored. */
    private readonly env: Record<string, string> = {},
    private readonly exec: Exec = spawnExec,
    private readonly limits: Limits = DEFAULT_LIMITS
  ) {}

  async verify(input: { files: Readonly<Record<string, string>>; file: string; fixed: string; jobId: string }): Promise<RuntimeEvidence[]> {
    const support = await probeLimits(this.engine, this.profile.image, this.exec);
    const before = await this.runOnce(input.files, `${input.jobId}b`, support);
    const after = await this.runOnce({ ...input.files, [input.file]: input.fixed }, `${input.jobId}a`, support);
    const evidence = compareRuns(before, after);
    // What was and was not in force is part of the evidence, not a footnote.
    evidence.push({ check: 'app-answers', status: 'not_run', detail: support.summary });
    return evidence;
  }

  /** One run of the project, from a throwaway copy, cleaned up whatever happens. */
  private async runOnce(files: Readonly<Record<string, string>>, sessionId: string, support: EngineLimitSupport): Promise<RunOutcome> {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-run-'));
    const session = new ContainerSession(this.engine, this.profile, dir.replace(/\\/g, '/'), sessionId, this.exec, this.limits, support);
    const outcome: RunOutcome = { answered: false, tests: 'not_run', testDetail: '', checks: [], checksDetail: '' };
    try {
      for (const [rel, content] of Object.entries(files)) {
        const full = path.join(dir, rel);
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.writeFileSync(full, content);
      }

      const prepared = await session.prepare();
      if (prepared.status === 'failed') {
        outcome.testDetail = prepared.detail;
        outcome.checksDetail = prepared.detail;
        return outcome;
      }
      const installed = await session.install();
      if (installed.status === 'failed') {
        outcome.testDetail = `The dependencies could not be installed: ${installed.detail}`;
        outcome.checksDetail = outcome.testDetail;
        return outcome;
      }
      const built = await session.build();
      if (built.status === 'failed') {
        outcome.testDetail = `The project did not build: ${built.detail}`;
        outcome.checksDetail = outcome.testDetail;
        return outcome;
      }

      const tested = await session.test();
      outcome.tests = tested.status;
      outcome.testDetail = tested.detail;

      const { checks, detail } = readProjectChecks(files);
      outcome.checksDetail = detail;

      const { result, url } = await session.start(this.env);
      if (result.status !== 'passed' || !url) {
        outcome.checksDetail = `${detail} The application did not start: ${result.detail}`;
        return outcome;
      }
      const up = await waitForApp(url, this.profile.healthPath, this.limits.startMs, fetch, () => session.appRunning());
      outcome.answered = up.ok;
      if (!up.ok) {
        outcome.checksDetail = `${detail} ${up.detail} ${(await session.appLogs()).slice(-500)}`;
        return outcome;
      }
      if (checks.length) outcome.checks = await runProjectChecks(url, checks);
      return outcome;
    } catch (error) {
      outcome.testDetail = outcome.testDetail || `The run could not be completed: ${error instanceof Error ? error.message : String(error)}`;
      return outcome;
    } finally {
      await session.stop().catch(() => undefined);
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
    }
  }
}

export type { CheckOutcome };
