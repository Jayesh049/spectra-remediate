/**
 * Worker-owned fix_attempt orchestration (Phase 2 Slice D, WP-2.6 / WP-2.7).
 *
 * queued → preparing (sandbox.prepare) → verifying (sandbox.verify + TWIN-RUN) →
 *   verified | builds_but_unverified | rejected_guards | failed
 *
 * Never sets applied / pr_url here. PR open is a separate verified-only step.
 */
import path from 'node:path';
import { getArtifactsDir } from '../../db/client';
import {
  createSandboxDriver,
  FakeSandboxDriver,
  type SandboxDriver,
  type SandboxRequest,
} from '../../verification/sandboxDriver';
import {
  decideTwinOutcome,
  FakeTwinRunner,
  insertTwinRunReport,
  type TwinCase,
  type TwinRunResult,
} from '../../verification/twinRun';
import {
  FixAttemptError,
  getFixAttempt,
  transitionFixAttempt,
  type FixAttempt,
  type FixAttemptState,
} from './fixAttempts';

export interface FixAttemptJobPayload {
  fixAttemptId: string;
  projectId: string;
  findingId: string;
}

export interface RunFixAttemptOptions {
  tenantId: string;
  fixAttemptId: string;
  /** Injected for tests; defaults to createSandboxDriver(). */
  sandbox?: SandboxDriver;
  /** Injected for tests; defaults to FakeTwinRunner. */
  twinRunner?: FakeTwinRunner;
  /** Optional corpora; FakeTwinRunner.forceResult bypasses these. */
  benignCases?: TwinCase[];
  attackCases?: TwinCase[];
  /** When true, refuse before sandbox (path/diff guards). */
  rejectGuards?: boolean;
  workDir?: string;
}

export interface RunFixAttemptResult {
  attempt: FixAttempt;
  twin: TwinRunResult | null;
  twinReportId: string | null;
}

function defaultCases(): { benign: TwinCase[]; attack: TwinCase[] } {
  return {
    benign: [{ name: 'benign-echo', before: { out: 'ok' }, after: { out: 'ok' } }],
    attack: [
      {
        name: 'sqli-payload',
        before: { sink: { sql: "id = '1 OR 1=1'" } },
        after: { sink: { parameterized: true, sql: 'id = $1' } },
      },
    ],
  };
}

export async function runFixAttempt(opts: RunFixAttemptOptions): Promise<RunFixAttemptResult> {
  const attempt = await getFixAttempt(opts.tenantId, opts.fixAttemptId);
  if (!attempt) throw new FixAttemptError(404, 'not_found', 'fix_attempt not found');
  if (attempt.state !== 'queued' && attempt.state !== 'preparing' && attempt.state !== 'verifying') {
    // Idempotent: already terminal.
    return { attempt, twin: null, twinReportId: null };
  }

  const sandbox = opts.sandbox ?? createSandboxDriver();
  const twinRunner = opts.twinRunner ?? new FakeTwinRunner();
  const workDir =
    opts.workDir ??
    path.join(getArtifactsDir(), opts.tenantId, attempt.projectId, 'fix', attempt.id);

  const req: SandboxRequest = {
    tenantId: opts.tenantId,
    projectId: attempt.projectId,
    attemptId: attempt.id,
    workDir,
  };

  if (opts.rejectGuards) {
    const rejected = await transitionFixAttempt({
      tenantId: opts.tenantId,
      id: attempt.id,
      to: 'rejected_guards',
      checks: { guards: { ok: false, reason: 'fix draft failed path/diff guards' } },
      classification: 'rejected_guards',
    });
    return { attempt: rejected, twin: null, twinReportId: null };
  }

  // --- preparing ---
  let current =
    attempt.state === 'queued'
      ? await transitionFixAttempt({
          tenantId: opts.tenantId,
          id: attempt.id,
          to: 'preparing',
          checks: { stage: 'preparing' },
        })
      : attempt;

  const prepared = await sandbox.prepare(req);
  if (prepared.status !== 'passed') {
    const failed = await transitionFixAttempt({
      tenantId: opts.tenantId,
      id: current.id,
      to: 'failed',
      checks: {
        prepare: prepared,
        build_ok: false,
      },
      classification: 'failed',
    });
    return { attempt: failed, twin: null, twinReportId: null };
  }

  // --- verifying ---
  current = await transitionFixAttempt({
    tenantId: opts.tenantId,
    id: current.id,
    to: 'verifying',
    checks: { prepare: prepared, stage: 'verifying' },
  });

  const verified = await sandbox.verify(req);
  const buildOk = verified.status === 'passed';

  if (!buildOk) {
    const failed = await transitionFixAttempt({
      tenantId: opts.tenantId,
      id: current.id,
      to: 'failed',
      checks: {
        prepare: prepared,
        verify: verified,
        build_ok: false,
      },
      classification: 'failed',
    });
    return { attempt: failed, twin: null, twinReportId: null };
  }

  const defaults = defaultCases();
  const twin = twinRunner.run({
    benignCases: opts.benignCases ?? defaults.benign,
    attackCases: opts.attackCases ?? defaults.attack,
  });

  const { id: twinReportId } = await insertTwinRunReport({
    tenantId: opts.tenantId,
    projectId: attempt.projectId,
    findingId: attempt.findingId,
    fixAttemptId: attempt.id,
    result: twin,
  });

  const outcome: FixAttemptState = decideTwinOutcome({ buildOk: true, twin });
  const finished = await transitionFixAttempt({
    tenantId: opts.tenantId,
    id: current.id,
    to: outcome,
    checks: {
      prepare: prepared,
      verify: verified,
      build_ok: true,
      twin: {
        benign_pass: twin.benignPass,
        attack_neutralized: twin.attackNeutralized,
        report_id: twinReportId,
      },
    },
    classification: outcome,
  });

  // Hard gate: never leave applied/pr_url set from this path.
  if (finished.state === 'applied' || finished.prUrl) {
    throw new FixAttemptError(
      500,
      'illegal_apply',
      'runFixAttempt must never set applied/pr_url; verified-only apply is a separate step',
    );
  }

  return { attempt: finished, twin, twinReportId };
}

/** Convenience for tests that want an explicit FakeSandboxDriver instance. */
export function fakeSandboxForTests(): FakeSandboxDriver {
  return new FakeSandboxDriver();
}
