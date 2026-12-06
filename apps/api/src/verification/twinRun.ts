/**
 * TWIN-RUN differential fix verification (Phase 2 Slice D, WP-2.7 / 05-twin-run).
 *
 * Benign corpus: before/after twins must behave identically.
 * Attack corpus: payload must hit the original sink and be neutralized after the fix.
 * Verified only when both benignPass && attackNeutralized.
 */
import { randomUUID } from 'node:crypto';
import { exec, q1 } from '../db/client';
import type { FixAttemptState } from '../services/fixes/fixAttempts';

export interface TwinCase {
  name: string;
  /** Normalised sink / output capture for the original twin. */
  before: unknown;
  /** Normalised sink / output capture for the fixed twin. */
  after: unknown;
}

export interface TwinRunInput {
  beforeFiles?: Record<string, string>;
  afterFiles?: Record<string, string>;
  benignCases: TwinCase[];
  attackCases: TwinCase[];
}

export interface TwinRunReportBody {
  benign: { total: number; passed: number; failures: string[] };
  attack: { total: number; neutralized: number; failures: string[] };
  notes?: string[];
}

export interface TwinRunResult {
  benignPass: boolean;
  attackNeutralized: boolean;
  report: TwinRunReportBody;
}

export type TwinOutcomeState = Extract<
  FixAttemptState,
  'verified' | 'builds_but_unverified' | 'failed'
>;

/** Decide fix_attempt terminal state from twin + build signals. */
export function decideTwinOutcome(input: {
  buildOk: boolean;
  twin: TwinRunResult;
}): TwinOutcomeState {
  if (!input.buildOk) return 'failed';
  if (input.twin.benignPass && input.twin.attackNeutralized) return 'verified';
  // Build/tests passed but twin evidence is incomplete → proposal, not PR.
  return 'builds_but_unverified';
}

function compareEqual(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** Attack neutralized when before shows the payload at the sink and after does not (or sanitizes). */
function attackNeutralized(before: unknown, after: unknown): boolean {
  if (compareEqual(before, after)) return false;
  // Prefer structured sink captures when present.
  if (
    before &&
    typeof before === 'object' &&
    after &&
    typeof after === 'object' &&
    'sink' in (before as object) &&
    'sink' in (after as object)
  ) {
    const b = (before as { sink: unknown }).sink;
    const a = (after as { sink: unknown }).sink;
    if (b == null) return false;
    if (a == null) return true;
    if (typeof a === 'object' && a !== null && 'parameterized' in a && (a as { parameterized: boolean }).parameterized) {
      return true;
    }
    return !compareEqual(b, a);
  }
  return !compareEqual(before, after);
}

/** Markdown snippet for SECURITY_CHANGES.md and PR bodies (T-A4-TWIN-08). */
export function formatTwinCountsMarkdown(report: TwinRunReportBody): string {
  return [
    '## TWIN-RUN evidence',
    `- Benign: ${report.benign.passed}/${report.benign.total} passed`,
    `- Attack: ${report.attack.neutralized}/${report.attack.total} neutralized at sinks`,
  ].join('\n');
}

/**
 * Re-derive terminal outcome from persisted twin flags (T-A4-TWIN-06 evidence replay).
 * Write-once twin_run_reports store the verdict inputs; this must agree with the original run.
 */
export function replayTwinOutcomeFromFlags(input: {
  buildOk: boolean;
  benignPass: boolean;
  attackNeutralized: boolean;
  report: TwinRunReportBody;
}): TwinOutcomeState {
  return decideTwinOutcome({
    buildOk: input.buildOk,
    twin: {
      benignPass: input.benignPass,
      attackNeutralized: input.attackNeutralized,
      report: input.report,
    },
  });
}

/** Pure twin comparison used by FakeTwinRunner and future harnesses. */
export function runTwinRun(input: TwinRunInput): TwinRunResult {
  const benignFailures: string[] = [];
  for (const c of input.benignCases) {
    if (!compareEqual(c.before, c.after)) benignFailures.push(c.name);
  }
  const attackFailures: string[] = [];
  for (const c of input.attackCases) {
    if (!attackNeutralized(c.before, c.after)) attackFailures.push(c.name);
  }

  const benignPass = input.benignCases.length > 0 && benignFailures.length === 0;
  const attackOk = input.attackCases.length > 0 && attackFailures.length === 0;

  return {
    benignPass,
    attackNeutralized: attackOk,
    report: {
      benign: {
        total: input.benignCases.length,
        passed: input.benignCases.length - benignFailures.length,
        failures: benignFailures,
      },
      attack: {
        total: input.attackCases.length,
        neutralized: input.attackCases.length - attackFailures.length,
        failures: attackFailures,
      },
    },
  };
}

/**
 * In-memory twin runner for tests / FakeSandbox path.
 * Override `forceResult` to simulate hostile or happy twin outcomes without corpora.
 */
export class FakeTwinRunner {
  forceResult: TwinRunResult | null = null;

  run(input: TwinRunInput): TwinRunResult {
    if (this.forceResult) return this.forceResult;
    return runTwinRun(input);
  }
}

export async function insertTwinRunReport(input: {
  tenantId: string;
  projectId: string;
  findingId: string;
  fixAttemptId: string;
  result: TwinRunResult;
}): Promise<{ id: string }> {
  const id = randomUUID();
  const now = new Date().toISOString();
  await exec(
    `INSERT INTO twin_run_reports
       (id, tenant_id, project_id, finding_id, fix_attempt_id, benign_pass, attack_neutralized, report, created_at)
     VALUES
       ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)`,
    [
      id,
      input.tenantId,
      input.projectId,
      input.findingId,
      input.fixAttemptId,
      input.result.benignPass,
      input.result.attackNeutralized,
      JSON.stringify(input.result.report),
      now,
    ],
  );
  return { id };
}

export async function getTwinRunReport(
  tenantId: string,
  fixAttemptId: string,
): Promise<{
  id: string;
  benignPass: boolean;
  attackNeutralized: boolean;
  report: TwinRunReportBody;
} | null> {
  const row = await q1<Record<string, unknown>>(
    `SELECT id, benign_pass, attack_neutralized, report
       FROM twin_run_reports
      WHERE tenant_id = $1 AND fix_attempt_id = $2
      ORDER BY created_at DESC
      LIMIT 1`,
    [tenantId, fixAttemptId],
  );
  if (!row) return null;
  return {
    id: String(row.id),
    benignPass: Boolean(row.benign_pass),
    attackNeutralized: Boolean(row.attack_neutralized),
    report: (row.report ?? {}) as TwinRunReportBody,
  };
}
