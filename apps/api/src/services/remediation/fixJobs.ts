/**
 * Fix jobs in flight (Remediate search, 4 Oct 2026).
 *
 * Fixing one vulnerability takes minutes when the application is built, tested and run, so the
 * request that asks for it answers at once with a job id and the console follows the job. The job's
 * progress lives here, in the API process's memory, the same way an analysis reports its steps: it is
 * a view for the person waiting, never a record. What the job decides is written to the database.
 */
import { nanoid } from 'nanoid';
import type { AttemptEvidence, FixJobResult, FixTarget, JobReporter, JobStep } from './fixJob';

export interface FixJobView {
  id: string;
  sessionId: string;
  status: 'running' | 'done' | 'failed';
  target: FixTarget;
  /** What the job is doing right now, in plain words. */
  current: { step: JobStep; detail: string } | null;
  steps: Array<{ step: JobStep; detail: string; at: string }>;
  attempts: AttemptEvidence[];
  elapsedMs: number;
  result: FixJobResult | null;
  error: string | null;
}

interface Entry extends Omit<FixJobView, 'elapsedMs'> {
  tenantId: string;
  userId: string;
  startedAt: number;
  finishedAt: number | null;
}

export const JOB_ID = /^[A-Za-z0-9_-]{8,64}$/;

const FINISHED_TTL_MS = 30 * 60_000;
const RUNNING_TTL_MS = 3 * 60 * 60_000;
const MAX_ENTRIES = 200;

export class FixJobRegistry {
  private readonly jobs = new Map<string, Entry>();

  constructor(private readonly options: { now?: () => number; finishedTtlMs?: number; runningTtlMs?: number; maxEntries?: number } = {}) {}

  private now(): number {
    return this.options.now ? this.options.now() : Date.now();
  }

  /** Begin a job and get the reporter it writes its progress to. */
  start(input: { tenantId: string; userId: string; sessionId: string; target: FixTarget }): { id: string; reporter: JobReporter } {
    this.sweep();
    const id = nanoid();
    const entry: Entry = {
      id,
      sessionId: input.sessionId,
      tenantId: input.tenantId,
      userId: input.userId,
      status: 'running',
      target: input.target,
      current: null,
      steps: [],
      attempts: [],
      result: null,
      error: null,
      startedAt: this.now(),
      finishedAt: null,
    };
    this.jobs.set(id, entry);
    while (this.jobs.size > (this.options.maxEntries ?? MAX_ENTRIES)) this.jobs.delete(this.jobs.keys().next().value!);
    return {
      id,
      reporter: {
        step: (step, detail) => {
          if (entry.status !== 'running') return;
          entry.current = { step, detail };
          entry.steps.push({ step, detail, at: new Date(this.now()).toISOString() });
        },
        attempt: (evidence) => {
          if (entry.status === 'running') entry.attempts.push(evidence);
        },
      },
    };
  }

  finish(id: string, result: FixJobResult): void {
    const entry = this.jobs.get(id);
    if (!entry || entry.status !== 'running') return;
    entry.status = 'done';
    entry.result = result;
    entry.attempts = result.attempts;
    entry.current = null;
    entry.finishedAt = this.now();
  }

  fail(id: string, message: string): void {
    const entry = this.jobs.get(id);
    if (!entry || entry.status !== 'running') return;
    entry.status = 'failed';
    entry.error = message;
    entry.current = null;
    entry.finishedAt = this.now();
  }

  /** The job as its owner sees it; null for an unknown id, another tenant or another person. */
  get(tenantId: string, userId: string, id: string): FixJobView | null {
    this.sweep();
    const entry = this.jobs.get(id);
    if (!entry || entry.tenantId !== tenantId || entry.userId !== userId) return null;
    const { tenantId: _t, userId: _u, startedAt, finishedAt, ...view } = entry;
    return { ...view, elapsedMs: (finishedAt ?? this.now()) - startedAt };
  }

  size(): number {
    return this.jobs.size;
  }

  private sweep(): void {
    const now = this.now();
    const finishedTtl = this.options.finishedTtlMs ?? FINISHED_TTL_MS;
    const runningTtl = this.options.runningTtlMs ?? RUNNING_TTL_MS;
    for (const [id, entry] of this.jobs) {
      const expired = entry.finishedAt !== null ? now - entry.finishedAt > finishedTtl : now - entry.startedAt > runningTtl;
      if (expired) this.jobs.delete(id);
    }
  }
}

/** The one registry the API uses. */
export const fixJobs = new FixJobRegistry();
