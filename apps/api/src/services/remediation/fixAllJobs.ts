/**
 * "Fix all" and retest jobs in memory, so the console can follow one while it runs (5 Oct 2026). Only
 * the person who started a job, in their tenant, can read it. Finished jobs are forgotten after an
 * hour; what matters is kept elsewhere (the fixed files on disk, the audit log, the reported issues).
 */
import { nanoid } from 'nanoid';
import type { FixAllProgress, FixAllResult } from './fixAll';
import type { ReportRetestResult } from './reportRetest';

/** `Progress` is what a running job reports between start and finish; the remediation jobs report FixAllProgress. */
export interface JobView<Result, Progress = FixAllProgress> {
  id: string;
  sessionId: string;
  status: 'running' | 'done' | 'failed';
  progress: Progress | null;
  result: Result | null;
  error: string | null;
  elapsedMs: number;
}

export type FixAllJobView = JobView<FixAllResult>;
export type RetestJobView = JobView<ReportRetestResult>;

interface Entry<Result, Progress> extends Omit<JobView<Result, Progress>, 'elapsedMs'> {
  tenantId: string;
  userId: string;
  startedAt: number;
  finishedAt: number | null;
}

const FINISHED_TTL = 60 * 60 * 1000;
const RUNNING_TTL = 6 * 60 * 60 * 1000;

export class JobRegistry<Result, Progress = FixAllProgress> {
  private readonly jobs = new Map<string, Entry<Result, Progress>>();

  start(input: { tenantId: string; userId: string; sessionId: string }) {
    this.sweep();
    const id = nanoid();
    const entry: Entry<Result, Progress> = { id, sessionId: input.sessionId, tenantId: input.tenantId, userId: input.userId, status: 'running', progress: null, result: null, error: null, startedAt: Date.now(), finishedAt: null };
    this.jobs.set(id, entry);
    return {
      id,
      progress: (p: Progress) => {
        entry.progress = p;
      },
      finish: (result: Result) => {
        Object.assign(entry, { status: 'done', result, finishedAt: Date.now(), progress: null });
      },
      fail: (error: string) => {
        Object.assign(entry, { status: 'failed', error, finishedAt: Date.now() });
      },
    };
  }

  get(tenantId: string, userId: string, id: string): JobView<Result, Progress> | null {
    const e = this.jobs.get(id);
    if (!e || e.tenantId !== tenantId || e.userId !== userId) return null;
    const { tenantId: _t, userId: _u, startedAt, finishedAt, ...view } = e;
    return { ...view, elapsedMs: (finishedAt ?? Date.now()) - startedAt };
  }

  /** Any job of the tenant, whoever started it: for work the whole workspace follows (a collection run). */
  getInTenant(tenantId: string, id: string): JobView<Result, Progress> | null {
    const e = this.jobs.get(id);
    if (!e || e.tenantId !== tenantId) return null;
    const { tenantId: _t, userId: _u, startedAt, finishedAt, ...view } = e;
    return { ...view, elapsedMs: (finishedAt ?? Date.now()) - startedAt };
  }

  /** Drop a job from memory: for tests, and for a job whose record is kept elsewhere. */
  forget(id: string): void {
    this.jobs.delete(id);
  }

  private sweep() {
    const now = Date.now();
    for (const [id, e] of this.jobs) {
      if ((e.finishedAt && now - e.finishedAt > FINISHED_TTL) || now - e.startedAt > RUNNING_TTL) this.jobs.delete(id);
    }
  }
}

export const fixAllJobs = new JobRegistry<FixAllResult>();
export const retestJobs = new JobRegistry<ReportRetestResult>();
