/**
 * Live progress of one "Analyze code" run (30 Sep 2026).
 *
 * The analysis runs inside a single tenant transaction, so nothing it writes is visible to another
 * request until it commits. Progress therefore lives here, in the API process's memory: the
 * analysis reports each step, and the console reads it back through GET /remediation/progress/:id
 * without touching the database. It is a view for the person waiting, never a record: a restart
 * forgets it, and the console then simply shows "Analyzing…" as before.
 */
import type { ScanProgress } from '../scan/pipeline';

export type AnalysisStepKey = 'unpack' | 'detect' | 'scan' | 'findings' | 'explain' | 'libraries' | 'risk' | 'review';

export interface AnalysisStepDefinition {
  key: AnalysisStepKey;
  label: string;
  /** Why this step takes the time it does, in the words the console shows. */
  why: string;
  /**
   * Share of the whole bar, out of 100: roughly where the time went on a remote database once the
   * saves were batched (UnifyDev on Neon, 4 Oct 2026).
   */
  weight: number;
}

export const ANALYSIS_STEPS: readonly AnalysisStepDefinition[] = [
  { key: 'unpack', label: 'Unpacking the upload', why: 'The upload is unpacked on the server and vendored folders are left out.', weight: 5 },
  { key: 'detect', label: 'Finding the statements we can fix', why: 'Each fixable statement is saved with two database calls.', weight: 15 },
  { key: 'scan', label: 'Scanning every file', why: 'Rules, secret detection and the library list run over every text file, and the scan is recorded.', weight: 15 },
  { key: 'findings', label: 'Saving scan findings', why: 'Findings are matched with earlier scans in one query and saved in batches of 500; a finding that came back or went away also gets an audit entry.', weight: 10 },
  { key: 'explain', label: 'Explaining findings', why: 'The analyzers attach where, why and impact to each finding, a few database calls each.', weight: 25 },
  { key: 'libraries', label: 'Saving the library list', why: 'Libraries are saved in batches of 500, one database call per batch.', weight: 10 },
  { key: 'risk', label: 'Saving risk scores', why: 'Each finding gets a priority from the exploit data and its reasons; scores are saved in batches of 500.', weight: 10 },
  { key: 'review', label: 'Preparing the review', why: 'The review screen is read back from the database.', weight: 10 },
];

export type StepStatus = 'waiting' | 'running' | 'done' | 'skipped';

export interface AnalysisStepView {
  key: AnalysisStepKey;
  label: string;
  why: string;
  status: StepStatus;
  done: number | null;
  total: number | null;
  ms: number | null;
}

export interface AnalysisProgressView {
  id: string;
  status: 'running' | 'done' | 'failed';
  /** 0 to 100, weighted by step, and within the current step by items saved. */
  percent: number;
  current: AnalysisStepKey | null;
  elapsedMs: number;
  /** One database round trip, timed on the first query of the analysis. */
  roundTripMs: number | null;
  error: string | null;
  steps: AnalysisStepView[];
}

/** What the analysis calls as it goes. Every method is cheap and never throws into the caller. */
export interface AnalysisReporter {
  step(key: AnalysisStepKey, total?: number): void;
  advance(done: number, total?: number): void;
  roundTrip(ms: number): void;
  /** The scan pipeline's own events, mapped onto the steps above. */
  scan(event: ScanProgress): void;
  finish(): void;
  fail(message: string): void;
}

interface StepState {
  status: StepStatus;
  done: number | null;
  total: number | null;
  startedAt: number | null;
  ms: number | null;
}

interface Entry {
  id: string;
  tenantId: string;
  userId: string;
  startedAt: number;
  finishedAt: number | null;
  status: AnalysisProgressView['status'];
  error: string | null;
  roundTripMs: number | null;
  current: AnalysisStepKey | null;
  steps: Map<AnalysisStepKey, StepState>;
}

export const PROGRESS_ID = /^[A-Za-z0-9_-]{8,64}$/;

const FINISHED_TTL_MS = 10 * 60_000;
/** A run that never reports its end (the process was killed mid-way) is dropped after this. */
const RUNNING_TTL_MS = 3 * 60 * 60_000;
const MAX_ENTRIES = 500;

export class AnalysisProgressRegistry {
  private readonly entries = new Map<string, Entry>();

  constructor(
    private readonly options: { now?: () => number; finishedTtlMs?: number; runningTtlMs?: number; maxEntries?: number } = {}
  ) {}

  private now(): number {
    return this.options.now ? this.options.now() : Date.now();
  }

  /** Begin tracking a run. A second start with the same id replaces the first. */
  start(tenantId: string, userId: string, id: string): AnalysisReporter {
    this.sweep();
    const key = `${tenantId}:${id}`;
    this.entries.delete(key);
    const entry: Entry = {
      id,
      tenantId,
      userId,
      startedAt: this.now(),
      finishedAt: null,
      status: 'running',
      error: null,
      roundTripMs: null,
      current: null,
      steps: new Map(ANALYSIS_STEPS.map((s) => [s.key, { status: 'waiting', done: null, total: null, startedAt: null, ms: null }])),
    };
    this.entries.set(key, entry);
    // The oldest entry goes first when the map is full, so it cannot grow without bound.
    const max = this.options.maxEntries ?? MAX_ENTRIES;
    while (this.entries.size > max) this.entries.delete(this.entries.keys().next().value!);
    return this.reporter(entry);
  }

  /** The run as its owner sees it; null for an unknown id, another tenant or another user. */
  get(tenantId: string, userId: string, id: string): AnalysisProgressView | null {
    this.sweep();
    const entry = this.entries.get(`${tenantId}:${id}`);
    if (!entry || entry.userId !== userId) return null;
    return this.view(entry);
  }

  size(): number {
    return this.entries.size;
  }

  private sweep(): void {
    const now = this.now();
    const finishedTtl = this.options.finishedTtlMs ?? FINISHED_TTL_MS;
    const runningTtl = this.options.runningTtlMs ?? RUNNING_TTL_MS;
    for (const [key, entry] of this.entries) {
      const expired = entry.finishedAt !== null ? now - entry.finishedAt > finishedTtl : now - entry.startedAt > runningTtl;
      if (expired) this.entries.delete(key);
    }
  }

  private reporter(entry: Entry): AnalysisReporter {
    const closeCurrent = (status: StepStatus) => {
      if (!entry.current) return;
      const state = entry.steps.get(entry.current)!;
      state.status = status;
      state.ms = state.startedAt !== null ? this.now() - state.startedAt : null;
      if (status === 'done' && state.total !== null) state.done = state.total;
    };

    const step = (key: AnalysisStepKey, total?: number) => {
      if (entry.status !== 'running' || entry.current === key) {
        if (entry.current === key && total !== undefined) entry.steps.get(key)!.total = total;
        return;
      }
      closeCurrent('done');
      // Steps this run does not have (no upload to unpack for an existing project) are skipped.
      const index = ANALYSIS_STEPS.findIndex((s) => s.key === key);
      for (const earlier of ANALYSIS_STEPS.slice(0, index)) {
        const state = entry.steps.get(earlier.key)!;
        if (state.status === 'waiting') state.status = 'skipped';
      }
      const state = entry.steps.get(key)!;
      state.status = 'running';
      state.startedAt = this.now();
      state.done = total !== undefined ? 0 : null;
      state.total = total ?? null;
      entry.current = key;
    };

    const advance = (done: number, total?: number) => {
      if (entry.status !== 'running' || !entry.current) return;
      const state = entry.steps.get(entry.current)!;
      if (total !== undefined) state.total = total;
      state.done = state.total !== null ? Math.min(done, state.total) : done;
    };

    return {
      step,
      advance,
      roundTrip: (ms) => {
        if (entry.roundTripMs === null && Number.isFinite(ms) && ms >= 0) entry.roundTripMs = Math.round(ms);
      },
      scan: (event) => {
        if (entry.current !== event.step) step(event.step, event.total);
        if (event.done !== undefined) advance(event.done, event.total);
      },
      finish: () => {
        if (entry.status !== 'running') return;
        closeCurrent('done');
        for (const state of entry.steps.values()) if (state.status === 'waiting') state.status = 'skipped';
        entry.current = null;
        entry.status = 'done';
        entry.finishedAt = this.now();
      },
      fail: (message) => {
        if (entry.status !== 'running') return;
        closeCurrent('waiting');
        entry.status = 'failed';
        entry.error = message;
        entry.finishedAt = this.now();
      },
    };
  }

  private view(entry: Entry): AnalysisProgressView {
    let percent = 0;
    for (const def of ANALYSIS_STEPS) {
      const state = entry.steps.get(def.key)!;
      if (state.status === 'done' || state.status === 'skipped') percent += def.weight;
      else if (state.status === 'running' && state.total && state.done !== null) percent += (def.weight * state.done) / state.total;
    }
    if (entry.status === 'done') percent = 100;
    const end = entry.finishedAt ?? this.now();
    return {
      id: entry.id,
      status: entry.status,
      // A running analysis never shows 100: the last step is still going.
      percent: entry.status === 'done' ? 100 : Math.min(99, Math.floor(percent)),
      current: entry.current,
      elapsedMs: end - entry.startedAt,
      roundTripMs: entry.roundTripMs,
      error: entry.error,
      steps: ANALYSIS_STEPS.map((def) => {
        const state = entry.steps.get(def.key)!;
        const ms = state.status === 'running' && state.startedAt !== null ? this.now() - state.startedAt : state.ms;
        return { key: def.key, label: def.label, why: def.why, status: state.status, done: state.done, total: state.total, ms };
      }),
    };
  }
}

/** The one registry the API uses. */
export const analysisProgress = new AnalysisProgressRegistry();
