/**
 * The analyzer registry (Phase 9).
 *
 * Holds the analyzers, asks each whether it can look at a target, runs the ones that say yes in
 * priority order, and keeps one analyzer's failure from costing the others their results. It is
 * also the `Detector` the real-time pipeline calls, so traffic and static scans share one set of
 * analyzers.
 */
import type { Detection, Detector, RequestContext } from '../security-core';
import type { AnalysisRun, AnalysisTarget, AnalyzerError, IWeaknessAnalyzer } from './types';

export class DuplicateAnalyzerError extends Error {
  constructor(id: string) {
    super(`An analyzer with id ${id} is already registered.`);
    this.name = 'DuplicateAnalyzerError';
  }
}

export class AnalyzerRegistry implements Detector {
  private readonly analyzers = new Map<string, IWeaknessAnalyzer>();

  register(analyzer: IWeaknessAnalyzer): this {
    if (this.analyzers.has(analyzer.id)) throw new DuplicateAnalyzerError(analyzer.id);
    this.analyzers.set(analyzer.id, analyzer);
    return this;
  }

  get(id: string): IWeaknessAnalyzer | undefined {
    return this.analyzers.get(id);
  }

  /** Every analyzer, in the order they run. */
  list(): IWeaknessAnalyzer[] {
    return [...this.analyzers.values()].sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id));
  }

  /** The analyzers that want this target. */
  select(target: AnalysisTarget): IWeaknessAnalyzer[] {
    return this.list().filter((a) => {
      try {
        return a.canAnalyze(target);
      } catch {
        return false;
      }
    });
  }

  /** analyze -> collectEvidence -> calculateConfidence -> generateFinding, for every analyzer that applies. */
  async run(target: AnalysisTarget): Promise<AnalysisRun> {
    const started = Date.now();
    const detections: Detection[] = [];
    const errors: AnalyzerError[] = [];
    const ran: string[] = [];
    const skipped: string[] = [];

    for (const analyzer of this.list()) {
      let applies = false;
      try {
        applies = analyzer.canAnalyze(target);
      } catch {
        applies = false;
      }
      if (!applies) {
        skipped.push(analyzer.id);
        continue;
      }
      ran.push(analyzer.id);

      let candidates;
      try {
        candidates = await analyzer.analyze(target);
      } catch (error) {
        errors.push({ analyzer: analyzer.id, step: 'analyze', message: messageOf(error) });
        continue;
      }

      for (const candidate of candidates) {
        let evidence;
        try {
          evidence = await analyzer.collectEvidence(candidate, target);
        } catch (error) {
          errors.push({ analyzer: analyzer.id, step: 'collectEvidence', message: messageOf(error), fingerprint: candidate.fingerprint });
          continue;
        }
        let confidence;
        try {
          confidence = analyzer.calculateConfidence(candidate, evidence);
        } catch (error) {
          errors.push({ analyzer: analyzer.id, step: 'calculateConfidence', message: messageOf(error), fingerprint: candidate.fingerprint });
          continue;
        }
        try {
          detections.push(analyzer.generateFinding(candidate, evidence, confidence, target));
        } catch (error) {
          errors.push({ analyzer: analyzer.id, step: 'generateFinding', message: messageOf(error), fingerprint: candidate.fingerprint });
        }
      }
    }

    return { detections, ran, skipped, errors, durationMs: Date.now() - started };
  }

  /** The real-time pipeline's Detector: one observed request in, detections out. */
  async detect(context: RequestContext): Promise<Detection[]> {
    const run = await this.run({ tenantId: context.tenantId, projectId: context.projectId, context });
    return run.detections;
  }
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

let defaultRegistry: AnalyzerRegistry | null = null;

/**
 * The registry the scan and the pipeline use unless given another. Analyzers register themselves
 * here as they land (Phase 4 onwards); the framework itself ships with none, on purpose.
 */
export function getDefaultRegistry(): AnalyzerRegistry {
  if (!defaultRegistry) defaultRegistry = new AnalyzerRegistry();
  return defaultRegistry;
}

/** For tests and for a caller that wants a different set: swap the default registry. */
export function setDefaultRegistry(registry: AnalyzerRegistry | null): void {
  defaultRegistry = registry;
}
