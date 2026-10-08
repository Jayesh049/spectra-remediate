import { composeFile } from './composer';
import { runGuards } from './guards';
import { rankStrategies, type StrategyRegistry } from './registry';
import {
  DEFAULT_COMPAT_RISK,
  DEFAULT_REMEDIATION_CLASS,
  type EngineResult,
  type FixContext,
  type FixProposal,
  type GuardVerdict,
  type RejectedAttempt,
  type StrategyPreference,
} from './types';

export interface ProposeOptions {
  /** Strategy ids already tried for this finding (regenerate skips them). */
  exclude?: ReadonlySet<string>;
  preference?: StrategyPreference;
  /**
   * Replaces the default single-finding check, e.g. to compose the proposal
   * with the current fixes of other findings in the same file.
   */
  verify?: (proposal: FixProposal) => GuardVerdict;
}

/**
 * Picks the best strategy that produces a fix every guard accepts.
 * Depends only on the registry and the guard contract (dependency inversion),
 * so strategies and guards can be added without touching this class.
 */
export class ScopedFixEngine {
  constructor(private readonly registry: StrategyRegistry) {}

  /** Every strategy id that could act on this finding, in default rank order. */
  candidateIds(ctx: FixContext): string[] {
    return this.registry.candidatesFor(ctx).map((s) => s.id);
  }

  propose(ctx: FixContext, opts: ProposeOptions = {}): EngineResult {
    const rejected: RejectedAttempt[] = [];
    const pool = this.registry.candidatesFor(ctx).filter((s) => !opts.exclude?.has(s.id));
    const ranked = rankStrategies(pool, opts.preference);

    for (const strategy of ranked) {
      let outcome;
      try {
        outcome = strategy.propose(ctx);
      } catch (err) {
        rejected.push({ strategyId: strategy.id, reason: `the strategy failed: ${(err as Error).message}` });
        continue;
      }
      if (outcome.kind === 'no_safe_fix') {
        rejected.push({ strategyId: strategy.id, reason: outcome.reason, ...(outcome.guidance ? { guidance: outcome.guidance } : {}) });
        continue;
      }

      const proposal: FixProposal = {
        strategyId: strategy.id,
        strategyTitle: strategy.title,
        edits: outcome.edits,
        helpers: outcome.helpers,
        summary: outcome.summary,
        whySafer: outcome.whySafer,
        // A strategy that says nothing about itself is treated as needing a person: the safe default.
        remediationClass: outcome.remediationClass ?? DEFAULT_REMEDIATION_CLASS,
        compatRisk: outcome.compatRisk ?? DEFAULT_COMPAT_RISK,
        controlIntroduced: outcome.controlIntroduced ?? '',
        validation: outcome.validation ?? [],
        ...(outcome.files?.length ? { files: outcome.files } : {}),
      };
      const verdict = opts.verify ? opts.verify(proposal) : checkAlone(ctx, proposal);
      if (!verdict.ok) {
        rejected.push({ strategyId: strategy.id, reason: `${verdict.guard} check: ${verdict.reason}` });
        continue;
      }
      return { kind: 'fix', proposal, rejected };
    }

    return {
      kind: 'no_safe_fix',
      reason:
        ranked.length === 0
          ? 'No automatic fix pattern exists for this shape of code, so it needs a manual fix.'
          : rejected[0]?.reason ?? 'No strategy produced a safe fix.',
      // The first strategy that knew what a person should do instead speaks for the manual remediation.
      guidance: rejected.find((r) => r.guidance)?.guidance ?? null,
      rejected,
    };
  }
}

/** Compose one proposal alone against the original file and run every guard. */
export function checkAlone(ctx: FixContext, proposal: FixProposal): GuardVerdict {
  const composed = composeFile({
    language: ctx.language,
    original: ctx.content,
    proposals: [{ findingId: 'finding', scope: ctx.scope, proposal }],
  });
  if (!composed.ok) return { ok: false, guard: 'compose', reason: composed.reason };
  if (composed.fixed === ctx.content) {
    return { ok: false, guard: 'effect', reason: 'the proposal would not change the file' };
  }
  return runGuards({
    filePath: ctx.filePath,
    language: ctx.language,
    original: ctx.content,
    fixed: composed.fixed,
    scopes: [ctx.scope],
    helperBlock: composed.helperBlock,
  });
}
