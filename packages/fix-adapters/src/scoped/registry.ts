import { CONFIG_STRATEGIES } from './strategies/config';
import { CONFIG_MISSING_STRATEGIES } from './strategies/configMissing';
import { CSHARP_MISSING_STRATEGIES } from './strategies/csharpMissing';
import { adoNetParameters, dapperParameters, efInterpolated, efRawPlaceholder } from './strategies/dotnet';
import { mongoInlineStrip, mongoRejectOperators, mongoSanitizeFilter, whereToEquality } from './strategies/nosql';
import { sqlPlaceholders } from './strategies/sql';
import { domSanitize, domTextContent, jsxDompurify, jsxTextChild, ngSanitize, razorEncode } from './strategies/xss';
import type { FixContext, FixStrategy, StrategyPreference } from './types';

/**
 * The catalog of fixes. Registration order is the default rank within a
 * vulnerability class: least behavior change first.
 */
export class StrategyRegistry {
  private readonly strategies: FixStrategy[] = [];
  private readonly ids = new Set<string>();

  register(...strategies: FixStrategy[]): this {
    for (const s of strategies) {
      if (this.ids.has(s.id)) throw new Error(`Duplicate fix strategy id: ${s.id}`);
      this.ids.add(s.id);
      this.strategies.push(s);
    }
    return this;
  }

  get(id: string): FixStrategy | undefined {
    return this.strategies.find((s) => s.id === id);
  }

  all(): readonly FixStrategy[] {
    return this.strategies;
  }

  /** Strategies for this finding's class that can act on this code, in default rank order. */
  candidatesFor(ctx: FixContext): FixStrategy[] {
    return this.strategies.filter((s) => s.vulnClasses.includes(ctx.vulnClass) && s.appliesTo(ctx));
  }
}

export function createDefaultRegistry(): StrategyRegistry {
  return new StrategyRegistry().register(
    mongoSanitizeFilter,
    mongoInlineStrip,
    mongoRejectOperators,
    whereToEquality,
    sqlPlaceholders,
    adoNetParameters,
    dapperParameters,
    efInterpolated,
    efRawPlaceholder,
    jsxTextChild,
    jsxDompurify,
    domTextContent,
    domSanitize,
    ngSanitize,
    razorEncode,
    ...CONFIG_STRATEGIES,
    ...CONFIG_MISSING_STRATEGIES,
    ...CSHARP_MISSING_STRATEGIES
  );
}

/** A mismatch with stated feedback outweighs any difference in default rank. */
const MISMATCH = 100;

/**
 * Deterministic re-ranking from user feedback. Stable: strategies the
 * feedback says nothing about keep their default order.
 */
export function rankStrategies(candidates: readonly FixStrategy[], preference: StrategyPreference = {}): FixStrategy[] {
  return candidates
    .map((strategy, index) => ({ strategy, index, score: index + penalty(strategy, preference) }))
    .sort((a, b) => a.score - b.score || a.index - b.index)
    .map((x) => x.strategy);
}

function penalty(s: FixStrategy, p: StrategyPreference): number {
  let score = 0;
  if (p.avoidHelpers && s.traits.addsHelper) score += MISMATCH;
  if (p.avoidRejectingInput && s.traits.rejectsInput) score += MISMATCH;
  if (p.keepHtml && !s.traits.keepsHtml) score += MISMATCH;
  if (p.stricter) score -= s.traits.strictness * 10;
  return score;
}
