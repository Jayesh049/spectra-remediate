import type { StrategyPreference } from '@aisecurity/fix-adapters';

export interface ParsedFeedback {
  preference: StrategyPreference;
  /** Plain descriptions of what was understood, shown back to the user. */
  understood: string[];
}

const NEGATION = String.raw`\b(?:no|not|don'?t|do not|never|without|avoid|stop)\b`;

const AVOID_HELPERS = new RegExp(
  String.raw`${NEGATION}[^.!?]{0,40}\b(?:helpers?|functions?|imports?|extra code|new code|dependenc(?:y|ies))\b|\binline\b|\bone[- ]liner\b`,
  'i'
);
const AVOID_REJECTING = new RegExp(
  String.raw`${NEGATION}[^.!?]{0,40}\b(?:reject\w*|throw\w*|errors?|400|fail\w*|block\w*|break\w*)\b`,
  'i'
);
const KEEP_HTML = /\b(?:keep|preserve|still|need|want|allow)\b[^.!?]{0,40}\b(?:html|markup|formatting|bold|italics?|links?|rich text)\b/i;
const STRICTER = /\b(?:stricter|strict|tighter|more secure|safer|harder|paranoid)\b/i;
const REJECT_WORDS = /\b(?:reject|block|fail loudly|throw)\b/i;

/**
 * Turns free-text feedback into strategy preferences, deterministically.
 * It only steers the choice between catalog strategies; it never generates code.
 */
export function parseFeedback(feedback: string | null | undefined): ParsedFeedback {
  const text = (feedback ?? '').trim();
  const preference: StrategyPreference = {};
  const understood: string[] = [];
  if (!text) return { preference, understood };

  if (AVOID_HELPERS.test(text)) {
    preference.avoidHelpers = true;
    understood.push('prefer a fix that adds no helper or import');
  }
  if (AVOID_REJECTING.test(text)) {
    preference.avoidRejectingInput = true;
    understood.push('do not reject or error on requests');
  }
  if (KEEP_HTML.test(text)) {
    preference.keepHtml = true;
    understood.push('keep rendering HTML, sanitised');
  }
  if (STRICTER.test(text) || (!preference.avoidRejectingInput && REJECT_WORDS.test(text))) {
    preference.stricter = true;
    understood.push('prefer the strictest option');
  }
  return { preference, understood };
}
