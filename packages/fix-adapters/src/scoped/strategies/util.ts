import { isTypeScript } from '../language';
import type { FixContext, HelperRequirement, Span } from '../types';

/** Pick the TypeScript or JavaScript spelling of a helper for this file. */
export function helper(ctx: FixContext, id: string, name: string, js: string, ts: string): HelperRequirement {
  return { id, name, code: isTypeScript(ctx.language) ? ts : js };
}

/** First regex hit inside `within`, as an absolute span, or null. */
export function findIn(ctx: FixContext, re: RegExp, within: Span = ctx.scope): (Span & { groups: string[] }) | null {
  const flags = re.flags.includes('g') ? re.flags : `${re.flags}g`;
  const r = new RegExp(re.source, flags);
  const text = ctx.content.slice(within.start, within.end);
  const m = r.exec(text);
  if (!m) return null;
  return { start: within.start + m.index, end: within.start + m.index + m[0].length, groups: m.slice(1) };
}

/**
 * The request object passed directly to the flagged call, e.g. `req.query`
 * in `find(req.query)`. Only an argument inside the matched call counts.
 */
export function requestArgument(ctx: FixContext): (Span & { text: string }) | null {
  const hit = findIn(ctx, /\b(?:req|request)\.(?:query|body|params)\b(?!\s*[.[])/, ctx.match);
  return hit ? { start: hit.start, end: hit.end, text: ctx.content.slice(hit.start, hit.end) } : null;
}
