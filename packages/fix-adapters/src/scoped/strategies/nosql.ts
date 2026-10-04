import type { FixContext, FixStrategy, StrategyOutcome } from '../types';
import { findIn, helper, requestArgument } from './util';

const NOT_A_REQUEST_ARG: StrategyOutcome = {
  kind: 'no_safe_fix',
  reason: 'The flagged call does not receive a request object directly, so there is nothing to wrap safely.',
};

/** Keeps plain values and arrays of plain values; drops `$` keys and nested objects. */
const SANITIZE_JS = `function sanitizeMongoFilter(input) {
  if (!input || typeof input !== 'object') return {};
  const safe = {};
  for (const [key, value] of Object.entries(input)) {
    if (key.startsWith('$')) continue;
    const plain = (v) => v === null || typeof v !== 'object';
    if (Array.isArray(value) ? !value.every(plain) : !plain(value)) continue;
    safe[key] = value;
  }
  return safe;
}`;

const SANITIZE_TS = `function sanitizeMongoFilter(input: unknown): Record<string, unknown> {
  if (!input || typeof input !== 'object') return {};
  const safe: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input as Record<string, unknown>)) {
    if (key.startsWith('$')) continue;
    const plain = (v: unknown) => v === null || typeof v !== 'object';
    if (Array.isArray(value) ? !value.every(plain) : !plain(value)) continue;
    safe[key] = value;
  }
  return safe;
}`;

const REJECT_JS = `function rejectMongoOperators(input) {
  if (!input || typeof input !== 'object') return {};
  for (const [key, value] of Object.entries(input)) {
    const nested = value !== null && typeof value === 'object' && !Array.isArray(value);
    if (key.startsWith('$') || nested) {
      const error = new Error('Query operators are not allowed');
      error.statusCode = 400;
      throw error;
    }
  }
  return input;
}`;

const REJECT_TS = `function rejectMongoOperators<T>(input: T): T {
  if (!input || typeof input !== 'object') return {} as T;
  for (const [key, value] of Object.entries(input as Record<string, unknown>)) {
    const nested = value !== null && typeof value === 'object' && !Array.isArray(value);
    if (key.startsWith('$') || nested) {
      const error = new Error('Query operators are not allowed') as Error & { statusCode?: number };
      error.statusCode = 400;
      throw error;
    }
  }
  return input;
}`;

const OPERATOR_WHY =
  'Query strings like ?password[$ne]=x arrive as objects, which Mongo reads as operators. ' +
  'The filter can no longer carry $ keys or nested objects, so a lookup cannot be turned into $ne, $gt or $where. ';

export const mongoSanitizeFilter: FixStrategy = {
  id: 'mongo-sanitize-filter',
  title: 'Sanitize the filter',
  vulnClasses: ['nosql-operator-injection'],
  traits: { addsHelper: true, rejectsInput: false, keepsHtml: false, strictness: 2 },
  appliesTo: (ctx) => requestArgument(ctx) !== null,
  propose(ctx) {
    const arg = requestArgument(ctx);
    if (!arg) return NOT_A_REQUEST_ARG;
    return {
      kind: 'fix',
      edits: [{ start: arg.start, end: arg.end, text: `sanitizeMongoFilter(${arg.text})` }],
      helpers: [helper(ctx, 'mongo-sanitize-filter', 'sanitizeMongoFilter', SANITIZE_JS, SANITIZE_TS)],
      summary: `Wrapped ${arg.text} in sanitizeMongoFilter() before it reaches the query.`,
      whySafer: `${OPERATOR_WHY}Plain values and lists of plain values pass through unchanged.`,
    };
  },
};

export const mongoRejectOperators: FixStrategy = {
  id: 'mongo-reject-operators',
  title: 'Reject operator input',
  vulnClasses: ['nosql-operator-injection'],
  traits: { addsHelper: true, rejectsInput: true, keepsHtml: false, strictness: 3 },
  appliesTo: (ctx) => requestArgument(ctx) !== null,
  propose(ctx) {
    const arg = requestArgument(ctx);
    if (!arg) return NOT_A_REQUEST_ARG;
    return {
      kind: 'fix',
      edits: [{ start: arg.start, end: arg.end, text: `rejectMongoOperators(${arg.text})` }],
      helpers: [helper(ctx, 'mongo-reject-operators', 'rejectMongoOperators', REJECT_JS, REJECT_TS)],
      summary: `Requests whose ${arg.text} contains operators are rejected with an error tagged 400.`,
      whySafer: `${OPERATOR_WHY}Instead of silently dropping them, the request fails loudly, so probing shows up in your logs. Your existing error handler decides the response.`,
    };
  },
};

export const mongoInlineStrip: FixStrategy = {
  id: 'mongo-inline-strip',
  title: 'Strip operators inline (no helper)',
  vulnClasses: ['nosql-operator-injection'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 2 },
  appliesTo: (ctx) => requestArgument(ctx) !== null,
  propose(ctx) {
    const arg = requestArgument(ctx);
    if (!arg) return NOT_A_REQUEST_ARG;
    const plain = '(v) => v === null || typeof v !== \'object\'';
    const expr =
      `Object.fromEntries(Object.entries(${arg.text} ?? {}).filter(([k, v]) => !k.startsWith('$') && ` +
      `(Array.isArray(v) ? v.every(${plain}) : (${plain})(v))))`;
    return {
      kind: 'fix',
      edits: [{ start: arg.start, end: arg.end, text: expr }],
      helpers: [],
      summary: `Filtered ${arg.text} inline, keeping only plain values, with no new function added.`,
      whySafer: `${OPERATOR_WHY}Everything happens inside the flagged line, so nothing else in the file changes.`,
    };
  },
};

/** `$where: \`this.field == '${expr}'\``  →  `field: String(expr)` */
const WHERE_EQUALITY = /\$where\s*:\s*`\s*this\.([A-Za-z_$][\w$]*)\s*={2,3}\s*(['"])\$\{([^`}]+)\}\2\s*`/;

export const whereToEquality: FixStrategy = {
  id: 'where-to-equality',
  title: 'Replace $where with an equality filter',
  vulnClasses: ['nosql-where-injection'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 2 },
  // Always a candidate, so an unsupported $where shape reports the specific reason instead of a generic one.
  appliesTo: () => true,
  propose(ctx: FixContext): StrategyOutcome {
    const hit = findIn(ctx, WHERE_EQUALITY);
    if (!hit) {
      return {
        kind: 'no_safe_fix',
        reason:
          'This $where is not a simple "this.field == value" comparison, so it cannot be rewritten ' +
          'into a filter without guessing what it is meant to match.',
      };
    }
    const [field, , expr] = hit.groups;
    return {
      kind: 'fix',
      edits: [{ start: hit.start, end: hit.end, text: `${field}: String(${expr.trim()})` }],
      helpers: [],
      summary: `Replaced the $where JavaScript expression with the filter { ${field}: String(${expr.trim()}) }.`,
      whySafer:
        '$where runs JavaScript inside the database, and the request value was pasted into that code. ' +
        'A plain equality filter treats the value strictly as data, so input like \' || \'1\'==\'1 can no ' +
        'longer rewrite the query. String() keeps the original comparison, which was already against text.',
    };
  },
};
