import type { FixContext, FixStrategy, ProjectFacts, Span, StrategyOutcome } from '../types';
import { callArguments, concatPieces, parameterize, templatePieces, unescapeJs, type Piece } from './parse';

type PlaceholderStyle = 'positional' | 'numbered';

/** pg binds `$1, $2`; mysql and mysql2 bind `?`. Anything else is a guess, so refuse. */
function placeholderStyle(project: ProjectFacts): PlaceholderStyle | null {
  const deps = project.npmDependencies;
  const numbered = deps.has('pg');
  const positional = deps.has('mysql') || deps.has('mysql2');
  if (numbered === positional) return null;
  return numbered ? 'numbered' : 'positional';
}

interface QueryCall {
  argument: Span;
  pieces: Piece[];
}

/** The `query(...)` / `execute(...)` call whose single argument holds the flagged match. */
function findQueryCall(ctx: FixContext): QueryCall | 'has-params' | null {
  const text = ctx.content.slice(ctx.scope.start, ctx.scope.end);
  const call = /\b(?:query|execute)\s*\(/g;
  for (let m = call.exec(text); m; m = call.exec(text)) {
    const nameStart = ctx.scope.start + m.index;
    const open = nameStart + m[0].length - 1;
    const parsed = callArguments(ctx.content, open, ctx.scope.end);
    // The detector's match may start at the method name (`query(`) or inside the arguments (`+ req.query`).
    if (!parsed || ctx.match.start < nameStart || ctx.match.start > parsed.close) continue;
    if (parsed.args.length !== 1) return 'has-params';
    const argument = parsed.args[0];
    const raw = ctx.content.slice(argument.start, argument.end);
    const pieces = raw.startsWith('`') ? templatePieces(raw) : concatPieces(ctx.content, argument, `'"`);
    if (!pieces) return null;
    return {
      argument,
      pieces: pieces.map((p) => (p.kind === 'text' ? { kind: 'text', text: unescapeJs(p.text) } : p)),
    };
  }
  return null;
}

export const sqlPlaceholders: FixStrategy = {
  id: 'sql-placeholders',
  title: 'Use bound query parameters',
  vulnClasses: ['sql-string-building'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 2 },
  appliesTo: (ctx) => ctx.language !== 'cs',
  propose(ctx): StrategyOutcome {
    const style = placeholderStyle(ctx.project);
    if (!style) {
      return {
        kind: 'no_safe_fix',
        reason:
          'Could not tell whether this project talks to Postgres (pg) or MySQL (mysql / mysql2), ' +
          'and the placeholder syntax differs, so rewriting the query would be a guess.',
      };
    }
    const call = findQueryCall(ctx);
    if (call === 'has-params') {
      return {
        kind: 'no_safe_fix',
        reason: 'The query already passes a parameter list, so merging new parameters into it needs a person.',
      };
    }
    if (!call) {
      return {
        kind: 'no_safe_fix',
        reason: 'The SQL is not a plain template or string concatenation inside query() / execute().',
      };
    }

    const bound = parameterize(call.pieces, (i) => (style === 'numbered' ? `$${i + 1}` : '?'));
    if (!bound) {
      return {
        kind: 'no_safe_fix',
        reason:
          "A request value sits inside a larger quoted SQL fragment (for example LIKE '%value%'), " +
          'which needs the pattern built in the parameter instead. That rewrite is left to a person.',
      };
    }

    return {
      kind: 'fix',
      edits: [
        {
          start: call.argument.start,
          end: call.argument.end,
          text: `${JSON.stringify(bound.sql)}, [${bound.params.join(', ')}]`,
        },
      ],
      helpers: [],
      summary: `Moved ${bound.params.length} value(s) out of the SQL text into bound parameters (${bound.params.join(', ')}).`,
      whySafer:
        "The values were pasted into the SQL text, so input like ' OR '1'='1 became part of the query. " +
        'Bound parameters are sent to the database separately from the SQL, so they are always treated as data. ' +
        'Quotes around a value are dropped because the driver now handles its type.',
    };
  },
};
