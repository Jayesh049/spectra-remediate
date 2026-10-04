import type { FixContext, FixStrategy, Span, StrategyOutcome } from '../types';
import { callArguments, concatPieces, interpolatedPieces, parameterize, structuralPosition, type Piece } from './parse';

/**
 * .NET SQL strategies. Each turns one concatenated or interpolated SQL string into a fixed statement
 * with bound parameters, for the API the code already uses: EF Core raw SQL, an ADO.NET command, or
 * Dapper. None of them touches anything but the flagged statement (and, for Dapper, the local that
 * feeds it inside the same scope), and all of them refuse when the value is not a value: a column
 * name, a keyword, a whole clause. Binding those compiles and silently breaks the feature.
 */

/** Raw EF Core API → its parameterising counterpart. */
const INTERPOLATED_NAME: Record<string, string> = {
  FromSqlRaw: 'FromSqlInterpolated',
  ExecuteSqlRaw: 'ExecuteSqlInterpolated',
  ExecuteSqlRawAsync: 'ExecuteSqlInterpolatedAsync',
  SqlQueryRaw: 'SqlQuery',
};

const RAW_CALL = /\b(FromSqlRaw|ExecuteSqlRawAsync|ExecuteSqlRaw|SqlQueryRaw)\s*(<[^>(]*>)?\s*\(/g;

const BOUND_PARAMETERS = 'bound SQL parameters (the statement text is constant; caller values travel typed and separate)';

const VALIDATION = [
  'Build the project: the rewritten call is type-checked by the compiler.',
  'Call the endpoint with a value that worked before the change and compare the response with the original.',
  "Send ' OR '1'='1 in the same parameter: the response must not widen to other rows, and a lone quote must not cause a server error.",
];

const EF_WHY = "The value was glued into the SQL text, so input like ' OR '1'='1 became part of the query. ";

interface RawSqlCall {
  method: string;
  generic: string;
  /** From the method name to the end of the first argument: the only text rewritten. */
  replace: Span;
  pieces: Piece[];
}

type Located = RawSqlCall | { refused: string };

const NOT_A_PLAIN_STRING =
  'The SQL is not a plain "..." + value concatenation or a simple $"..." string, so it cannot be parameterised without guessing.';

function sqlPieces(content: string, argument: Span): Piece[] | null {
  const raw = content.slice(argument.start, argument.end);
  return raw.startsWith('$"') ? interpolatedPieces(raw) : concatPieces(content, argument, '"');
}

function locate(ctx: FixContext): Located {
  const text = ctx.content.slice(ctx.scope.start, ctx.scope.end);
  RAW_CALL.lastIndex = 0;
  for (let m = RAW_CALL.exec(text); m; m = RAW_CALL.exec(text)) {
    const nameStart = ctx.scope.start + m.index;
    const open = nameStart + m[0].length - 1;
    const parsed = callArguments(ctx.content, open, ctx.scope.end);
    if (!parsed || ctx.match.start < nameStart || ctx.match.start > parsed.close) continue;
    if (parsed.args.length !== 1) {
      return { refused: 'The raw SQL call already passes parameters, so merging more into it needs a person.' };
    }
    const argument = parsed.args[0];
    const pieces = sqlPieces(ctx.content, argument);
    if (!pieces) return { refused: NOT_A_PLAIN_STRING };
    return { method: m[1], generic: m[2] ?? '', replace: { start: nameStart, end: argument.end }, pieces };
  }
  return { refused: 'No FromSqlRaw / ExecuteSqlRaw / SqlQueryRaw call was found in the flagged statement.' };
}

/**
 * Marks where each bound value goes while the SQL is re-escaped. Delimited by
 * NUL (written as the \x00 escape), which cannot occur in SQL source text, so it
 * never collides with numbers such as LIMIT 10 or id = 100000.
 */
const SENTINEL = /\x00(\d+)\x00/g;
const EMBEDDED_VALUE_REFUSAL =
  "A value sits inside a larger quoted SQL fragment (for example LIKE '%value%'), which needs the " +
  'pattern built in the parameter instead. That rewrite is left to a person.';

/** Bind every value, escaping literal braces because both EF target APIs treat `{}` specially. */
function bind(pieces: Piece[]): { body: string; params: string[] } | null {
  const bound = parameterize(pieces, (i) => `\x00${i}\x00`);
  if (!bound) return null;
  return { body: bound.sql.replace(/[{}]/g, (b) => b + b), params: bound.params };
}

/** The refusal every SQL strategy shares when a value is used as an identifier, keyword or clause. */
function structuralRefusal(pieces: readonly Piece[]): StrategyOutcome | null {
  const hit = structuralPosition(pieces);
  if (!hit) return null;
  return {
    kind: 'no_safe_fix',
    reason:
      `The value ${pieces[hit.index].text} is used as a ${hit.role}. A bound parameter cannot take that place: ` +
      'the code would still compile and the query would stop doing what it does now.',
    guidance: hit.guidance,
  };
}

export const efInterpolated: FixStrategy = {
  id: 'ef-interpolated',
  title: 'Switch to the interpolated EF Core API',
  vulnClasses: ['ef-raw-sql'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 2 },
  appliesTo: (ctx) => ctx.language === 'cs',
  propose(ctx): StrategyOutcome {
    const call = locate(ctx);
    if ('refused' in call) return { kind: 'no_safe_fix', reason: call.refused };
    const structural = structuralRefusal(call.pieces);
    if (structural) return structural;
    const bound = bind(call.pieces);
    if (!bound) return { kind: 'no_safe_fix', reason: EMBEDDED_VALUE_REFUSAL };

    const body = bound.body.replace(SENTINEL, (_m, i: string) => {
      const expr = bound.params[Number(i)];
      return /[?:]/.test(expr) ? `{(${expr})}` : `{${expr}}`;
    });
    const target = INTERPOLATED_NAME[call.method];
    return {
      kind: 'fix',
      edits: [{ ...call.replace, text: `${target}${call.generic}($"${body}"` }],
      helpers: [],
      summary: `${call.method} → ${target}, binding ${bound.params.join(', ')} as parameters.`,
      whySafer:
        `${EF_WHY}${target} turns every {value} into a real database parameter, and the quotes around ` +
        'the value are dropped because the parameter carries its own type.',
      remediationClass: 'SAFE_TO_AUTOFIX',
      compatRisk: 'LOW',
      controlIntroduced: BOUND_PARAMETERS,
      validation: VALIDATION,
    };
  },
};

export const efRawPlaceholder: FixStrategy = {
  id: 'ef-raw-placeholder',
  title: 'Keep the raw API, bind {0} parameters',
  vulnClasses: ['ef-raw-sql'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 1 },
  appliesTo: (ctx) => ctx.language === 'cs',
  propose(ctx): StrategyOutcome {
    const call = locate(ctx);
    if ('refused' in call) return { kind: 'no_safe_fix', reason: call.refused };
    const structural = structuralRefusal(call.pieces);
    if (structural) return structural;
    const bound = bind(call.pieces);
    if (!bound) return { kind: 'no_safe_fix', reason: EMBEDDED_VALUE_REFUSAL };

    const body = bound.body.replace(SENTINEL, (_m, i: string) => `{${i}}`);
    return {
      kind: 'fix',
      edits: [{ ...call.replace, text: `${call.method}${call.generic}("${body}", ${bound.params.join(', ')}` }],
      helpers: [],
      summary: `Kept ${call.method} but passed ${bound.params.join(', ')} as {0}-style parameters.`,
      whySafer:
        `${EF_WHY}EF Core converts {0}, {1} placeholders in ${call.method} into database parameters, ` +
        'so the values travel separately from the SQL. The method name stays the same for anyone reading the diff.',
      remediationClass: 'SAFE_TO_AUTOFIX',
      compatRisk: 'LOW',
      controlIntroduced: BOUND_PARAMETERS,
      validation: VALIDATION,
    };
  },
};

// ------------------------------------------------------------------------------------------ ADO.NET

/** Providers whose parameters are written `@name`. Oracle (`:name`), OleDb and Odbc (`?`) are refused. */
const AT_PROVIDERS = new Set(['SqlCommand', 'SqliteCommand', 'NpgsqlCommand', 'MySqlCommand', 'MySqlConnector.MySqlCommand']);
const COMMAND_CTOR = /\bnew\s+([A-Za-z_][\w.]*Command)\s*\(/g;
const COMMAND_TEXT = /\b([A-Za-z_]\w*)\s*\.\s*CommandText\s*=(?!=)\s*/g;
/** `using var command = `, `SqlCommand command = ` or `command = ` right before the `new`. */
const DECLARATION_BEFORE = /(?:^|[;{}\n])[ \t]*(?:using\s+)?(?:(?:var|[A-Za-z_][\w.]*(?:<[^=]*>)?\??)\s+)?([A-Za-z_]\w*)\s*=\s*$/;

interface CommandSite {
  /** The identifier the command object is bound to. */
  variable: string;
  /** The SQL text expression: replaced wholesale. */
  sql: Span;
  pieces: Piece[];
  /** Offset just past the `;` that ends the statement holding the SQL; parameters are added after it. */
  statementEnd: number;
  provider: string;
}

type CommandLocated = CommandSite | { refused: string; guidance?: string };

/** Offset just past the `;` that ends the statement containing `from`, skipping string literals. */
function statementEndAfter(content: string, from: number, limit: number): number | null {
  let depth = 0;
  for (let i = from; i < limit; i++) {
    const c = content[i];
    if (c === '"' || c === "'") {
      i = skipCsLiteral(content, i) - 1;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') depth += 1;
    else if (c === ')' || c === ']' || c === '}') depth -= 1;
    else if (c === ';' && depth <= 0) return i + 1;
  }
  return null;
}

/** Past a C# "…", @"…" (doubled quotes) or '…' literal starting at `i`. */
function skipCsLiteral(src: string, i: number): number {
  const quote = src[i];
  const verbatim = i > 0 && src[i - 1] === '@';
  let j = i + 1;
  while (j < src.length) {
    const c = src[j];
    if (verbatim) {
      if (c === '"' && src[j + 1] === '"') {
        j += 2;
        continue;
      }
      if (c === '"') return j + 1;
    } else {
      if (c === '\\') {
        j += 2;
        continue;
      }
      if (c === quote) return j + 1;
    }
    j += 1;
  }
  return src.length;
}

/** The whitespace that indents the line holding `offset`. */
function indentationAt(content: string, offset: number): string {
  const lineStart = content.lastIndexOf('\n', offset - 1) + 1;
  const m = /^[ \t]*/.exec(content.slice(lineStart, offset));
  return m ? m[0] : '';
}

function locateCommand(ctx: FixContext): CommandLocated {
  const text = ctx.content.slice(ctx.scope.start, ctx.scope.end);

  COMMAND_CTOR.lastIndex = 0;
  for (let m = COMMAND_CTOR.exec(text); m; m = COMMAND_CTOR.exec(text)) {
    const newStart = ctx.scope.start + m.index;
    const open = newStart + m[0].length - 1;
    const parsed = callArguments(ctx.content, open, ctx.scope.end);
    if (!parsed || ctx.match.start < newStart || ctx.match.start > parsed.close) continue;
    const provider = m[1];
    if (!AT_PROVIDERS.has(provider)) {
      return {
        refused: `${provider} is not a provider this fix knows the parameter syntax for (only @name providers are rewritten).`,
        guidance: 'Move each caller value into a command parameter using the provider’s own placeholder syntax.',
      };
    }
    if (!parsed.args.length) continue;
    const sql = parsed.args[0];
    const pieces = sqlPieces(ctx.content, sql);
    if (!pieces) return { refused: NOT_A_PLAIN_STRING };
    const declared = DECLARATION_BEFORE.exec(ctx.content.slice(Math.max(ctx.scope.start, newStart - 200), newStart));
    // `var n = new SqlCommand(...).ExecuteNonQuery()` assigns the result, not the command.
    const chained = /^\s*\./.test(ctx.content.slice(parsed.close + 1, parsed.close + 40));
    if (!declared || chained) {
      return {
        refused: 'The command is created inline rather than assigned to a variable, so there is nowhere to add its parameters.',
        guidance: 'Assign the command to a variable, replace each concatenated value with @name in the text and add it with command.Parameters.',
      };
    }
    const statementEnd = statementEndAfter(ctx.content, parsed.close + 1, ctx.scope.end);
    if (statementEnd === null) return { refused: 'The statement that creates the command does not end inside the flagged scope.' };
    return { variable: declared[1], sql, pieces, statementEnd, provider };
  }

  COMMAND_TEXT.lastIndex = 0;
  for (let m = COMMAND_TEXT.exec(text); m; m = COMMAND_TEXT.exec(text)) {
    const assignStart = ctx.scope.start + m.index;
    const valueStart = ctx.scope.start + m.index + m[0].length;
    const statementEnd = statementEndAfter(ctx.content, valueStart, ctx.scope.end);
    if (statementEnd === null) continue;
    if (ctx.match.start < assignStart || ctx.match.start >= statementEnd) continue;
    let valueEnd = statementEnd - 1;
    while (valueEnd > valueStart && /\s/.test(ctx.content[valueEnd - 1])) valueEnd -= 1;
    const sql = { start: valueStart, end: valueEnd };
    const pieces = sqlPieces(ctx.content, sql);
    if (!pieces) return { refused: NOT_A_PLAIN_STRING };
    return { variable: m[1], sql, pieces, statementEnd, provider: 'CommandText' };
  }

  return { refused: 'No ADO.NET command construction (new SqlCommand(...) / CommandText = ...) was found in the flagged statement.' };
}

/** `@sku` for `sku`, `@Name` for `request.Name`, `@p0` for anything else; never two the same. */
function parameterNames(params: readonly string[]): string[] {
  const used = new Set<string>();
  return params.map((expr, i) => {
    const simple = /^[A-Za-z_]\w*$/.test(expr) ? expr : /(?:^|\.)([A-Za-z_]\w*)$/.exec(expr)?.[1];
    let name = simple && !/^\d/.test(simple) ? simple : `p${i}`;
    while (used.has(name.toLowerCase())) name = `${name}${i}`;
    used.add(name.toLowerCase());
    return name;
  });
}

export const adoNetParameters: FixStrategy = {
  id: 'ado-net-parameters',
  title: 'Bind the values as command parameters',
  vulnClasses: ['sql-string-building'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 2 },
  appliesTo: (ctx) => ctx.language === 'cs' && /\bnew\s+[A-Za-z_][\w.]*Command\s*\(|\.CommandText\s*=/.test(ctx.content.slice(ctx.scope.start, ctx.scope.end)),
  propose(ctx): StrategyOutcome {
    const site = locateCommand(ctx);
    if ('refused' in site) return { kind: 'no_safe_fix', reason: site.refused, ...(site.guidance ? { guidance: site.guidance } : {}) };
    const structural = structuralRefusal(site.pieces);
    if (structural) return structural;
    const bound = parameterize(site.pieces, (i) => `\x00${i}\x00`);
    if (!bound) return { kind: 'no_safe_fix', reason: EMBEDDED_VALUE_REFUSAL };

    const names = parameterNames(bound.params);
    const sqlText = bound.sql.replace(SENTINEL, (_m, i: string) => `@${names[Number(i)]}`);
    const indent = indentationAt(ctx.content, site.sql.start);
    const newline = ctx.content.includes('\r\n') ? '\r\n' : '\n';
    const additions = names.map((name, i) => `${newline}${indent}${site.variable}.Parameters.AddWithValue("@${name}", ${bound.params[i]});`).join('');

    // A stored procedure invoked as text keeps working with @parameters, but the procedure declares its
    // own parameter types and the value here is bound from whatever C# type it has: a person should
    // confirm the conversion (or switch to CommandType.StoredProcedure with typed parameters).
    const procedureCall = /^\s*(?:EXEC(?:UTE)?|CALL)\b/i.test(bound.sql);

    return {
      kind: 'fix',
      edits: [
        { start: site.sql.start, end: site.sql.end, text: `"${sqlText}"` },
        { start: site.statementEnd, end: site.statementEnd, text: additions },
      ],
      helpers: [],
      summary: `Replaced ${bound.params.join(', ')} in the command text with ${names.map((n) => `@${n}`).join(', ')} and added them as parameters on ${site.variable}.`,
      whySafer:
        `${EF_WHY}Command parameters are sent to the database separately from the SQL, so they are always data. ` +
        'The quotes around a value are dropped because the parameter carries its own type.',
      remediationClass: procedureCall ? 'REVIEW_BEFORE_FIX' : 'SAFE_TO_AUTOFIX',
      compatRisk: procedureCall ? 'MEDIUM' : 'LOW',
      controlIntroduced: BOUND_PARAMETERS,
      validation: procedureCall
        ? [
            ...VALIDATION,
            'Confirm the procedure accepts the bound parameter type (a string is sent as nvarchar; declare a typed parameter or use CommandType.StoredProcedure if it does not).',
          ]
        : VALIDATION,
    };
  },
};

// ------------------------------------------------------------------------------------------- Dapper

const DAPPER_CALL = /\.\s*(Query(?:First|FirstOrDefault|Single|SingleOrDefault|Multiple)?(?:Async)?|Execute(?:Scalar|Reader)?(?:Async)?)\s*(<[^>(]*>)?\s*\(/g;

interface DapperSite {
  method: string;
  /** Where the SQL text lives: the call's first argument, or the initializer of the local it names. */
  sql: Span;
  pieces: Piece[];
  /** Offset of the `)` that closes the call: the parameter object is inserted before it. */
  close: number;
  viaLocal: string | null;
}

type DapperLocated = DapperSite | { refused: string; guidance?: string };

/** `var sql = <expr>;` for `name`, declared inside the scope before `before`. */
function localInitializer(ctx: FixContext, name: string, before: number): Span | null {
  const re = new RegExp(String.raw`(?:^|[;{}\n])\s*(?:var|string|String)\s+${name}\s*=\s*`, 'g');
  const text = ctx.content.slice(ctx.scope.start, before);
  let last: Span | null = null;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const valueStart = ctx.scope.start + m.index + m[0].length;
    const end = statementEndAfter(ctx.content, valueStart, before);
    if (end === null) continue;
    let valueEnd = end - 1;
    while (valueEnd > valueStart && /\s/.test(ctx.content[valueEnd - 1])) valueEnd -= 1;
    last = { start: valueStart, end: valueEnd };
  }
  return last;
}

function locateDapper(ctx: FixContext): DapperLocated {
  const text = ctx.content.slice(ctx.scope.start, ctx.scope.end);
  DAPPER_CALL.lastIndex = 0;
  for (let m = DAPPER_CALL.exec(text); m; m = DAPPER_CALL.exec(text)) {
    const dot = ctx.scope.start + m.index;
    const open = dot + m[0].length - 1;
    const parsed = callArguments(ctx.content, open, ctx.scope.end);
    if (!parsed || ctx.match.end <= dot || ctx.match.start > parsed.close) continue;
    if (parsed.args.length !== 1) {
      return { refused: 'The Dapper call already passes a parameter object, so merging the values into it needs a person.' };
    }
    const first = parsed.args[0];
    const firstText = ctx.content.slice(first.start, first.end);
    if (/^[A-Za-z_]\w*$/.test(firstText)) {
      const init = localInitializer(ctx, firstText, dot);
      if (!init) {
        return {
          refused: `The SQL comes from ${firstText}, which is not built inside the flagged scope, so the text cannot be rewritten here.`,
          guidance: 'Where the SQL string is built, replace each caller value with @name and pass new { name = value } to the Dapper call.',
        };
      }
      const pieces = sqlPieces(ctx.content, init);
      if (!pieces) return { refused: NOT_A_PLAIN_STRING };
      return { method: m[1], sql: init, pieces, close: parsed.close, viaLocal: firstText };
    }
    const pieces = sqlPieces(ctx.content, first);
    if (!pieces) return { refused: NOT_A_PLAIN_STRING };
    return { method: m[1], sql: first, pieces, close: parsed.close, viaLocal: null };
  }
  return { refused: 'No Dapper Query/Execute call was found in the flagged statement.' };
}

export const dapperParameters: FixStrategy = {
  id: 'dapper-parameters',
  title: 'Pass the values in a Dapper parameter object',
  vulnClasses: ['sql-string-building'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 2 },
  appliesTo: (ctx) => ctx.language === 'cs' && /\.\s*(?:Query|Execute)\w*\s*(?:<[^>(]*>)?\s*\(/.test(ctx.content.slice(ctx.scope.start, ctx.scope.end)),
  propose(ctx): StrategyOutcome {
    const site = locateDapper(ctx);
    if ('refused' in site) return { kind: 'no_safe_fix', reason: site.refused, ...(site.guidance ? { guidance: site.guidance } : {}) };
    const structural = structuralRefusal(site.pieces);
    if (structural) return structural;
    const bound = parameterize(site.pieces, (i) => `\x00${i}\x00`);
    if (!bound) return { kind: 'no_safe_fix', reason: EMBEDDED_VALUE_REFUSAL };

    const names = parameterNames(bound.params);
    const sqlText = bound.sql.replace(SENTINEL, (_m, i: string) => `@${names[Number(i)]}`);
    const members = names.map((name, i) => (bound.params[i] === name ? name : `${name} = ${bound.params[i]}`));
    const edits = [
      { start: site.sql.start, end: site.sql.end, text: `"${sqlText}"` },
      { start: site.close, end: site.close, text: `, new { ${members.join(', ')} }` },
    ].sort((a, b) => a.start - b.start);

    return {
      kind: 'fix',
      edits,
      helpers: [],
      summary:
        `Replaced ${bound.params.join(', ')} in the SQL${site.viaLocal ? ` built into ${site.viaLocal}` : ''} with ` +
        `${names.map((n) => `@${n}`).join(', ')} and passed them to ${site.method} as a parameter object.`,
      whySafer:
        `${EF_WHY}Dapper binds each member of the parameter object as a database parameter, so the values are ` +
        'always data. The quotes around a value are dropped because the parameter carries its own type.',
      remediationClass: 'SAFE_TO_AUTOFIX',
      compatRisk: 'LOW',
      controlIntroduced: BOUND_PARAMETERS,
      validation: VALIDATION,
    };
  },
};
