/**
 * SQL scripts (.sql): stored procedures and functions that build SQL text from their own parameters
 * and run it (coverage wave 1, 28 Sep 2026). A parameter is what a caller passes, so a procedure
 * that joins one into dynamic SQL is injectable even when every application calling it is careful.
 *
 * Read the way templates.ts reads EJS and Razor, beside the language rules rather than through them:
 * SQL has no calls or scopes the taint engine needs, only procedure parameters, assignments to
 * variables, and the statements that run text as SQL:
 *
 *   T-SQL        EXEC(@sql), EXEC('...' + @p), sp_executesql @sql, EXEC @procName
 *   MySQL        PREPARE stmt FROM @sql / FROM CONCAT(...)
 *   PostgreSQL   EXECUTE v_sql, EXECUTE 'text' || p, EXECUTE format('%s', p)
 *   Oracle       EXECUTE IMMEDIATE v_sql
 *
 * QUOTENAME, a numeric CAST or CONVERT, quote_ident and quote_literal, format's %I and %L, and
 * doubling the quotes with REPLACE make a value safe. Fixtures: test/fixtures/sql.
 */
import type { RawFinding } from './sast';
import type { ScanRule } from './rules/types';

export const SQL_RULE: ScanRule = {
  id: 'aise.sql.sqli.dynamic-sql',
  // Not one of the scanner's languages: .sql files are read here, not by the taint engine.
  languages: [],
  mode: 'taint',
  cwe: [89],
  owasp: ['A05:2025 - Injection'],
  severity: 'critical',
  confidence: 'medium',
  likelihood: 'medium',
  impact: 'high',
  frameworks: ['t-sql', 'mysql', 'postgresql', 'oracle'],
  title: 'Stored procedure runs SQL built from its parameters',
  message:
    'A procedure parameter is joined into SQL text that the procedure then runs, so whoever supplies the parameter can change the query. Every application that calls the procedure inherits the hole.',
  remediation:
    'Pass values as parameters of the dynamic statement (sp_executesql @sql, N\'@id int\', @id; EXECUTE ... USING; PREPARE ... EXECUTE USING). Wrap names that cannot be parameters in QUOTENAME or quote_ident, checked against an allow list.',
  sinks: [
    { re: /\bEXEC(?:UTE)?\s*\(/i, focus: 0, label: 'sink: EXEC(...)' },
    { re: /\bsp_executesql\b/i, focus: 0, label: 'sink: sp_executesql' },
    { re: /\bPREPARE\s+\w+\s+FROM\b/i, focus: 0, label: 'sink: PREPARE ... FROM' },
    { re: /\bEXECUTE\s+(?:IMMEDIATE\s+)?/i, focus: 0, label: 'sink: EXECUTE' },
  ],
};

/** Calls that make a value safe inside SQL text. */
const SAFE_WRAPPERS =
  /^(?:QUOTENAME|quote_ident|quote_literal|quote_nullable)\s*\(|^(?:CAST|TRY_CAST)\s*\([\s\S]*\bAS\s+(?:BIG|SMALL|TINY)?INT(?:EGER)?\b|^(?:CONVERT|TRY_CONVERT)\s*\(\s*(?:BIG|SMALL|TINY)?INT\b|^REPLACE\s*\([\s\S]*'''',\s*''''''\s*\)$/i;

/** Parameter types that cannot hold SQL text. */
const NON_TEXT_TYPE =
  /^(?:int|integer|bigint|smallint|tinyint|bit|boolean|bool|decimal|numeric|float|real|double|money|smallmoney|date|datetime|datetime2|smalldatetime|datetimeoffset|time|timestamp|timestamptz|uniqueidentifier|uuid|serial|bigserial)$/i;

export function sqlScriptOf(path: string): { name: string } | null {
  return /\.sql$/i.test(path) ? { name: 'SQL' } : null;
}

/** Comments replaced by spaces, keeping every offset and line where it was. */
function withoutComments(source: string): string {
  let out = '';
  let i = 0;
  while (i < source.length) {
    const ch = source[i];
    if (ch === "'") {
      const end = closingQuote(source, i);
      out += source.slice(i, end);
      i = end;
    } else if (ch === '-' && source[i + 1] === '-') {
      while (i < source.length && source[i] !== '\n') {
        out += ' ';
        i += 1;
      }
    } else if (ch === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i + 2);
      const stop = end < 0 ? source.length : end + 2;
      out += source.slice(i, stop).replace(/[^\n]/g, ' ');
      i = stop;
    } else {
      out += ch;
      i += 1;
    }
  }
  return out;
}

/** Index just past the string that opens at `from` ('' is an escaped quote). */
function closingQuote(source: string, from: number): number {
  let i = from + 1;
  while (i < source.length) {
    if (source[i] === "'") {
      if (source[i + 1] === "'") i += 2;
      else return i + 1;
    } else i += 1;
  }
  return source.length;
}

/** The top-level pieces of a concatenation: `'a' + @b + CONCAT(x, y)` splits on + and || outside brackets and strings. */
function concatParts(expression: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  for (let i = 0; i < expression.length; i++) {
    const ch = expression[i];
    if (ch === "'") {
      const end = closingQuote(expression, i);
      current += expression.slice(i, end);
      i = end - 1;
      continue;
    }
    if (ch === '(') depth += 1;
    if (ch === ')') depth -= 1;
    const pipes = ch === '|' && expression[i + 1] === '|';
    if (depth === 0 && (ch === '+' || pipes)) {
      parts.push(current.trim());
      current = '';
      if (pipes) i += 1;
      continue;
    }
    current += ch;
  }
  parts.push(current.trim());
  return parts.filter(Boolean);
}

/** CONCAT(a, b, c) and CONCAT_WS(sep, a, b): the arguments are the pieces. */
function concatArguments(part: string): string[] | null {
  const m = /^CONCAT(?:_WS)?\s*\(([\s\S]*)\)$/i.exec(part);
  if (!m) return null;
  const args: string[] = [];
  let depth = 0;
  let current = '';
  for (let i = 0; i < m[1].length; i++) {
    const ch = m[1][i];
    if (ch === "'") {
      const end = closingQuote(m[1], i);
      current += m[1].slice(i, end);
      i = end - 1;
      continue;
    }
    if (ch === '(') depth += 1;
    if (ch === ')') depth -= 1;
    if (ch === ',' && depth === 0) {
      args.push(current.trim());
      current = '';
      continue;
    }
    current += ch;
  }
  args.push(current.trim());
  return args;
}

const namesIn = (text: string) => [...text.replace(/'(?:[^']|'')*'/g, "''").matchAll(/@?@?[A-Za-z_][\w$#]*/g)].map((m) => m[0].toLowerCase());

/**
 * Does this expression put an untrusted value into SQL text? It must be built (concatenated,
 * CONCAT, format with %s) with an untrusted name in a piece no safe wrapper covers, or be a variable
 * already known to hold such text.
 */
function carriesInput(expression: string, input: Set<string>, built: Set<string>): string | null {
  const text = expression.trim();
  const single = /^@?[A-Za-z_][\w$#]*$/.test(text) ? text.toLowerCase() : null;
  // A variable holding built text, or a parameter run as it is (EXEC(@query) runs whatever the caller sent).
  if (single && (built.has(single) || input.has(single))) return single;

  const format = /^format\s*\(\s*'((?:[^']|'')*)'\s*,([\s\S]*)\)$/i.exec(text);
  if (format) {
    // Only %s places the value as it is; %I and %L quote it.
    if (!/%s/i.test(format[1])) return null;
    return namesIn(format[2]).find((n) => input.has(n) || built.has(n)) ?? null;
  }

  const pieces = concatParts(text).flatMap((part) => concatArguments(part) ?? [part]);
  if (pieces.length < 2 && !concatArguments(text)) return null;
  for (const piece of pieces) {
    if (SAFE_WRAPPERS.test(piece)) continue;
    const name = namesIn(piece).find((n) => input.has(n) || built.has(n));
    if (name) return name;
  }
  return null;
}

interface Routine {
  name: string;
  start: number;
  end: number;
  params: Map<string, number>;
}

/** Each CREATE PROCEDURE / FUNCTION: its name, parameters (with their lines) and the text it spans. */
function routinesOf(code: string, lineAt: (offset: number) => number): Routine[] {
  const header = /\bCREATE\s+(?:OR\s+(?:ALTER|REPLACE)\s+)?(?:DEFINER\s*=\s*\S+\s+)?(?:PROCEDURE|PROC|FUNCTION)\s+([\w.\[\]`"]+)/gi;
  const starts = [...code.matchAll(header)];
  return starts.map((m, i) => {
    const start = m.index ?? 0;
    const end = i + 1 < starts.length ? starts[i + 1].index ?? code.length : code.length;
    const body = code.slice(start, end);
    // Parameters sit between the name and AS / BEGIN / RETURNS / LANGUAGE.
    const stop = body.search(/\b(?:AS|BEGIN|RETURNS|LANGUAGE|IS)\b/i);
    const signature = body.slice(m[0].length, stop < 0 ? body.length : stop);
    const params = new Map<string, number>();
    for (const p of signature.matchAll(/(?:^|[(,\s])(?:(?:IN|OUT|INOUT)\s+)?(@?[A-Za-z_]\w*)\s+(?:AS\s+)?([A-Za-z]\w*)/gi)) {
      const name = p[1].toLowerCase();
      if (/^(?:in|out|inout|default|null|not)$/.test(name)) continue;
      // A number, date or GUID cannot carry SQL, whatever the caller sends.
      if (NON_TEXT_TYPE.test(p[2])) continue;
      params.set(name, lineAt(start + m[0].length + (p.index ?? 0)));
    }
    return { name: m[1], start, end, params };
  });
}

/** Every place a .sql file runs text built from a procedure parameter. */
export function scanSqlScript(path: string, source: string): RawFinding[] {
  const code = withoutComments(source.replace(/\r\n?/g, '\n'));
  const lineStarts = [0];
  for (let i = 0; i < code.length; i++) if (code[i] === '\n') lineStarts.push(i + 1);
  const lineAt = (offset: number) => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
  const lines = source.split(/\r?\n/);
  const findings: RawFinding[] = [];

  for (const routine of routinesOf(code, lineAt)) {
    if (!routine.params.size) continue;
    const body = code.slice(routine.start, routine.end);
    const input = new Set(routine.params.keys());
    const built = new Set<string>();
    const origin = new Map<string, string>();

    // Assignments, twice over so a value built in a loop is seen whatever the order.
    const assignment = /\b(?:SET|SELECT)\s+(@?[A-Za-z_]\w*)\s*(?::=|=)\s*([\s\S]*?)(?=;|\n\s*(?:SET|SELECT|EXEC|EXECUTE|PREPARE|IF|END|DECLARE|BEGIN|WHILE|RETURN|PRINT)\b|$)|\bDECLARE\s+(@[A-Za-z_]\w*)\s+[\w()]+\s*=\s*([\s\S]*?)(?=;|\n)|(?:^|\n)\s*([A-Za-z_]\w*)\s*:=\s*([\s\S]*?)(?=;)/gi;
    for (let pass = 0; pass < 2; pass++) {
      for (const m of body.matchAll(assignment)) {
        const name = (m[1] ?? m[3] ?? m[5] ?? '').toLowerCase();
        const value = m[2] ?? m[4] ?? m[6] ?? '';
        const via = carriesInput(value, input, built);
        if (name && via) {
          built.add(name);
          origin.set(name, origin.get(via) ?? via);
        }
      }
    }

    const sinks: Array<{ re: RegExp; label: string; expression: (rest: string) => string | null }> = [
      // EXEC(@sql) / EXEC('SELECT ' + @p): everything inside the brackets.
      { re: /\bEXEC(?:UTE)?\s*\(/gi, label: 'sink: EXEC(...)', expression: (rest) => bracketed(rest) },
      // EXEC sp_executesql @sql, N'@id int', @id: the first argument.
      { re: /\bsp_executesql\s+/gi, label: 'sink: sp_executesql', expression: (rest) => firstArgument(rest) },
      // EXEC @procName: a procedure chosen by the caller.
      { re: /\bEXEC(?:UTE)?\s+(?=@)/gi, label: 'sink: EXEC @variable', expression: (rest) => /^@\w+/.exec(rest)?.[0] ?? null },
      // MySQL: PREPARE stmt FROM @sql / FROM CONCAT(...)
      { re: /\bPREPARE\s+\w+\s+FROM\s+/gi, label: 'sink: PREPARE ... FROM', expression: (rest) => untilStatementEnd(rest) },
      // PostgreSQL and Oracle: EXECUTE [IMMEDIATE] <text> [USING ... | INTO ...]
      { re: /\bEXECUTE\s+(?:IMMEDIATE\s+)?(?![(@]|sp_executesql\b)/gi, label: 'sink: EXECUTE', expression: (rest) => untilStatementEnd(rest) },
    ];

    const reported = new Set<number>();
    for (const sink of sinks) {
      for (const m of body.matchAll(sink.re)) {
        const at = (m.index ?? 0) + m[0].length;
        const expression = sink.expression(body.slice(at));
        if (!expression) continue;
        // MySQL `EXECUTE stmt USING @a` runs a prepared statement: the PREPARE was the sink.
        if (sink.label === 'sink: EXECUTE' && /^[A-Za-z_]\w*$/.test(expression.trim()) && !built.has(expression.trim().toLowerCase())) continue;
        const via = carriesInput(expression, input, built);
        if (!via) continue;
        const offset = routine.start + (m.index ?? 0);
        const line = lineAt(offset);
        if (reported.has(line)) continue;
        reported.add(line);
        const param = origin.get(via) ?? via;
        findings.push({
          kind: 'sast',
          tool: 'aise-rules',
          ruleId: SQL_RULE.id,
          title: SQL_RULE.title,
          message: SQL_RULE.message,
          severity: SQL_RULE.severity,
          confidence: SQL_RULE.confidence,
          cwe: [...SQL_RULE.cwe],
          owasp: [...SQL_RULE.owasp],
          remediation: SQL_RULE.remediation,
          language: null,
          location: { path, startLine: line, startCol: offset - lineStarts[line - 1] + 1, endLine: line, endCol: offset - lineStarts[line - 1] + 1 + m[0].length },
          snippet: (lines[line - 1] ?? '').trimEnd(),
          trace: [
            { path, line: routine.params.get(param) ?? line, label: `source: parameter ${param} of ${routine.name}` },
            { path, line, label: sink.label },
          ],
          extra: { sink: sink.label, via: param, framework: SQL_RULE.frameworks, routine: routine.name },
        });
      }
    }
  }
  return findings;
}

function bracketed(rest: string): string | null {
  let depth = 1;
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === "'") {
      i = closingQuote(rest, i) - 1;
      continue;
    }
    if (rest[i] === '(') depth += 1;
    if (rest[i] === ')' && --depth === 0) return rest.slice(0, i);
  }
  return null;
}

function firstArgument(rest: string): string | null {
  const text = untilStatementEnd(rest);
  if (!text) return null;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "'") {
      i = closingQuote(text, i) - 1;
      continue;
    }
    if (text[i] === '(') depth += 1;
    if (text[i] === ')') depth -= 1;
    if (text[i] === ',' && depth === 0) return text.slice(0, i);
  }
  return text;
}

/** Up to `;`, a new line that starts another statement, or USING / INTO. */
function untilStatementEnd(rest: string): string | null {
  let i = 0;
  for (; i < rest.length; i++) {
    if (rest[i] === "'") {
      i = closingQuote(rest, i) - 1;
      continue;
    }
    if (rest[i] === ';') break;
    if (rest[i] === '\n' && /^\n\s*(?:SET|SELECT|EXEC|EXECUTE|DEALLOCATE|END|IF|DECLARE|RETURN|PRINT|INSERT|UPDATE|DELETE|GO)\b/i.test(rest.slice(i))) break;
  }
  const text = rest.slice(0, i).replace(/\s+(?:USING|INTO)\b[\s\S]*$/i, '').trim();
  return text || null;
}
