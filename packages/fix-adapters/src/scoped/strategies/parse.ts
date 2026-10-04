import type { Span } from '../types';

/**
 * Small, bounded parsers for the argument shapes the strategies rewrite.
 * They only ever look inside one call inside one flagged scope, and they
 * return null rather than guess when a shape is unfamiliar.
 */

export interface CallArgs {
  open: number;
  close: number;
  args: Span[];
}

export type Piece = { kind: 'text'; text: string } | { kind: 'expr'; text: string };

/** Offset just past a ', " or ` literal that starts at `i` (template holes included). */
export function skipLiteral(src: string, i: number): number {
  const quote = src[i];
  let j = i + 1;
  if (quote === '`') {
    while (j < src.length) {
      const c = src[j];
      if (c === '\\') {
        j += 2;
        continue;
      }
      if (c === '`') return j + 1;
      if (c === '$' && src[j + 1] === '{') {
        let depth = 1;
        j += 2;
        while (j < src.length && depth > 0) {
          const d = src[j];
          if (d === '"' || d === "'" || d === '`') {
            j = skipLiteral(src, j);
            continue;
          }
          if (d === '{') depth += 1;
          else if (d === '}') depth -= 1;
          j += 1;
        }
        continue;
      }
      j += 1;
    }
    return src.length;
  }
  while (j < src.length && src[j] !== quote) {
    if (src[j] === '\\') j += 1;
    j += 1;
  }
  return Math.min(j + 1, src.length);
}

export function trimSpan(src: string, start: number, end: number): Span {
  let s = start;
  let e = end;
  while (s < e && /\s/.test(src[s])) s += 1;
  while (e > s && /\s/.test(src[e - 1])) e -= 1;
  return { start: s, end: e };
}

/** Top-level arguments of the call whose `(` is at `open`. */
export function callArguments(src: string, open: number, limit = src.length): CallArgs | null {
  if (src[open] !== '(') return null;
  const args: Span[] = [];
  let depth = 0;
  let start = open + 1;
  for (let i = open + 1; i < limit; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === '`') {
      i = skipLiteral(src, i) - 1;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') depth += 1;
    else if (c === ')' || c === ']' || c === '}') {
      if (depth === 0) {
        if (c !== ')') return null;
        const last = trimSpan(src, start, i);
        if (last.end > last.start) args.push(last);
        return { open, close: i, args };
      }
      depth -= 1;
    } else if (c === ',' && depth === 0) {
      args.push(trimSpan(src, start, i));
      start = i + 1;
    }
  }
  return null;
}

/**
 * `"a" + x + 'b'` as pieces. Returns null for anything but plain quoted
 * literals joined with expressions (template or verbatim parts, no `+` at all).
 */
export function concatPieces(src: string, span: Span, quotes: string): Piece[] | null {
  const parts: Span[] = [];
  let depth = 0;
  let start = span.start;
  for (let i = span.start; i < span.end; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === '`') {
      i = skipLiteral(src, i) - 1;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') depth += 1;
    else if (c === ')' || c === ']' || c === '}') depth -= 1;
    else if (c === '+' && depth === 0) {
      parts.push(trimSpan(src, start, i));
      start = i + 1;
    }
  }
  parts.push(trimSpan(src, start, span.end));
  if (parts.length < 2) return null;

  const pieces: Piece[] = [];
  for (const p of parts) {
    const t = src.slice(p.start, p.end);
    if (!t || t[0] === '`' || /^[$@]+"/.test(t)) return null;
    const isLiteral = t.length >= 2 && quotes.includes(t[0]) && skipLiteral(t, 0) === t.length;
    pieces.push(isLiteral ? { kind: 'text', text: t.slice(1, -1) } : { kind: 'expr', text: t });
  }
  return pieces.some((p) => p.kind === 'expr') ? pieces : null;
}

/** Pieces of a JS template literal, e.g. `a ${x} b`. Nested templates are refused. */
export function templatePieces(literal: string): Piece[] | null {
  if (literal.length < 2 || literal[0] !== '`' || literal[literal.length - 1] !== '`') return null;
  const pieces: Piece[] = [];
  const end = literal.length - 1;
  let buf = '';
  let i = 1;
  while (i < end) {
    const c = literal[i];
    if (c === '\\') {
      buf += literal.slice(i, i + 2);
      i += 2;
      continue;
    }
    if (c === '$' && literal[i + 1] === '{') {
      let depth = 1;
      let j = i + 2;
      while (j < end && depth > 0) {
        const d = literal[j];
        if (d === '`') return null;
        if (d === '{') depth += 1;
        else if (d === '}') depth -= 1;
        j += 1;
      }
      if (depth !== 0) return null;
      pieces.push({ kind: 'text', text: buf }, { kind: 'expr', text: literal.slice(i + 2, j - 1).trim() });
      buf = '';
      i = j;
      continue;
    }
    buf += c;
    i += 1;
  }
  pieces.push({ kind: 'text', text: buf });
  return pieces.some((p) => p.kind === 'expr') ? pieces : null;
}

/** Pieces of a C# `$"..."` string. Format specifiers and alignment are refused. */
export function interpolatedPieces(literal: string): Piece[] | null {
  if (!literal.startsWith('$"') || !literal.endsWith('"') || literal.length < 3) return null;
  const body = literal.slice(2, -1);
  const pieces: Piece[] = [];
  let buf = '';
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if ((c === '{' || c === '}') && body[i + 1] === c) {
      buf += c;
      i += 1;
      continue;
    }
    if (c === '{') {
      const close = body.indexOf('}', i);
      if (close < 0) return null;
      const expr = body.slice(i + 1, close).trim();
      if (!expr || /[:,]/.test(expr.replace(/\([^)]*\)/g, ''))) return null;
      pieces.push({ kind: 'text', text: buf }, { kind: 'expr', text: expr });
      buf = '';
      i = close;
      continue;
    }
    buf += c;
  }
  pieces.push({ kind: 'text', text: buf });
  return pieces.some((p) => p.kind === 'expr') ? pieces : null;
}

/**
 * Turn text/expression pieces into SQL with placeholders plus a parameter list.
 *
 * A value that sat inside quotes (`'${name}'`) loses those quotes, because a
 * bound parameter carries its own type. A value embedded inside a larger quoted
 * fragment (`'%${name}%'`) cannot be bound without rewriting the SQL, so the
 * whole thing is refused.
 */
export function parameterize(
  input: readonly Piece[],
  placeholder: (index: number) => string
): { sql: string; params: string[] } | null {
  const pieces = input.map((p) => ({ ...p }));
  const params: string[] = [];
  let sql = '';

  for (let i = 0; i < pieces.length; i++) {
    const p = pieces[i];
    if (p.kind === 'text') {
      sql += p.text;
      continue;
    }
    const quote = openQuote(sql);
    if (quote) {
      const next = pieces[i + 1];
      if (!sql.endsWith(quote) || !next || next.kind !== 'text' || !next.text.startsWith(quote)) return null;
      sql = sql.slice(0, -1);
      next.text = next.text.slice(1);
    }
    sql += placeholder(params.length);
    params.push(p.text);
  }

  if (!params.length || openQuote(sql)) return null;
  return { sql, params };
}

export interface StructuralUse {
  /** Index into the pieces of the expression that cannot be bound. */
  index: number;
  /** What the value is being used as, in words a person can act on. */
  role: string;
  /** What to do instead. */
  guidance: string;
}

const IDENT = String.raw`[\w."\[\]]+`;
const STRUCTURAL: ReadonlyArray<{ re: RegExp; role: string; guidance: string }> = [
  {
    // `ORDER BY ` + col, `ORDER BY Name, ` + col, `ORDER BY Name ASC, ` + col, and GROUP / PARTITION BY.
    re: new RegExp(String.raw`\b(?:ORDER|GROUP|PARTITION)\s+BY\s*(?:${IDENT}\s*(?:ASC|DESC)?\s*,\s*)*$`, 'i'),
    role: 'column identifier in an ORDER BY / GROUP BY clause',
    guidance:
      'Map the caller value to a fixed column name through an allow-list (a dictionary of the permitted columns) and ' +
      'refuse anything else; a database parameter cannot name a column, so binding it would sort by a constant.',
  },
  {
    // `ORDER BY Name ` + direction: the value is a keyword.
    re: new RegExp(String.raw`\b(?:ORDER|GROUP)\s+BY\s+${IDENT}(?:\s*,\s*${IDENT})*\s+$`, 'i'),
    role: 'sort direction keyword',
    guidance: 'Compare the value against the fixed set of keywords the statement supports (ASC, DESC) and emit the matching literal.',
  },
  {
    re: /\b(?:FROM|JOIN|INTO|UPDATE|TABLE|EXEC(?:UTE)?|CALL)\s+$/i,
    role: 'table or procedure identifier',
    guidance: 'Choose the table or procedure name from an allow-list in code; identifiers cannot travel as parameters.',
  },
  {
    re: new RegExp(String.raw`\bSELECT\s+(?:(?:DISTINCT|TOP\s*\(?\d+\)?)\s+)?(?:${IDENT}\s*,\s*)*$`, 'i'),
    role: 'column identifier in the select list',
    guidance: 'Pick the projected columns from an allow-list in code; a bound parameter in the select list returns the value itself.',
  },
  {
    re: /\bTOP\s*$/i,
    role: 'row count for TOP',
    guidance: 'Write TOP (@count) with the count bound as an integer parameter; SQL Server needs the parentheses.',
  },
  {
    re: /\bIN\s*\(\s*$/i,
    role: 'expanded IN list',
    guidance: 'Bind one parameter per value (or use a table-valued parameter) instead of joining the values into the list.',
  },
  {
    re: /(?:^|\b(?:WHERE|AND|OR|HAVING|ON|SET))\s*$/i,
    role: 'whole SQL fragment',
    guidance: 'Build the clause from fixed SQL text chosen in code, with each caller value bound as its own parameter.',
  },
];

/**
 * Whether any expression sits where SQL needs an identifier, a keyword or a fragment rather than a
 * value. Binding such an expression would keep the program compiling and stop it doing its job (the
 * classic `ORDER BY @p0` that orders by a constant), so every SQL strategy refuses these and says why.
 */
export function structuralPosition(pieces: readonly Piece[]): StructuralUse | null {
  let before = '';
  for (let i = 0; i < pieces.length; i++) {
    const piece = pieces[i];
    if (piece.kind === 'text') {
      before += piece.text;
      continue;
    }
    for (const rule of STRUCTURAL) {
      if (rule.re.test(before)) return { index: i, role: rule.role, guidance: rule.guidance };
    }
    // An earlier bound value reads as a neutral token from here on.
    before += '?';
  }
  return null;
}

/** The SQL quote character still open at the end of `sql`, if any (doubled quotes are escapes). */
function openQuote(sql: string): string | null {
  let open: string | null = null;
  for (let i = 0; i < sql.length; i++) {
    const c = sql[i];
    if (c !== "'" && c !== '"') continue;
    if (open === null) open = c;
    else if (c === open) {
      if (sql[i + 1] === c) i += 1;
      else open = null;
    }
  }
  return open;
}

/** JS string escapes → real characters, so the SQL can be re-emitted with JSON.stringify. */
export function unescapeJs(raw: string): string {
  const map: Record<string, string> = { n: '\n', t: '\t', r: '\r' };
  return raw.replace(/\\(.)/g, (_m, c: string) => map[c] ?? c);
}
