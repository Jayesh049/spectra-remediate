/**
 * PHP same-scope include/require.
 *
 * Top-level code of a required file runs in the caller's variable scope. The scanner analyses
 * files separately, so `$file = $_GET['page']` in a required file never reaches `include($file)`
 * in the caller. When the include path resolves to a project-relative PHP file, splice that file's
 * top-level assignments into the caller's statement list at the include site (and stop there:
 * sinks stay attributed to the files that contain them).
 */
import { parseAssignment, splitStatements } from './structure';
import type { Statement } from './taint';

const INCLUDE_HEAD = /^\s*(?:include|include_once|require|require_once)\b\s*(?:\(\s*)?([\s\S]*?)(?:\s*\))?\s*;?\s*$/;
const DEFINE_CALL = /\bdefine\s*\(\s*['"](\w+)['"]\s*,\s*['"]([^'"]*)['"]\s*\)/;
const MAX_DEPTH = 3;

/** Expand resolvable same-scope PHP includes by splicing the included files' top-level assignments. */
export function expandPhpSameScopeIncludes(
  path: string,
  statements: readonly Statement[],
  files: Record<string, string>,
  depth = 0,
): Statement[] {
  if (depth >= MAX_DEPTH) return [...statements];
  const byNorm = indexFiles(files);
  const defines = phpDefines(statements);
  const stringVars = phpStringVars(statements);
  const out: Statement[] = [];
  const visiting = new Set<string>([norm(path)]);

  for (const statement of statements) {
    out.push(statement);
    const arg = INCLUDE_HEAD.exec(statement.text)?.[1]?.trim();
    if (!arg) continue;
    const resolved = resolveIncludePaths(arg, path, defines, stringVars, byNorm);
    if (!resolved.length) continue;
    for (const target of resolved) {
      if (visiting.has(target)) continue;
      const source = byNorm.get(target);
      if (source === undefined) continue;
      visiting.add(target);
      const nested = topLevelAssignments(source);
      const expanded = expandPhpSameScopeIncludes(target, nested, files, depth + 1);
      visiting.delete(target);
      for (let i = 0; i < expanded.length; i++) {
        out.push(relocate(expanded[i], statement, i + 1));
      }
    }
  }
  return out;
}

function indexFiles(files: Record<string, string>): Map<string, string> {
  const byNorm = new Map<string, string>();
  for (const [p, source] of Object.entries(files)) byNorm.set(norm(p), source);
  return byNorm;
}

function norm(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+/g, '/');
}

function topLevelAssignments(source: string): Statement[] {
  const { statements } = splitStatements(source, 'php');
  return statements.filter((s) => {
    if ((s.home ?? 0) !== 0) return false;
    if (s.opensKind === 'function' || s.opensKind === 'type') return false;
    return parseAssignment(s, 'php') !== null;
  });
}

/** Place an included assignment in the caller's scope, ordered just after the include. */
function relocate(from: Statement, at: Statement, order: number): Statement {
  return {
    text: from.text,
    start: at.start + order,
    end: at.start + order,
    line: at.line,
    scope: at.scope,
    home: at.home ?? at.scope,
    ...(at.enclosing ? { enclosing: at.enclosing } : {}),
  };
}

function phpDefines(statements: readonly Statement[]): Map<string, string> {
  const defines = new Map<string, string>();
  for (const s of statements) {
    const m = DEFINE_CALL.exec(s.text);
    if (m) defines.set(m[1], m[2]);
  }
  return defines;
}

/** Every string-literal value a variable is given in this file (union across branches). */
function phpStringVars(statements: readonly Statement[]): Map<string, string[]> {
  const vars = new Map<string, string[]>();
  for (const s of statements) {
    const parsed = parseAssignment(s, 'php');
    if (!parsed || parsed.names.length !== 1) continue;
    const lit = stringLiteral(parsed.rhs.trim());
    if (lit === null) continue;
    const name = parsed.names[0].replace(/^\$/, '');
    const list = vars.get(name) ?? [];
    if (!list.includes(lit)) list.push(lit);
    vars.set(name, list);
  }
  return vars;
}

function stringLiteral(text: string): string | null {
  const m = /^'([^']*)'$/.exec(text) || /^"([^"$\\]*)"$/.exec(text);
  return m ? m[1] : null;
}

/**
 * Concrete project paths a require/include argument may resolve to, or none when the argument is
 * not a fixed (or locally enumerable) project-relative path.
 */
function resolveIncludePaths(
  arg: string,
  fromPath: string,
  defines: Map<string, string>,
  stringVars: Map<string, string[]>,
  files: Map<string, string>,
): string[] {
  const candidates = evaluatePathExpr(arg, defines, stringVars);
  if (!candidates) return [];
  const found: string[] = [];
  for (const rel of candidates) {
    if (!rel || /\$|\{|\}/.test(rel)) continue;
    const joined = joinRelative(fromPath, rel);
    const hit = files.has(joined) ? joined : files.has(norm(rel)) ? norm(rel) : null;
    if (hit && !found.includes(hit)) found.push(hit);
  }
  return found;
}

/** Evaluate a PHP include path expression to concrete strings; null when any part is unknown. */
function evaluatePathExpr(
  expr: string,
  defines: Map<string, string>,
  stringVars: Map<string, string[]>,
): string[] | null {
  const parts = splitConcat(expr);
  if (!parts.length) return null;
  const options: string[][] = [];
  for (const part of parts) {
    const values = evaluatePart(part.trim(), defines, stringVars);
    if (!values) return null;
    options.push(values);
  }
  return cartesian(options);
}

function splitConcat(expr: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let start = 0;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (quote) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    else if (ch === '.' && depth === 0) {
      parts.push(expr.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(expr.slice(start));
  return parts.map((p) => p.trim()).filter(Boolean);
}

function evaluatePart(
  part: string,
  defines: Map<string, string>,
  stringVars: Map<string, string[]>,
): string[] | null {
  const single = /^'([^']*)'$/.exec(part);
  if (single) return [single[1]];
  const plainDouble = /^"([^"$\\]*)"$/.exec(part);
  if (plainDouble) return [plainDouble[1]];
  const interpolated = /^"([\s\S]*)"$/.exec(part);
  if (interpolated) return expandInterpolated(interpolated[1], stringVars);
  if (defines.has(part)) return [defines.get(part)!];
  const varName = /^\$(\w+)$/.exec(part)?.[1];
  if (varName) {
    const values = stringVars.get(varName);
    return values?.length ? [...values] : null;
  }
  return null;
}

function expandInterpolated(body: string, stringVars: Map<string, string[]>): string[] | null {
  const pieces: Array<string | { var: string }> = [];
  let i = 0;
  while (i < body.length) {
    if (body[i] === '\\') {
      pieces.push(body.slice(i, i + 2));
      i += 2;
      continue;
    }
    // PHP: "{$var}", "${var}", "$var"
    const braced = /^\{(\$\w+)\}/.exec(body.slice(i)) || /^\$\{(\w+)\}/.exec(body.slice(i)) || /^\$(\w+)/.exec(body.slice(i));
    if (braced) {
      const name = braced[1].startsWith('$') ? braced[1].slice(1) : braced[1];
      pieces.push({ var: name });
      i += braced[0].length;
      continue;
    }
    let j = i + 1;
    while (j < body.length && body[j] !== '$' && body[j] !== '{' && body[j] !== '\\') j += 1;
    pieces.push(body.slice(i, j));
    i = j;
  }

  let acc = [''];
  for (const piece of pieces) {
    if (typeof piece === 'string') {
      acc = acc.map((a) => a + piece);
      continue;
    }
    const values = stringVars.get(piece.var);
    if (!values?.length) return null;
    acc = acc.flatMap((a) => values.map((v) => a + v));
  }
  return acc;
}

function cartesian(parts: string[][]): string[] {
  return parts.reduce<string[]>((acc, opts) => acc.flatMap((a) => opts.map((o) => a + o)), ['']);
}

function joinRelative(fromFile: string, rel: string): string {
  const base = norm(fromFile).split('/').slice(0, -1);
  for (const part of norm(rel).split('/')) {
    if (!part || part === '.') continue;
    if (part === '..') base.pop();
    else base.push(part);
  }
  return base.join('/');
}
