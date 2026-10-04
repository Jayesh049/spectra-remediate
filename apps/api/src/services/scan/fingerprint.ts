/**
 * Finding identity (Phase 1, WP-1.5).
 *
 * A finding has to survive ordinary editing. Forty lines added above it, a renamed local variable,
 * a reformatted call: all the same bug. A different dangerous call: a different bug. The identity
 * is a hash of four things, none of which is a line number:
 *
 *   the rule, the file, the name of the enclosing function, and a normalised form of the sink call
 *
 * The normalised form keeps API names (`execute`, `query`, `innerHTML`) and replaces literals with
 * `L` and variables with `V`, so `cur.execute("SELECT ..." + uid + "'")` becomes `V.execute(L+V+L)`
 * however it is spelled or wrapped. Two identical calls in one function are told apart by an
 * occurrence index, so a bug written twice stays two findings.
 */
import crypto from 'node:crypto';
import {
  isLiteralWord,
  isPhase1Language,
  isPython,
  meaningfulTokens,
  tokenize,
  type ScanLanguage,
  type Token,
} from './tokenize';
import { isMemberAccess, isPhase1bLanguage } from './lexers';
import { blockNamesAt } from './structure';

export interface Location {
  path: string;
  startLine: number;
  startCol?: number;
  endLine?: number;
  endCol?: number;
}

export interface FingerprintParts {
  /** Dotted names of the enclosing classes and functions, or `<module>` at the top level. */
  qualifiedName: string;
  /** The sink call with literals and variables flattened. */
  normalised: string;
}

export interface FingerprintInput {
  ruleId: string;
  language: ScanLanguage;
  location: Location;
}

const OPENERS = new Set(['(', '[', '{']);
const CLOSERS = new Set([')', ']', '}']);
const MATCHING: Record<string, string> = { ')': '(', ']': '[', '}': '{' };

/**
 * Does this token reach into an object? JavaScript and Python only ever use a dot, and their
 * fingerprints are frozen; the Phase 1b languages also use `->`, `::`, `?.` and `&.`.
 */
function isMemberToken(token: Token | undefined, language: ScanLanguage): boolean {
  if (token?.type !== 'punct') return false;
  return isPhase1Language(language) ? token.value === '.' : isMemberAccess(token.value, language);
}

/** Byte offset of the start of each line, so a reported line and column becomes an offset. */
function lineStarts(source: string): number[] {
  const starts = [0];
  for (let i = 0; i < source.length; i++) {
    if (source[i] === '\n') starts.push(i + 1);
  }
  return starts;
}

export function offsetOf(source: string, line: number, col = 1): number {
  const starts = lineStarts(source);
  const index = Math.min(Math.max(1, line), starts.length) - 1;
  return Math.min(source.length, starts[index] + Math.max(0, col - 1));
}

/**
 * The call expression that contains the reported position: the innermost balanced `(...)` around
 * it whose opening bracket follows a callee, plus the callee chain in front of it.
 */
export function sinkSpan(source: string, language: ScanLanguage, offset: number): { start: number; end: number } {
  const tokens = meaningfulTokens(tokenize(source, language));
  if (!tokens.length) return { start: offset, end: offset };

  // Walk the token stream keeping a stack of open brackets. The innermost call group that spans the
  // offset wins; a group that starts after the offset on the same statement counts too, because the
  // reported position is often the start of the whole statement.
  const stack: Array<{ index: number; char: string }> = [];
  let best: { start: number; end: number; size: number } | null = null;

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type !== 'punct') continue;
    if (OPENERS.has(t.value)) {
      stack.push({ index: i, char: t.value });
      continue;
    }
    if (!CLOSERS.has(t.value)) continue;

    const open = stack.pop();
    if (!open || open.char !== MATCHING[t.value] || open.char !== '(') continue;

    const calleeEnd = open.index - 1;
    if (calleeEnd < 0) continue;
    const previous = tokens[calleeEnd];
    const isCall = previous.type === 'identifier' || (previous.type === 'punct' && previous.value === ']');
    if (!isCall) continue;

    // Walk back over `a.b.c` so the whole callee is part of the sink.
    let start = calleeEnd;
    while (start >= 2 && isMemberToken(tokens[start - 1], language)) {
      start -= 2;
    }

    const span = { start: tokens[start].start, end: t.end };
    if (span.start <= offset && offset <= span.end) {
      const size = span.end - span.start;
      if (!best || size < best.size) best = { ...span, size };
    }
  }

  if (best) return { start: best.start, end: best.end };

  // Nothing wrapped the offset: fall back to the line, which still gives a stable normal form.
  const starts = lineStarts(source);
  const lineIndex = starts.findIndex((s, idx) => s <= offset && (idx + 1 >= starts.length || starts[idx + 1] > offset));
  const from = starts[Math.max(0, lineIndex)];
  const to = lineIndex + 1 < starts.length ? starts[lineIndex + 1] - 1 : source.length;
  return { start: from, end: to };
}

/** Does this identifier name an API (kept) rather than a variable (flattened to `V`)? */
function keepsName(tokens: readonly Token[], index: number, language: ScanLanguage): boolean {
  const token = tokens[index];
  if (token.type !== 'identifier') return false;
  const previous = tokens[index - 1];
  const next = tokens[index + 1];

  // obj.attr: the attribute is the API name.
  if (isMemberToken(previous, language)) return true;
  // callee(...)
  if (next?.type === 'punct' && next.value === '(') return true;
  // shell=True, timeout=5: the keyword argument's name is meaningful in Python.
  if (isPython(language) && next?.type === 'punct' && next.value === '=' && tokens[index + 2]?.value !== '=') return true;
  // { key: value } in scripts: the property name is meaningful.
  if (!isPython(language) && next?.type === 'punct' && next.value === ':') return true;
  return false;
}

/** The sink call, with literals as `L` and variables as `V`. */
export function normaliseRange(source: string, language: ScanLanguage, start: number, end: number): string {
  const tokens = meaningfulTokens(tokenize(source.slice(start, end), language, { fragment: true }));
  let out = '';
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type === 'string' || t.type === 'number') {
      out += 'L';
      continue;
    }
    if (t.type === 'identifier') {
      out += isLiteralWord(t.value, language) ? 'L' : keepsName(tokens, i, language) ? t.value : 'V';
      continue;
    }
    if (t.type === 'keyword') {
      out += isLiteralWord(t.value, language) ? 'L' : t.value;
      continue;
    }
    out += t.value;
  }
  return out;
}

interface EnclosingFrame {
  name: string;
  indent: number;
}

/** Name of a script function or class declared at `index`, including the callback case. */
function scriptFrameName(tokens: readonly Token[], index: number): string | null {
  const t = tokens[index];

  if (t.type === 'keyword' && (t.value === 'function' || t.value === 'class')) {
    const next = tokens[index + 1];
    if (next?.type === 'identifier') return next.value;
    // function (…) as a value: named by what it is assigned to, if anything.
    return assignedName(tokens, index) ?? callbackName(tokens, index) ?? '<anonymous>';
  }
  return null;
}

/** `const handler = (req, res) => …` gives the arrow function the name `handler`. */
function assignedName(tokens: readonly Token[], index: number): string | null {
  for (let i = index - 1; i >= Math.max(0, index - 4); i--) {
    const t = tokens[i];
    if (t.type === 'punct' && t.value === '=' && tokens[i - 1]?.type === 'identifier') {
      return tokens[i - 1].value;
    }
  }
  return null;
}

/**
 * `app.get('/users', (req, res) => …)` gives the callback the name `<callback V.get(L)>`: the route
 * is the stable identity, not the variable the framework happens to be stored in.
 */
function callbackName(tokens: readonly Token[], index: number): string | null {
  // Walk back to the opening bracket of the argument list this function sits in.
  let depth = 0;
  for (let i = index - 1; i >= 0; i--) {
    const t = tokens[i];
    if (t.type !== 'punct') continue;
    if (CLOSERS.has(t.value)) depth += 1;
    else if (OPENERS.has(t.value)) {
      if (depth > 0) {
        depth -= 1;
        continue;
      }
      if (t.value !== '(') return null;
      const calleeEnd = i - 1;
      if (calleeEnd < 0 || tokens[calleeEnd].type !== 'identifier') return null;
      let start = calleeEnd;
      while (start >= 2 && tokens[start - 1].type === 'punct' && tokens[start - 1].value === '.') start -= 2;
      const callee = tokens
        .slice(start, calleeEnd + 1)
        .map((tok, k) => (tok.type === 'identifier' ? (k === 0 ? 'V' : tok.value) : tok.value))
        .join('');
      const firstArg = tokens[i + 1];
      const route = firstArg?.type === 'string' ? firstArg.value : '';
      return `<callback ${callee}(${route})>`;
    }
  }
  return null;
}

/** The chain of functions and classes around `offset`, outermost first. */
export function qualifiedName(source: string, language: ScanLanguage, offset: number): string {
  if (isPhase1bLanguage(language)) {
    // Java `UserController.search`, Go `Server.handle`, Ruby `UsersController.show`, PHP closures
    // as `<callback V::get('/users')>`: the same shape JavaScript callbacks already have.
    const names = blockNamesAt(source, language, offset);
    return names.length ? names.join('.') : '<module>';
  }
  return isPython(language) ? pythonQualifiedName(source, offset) : scriptQualifiedName(source, offset);
}

function pythonQualifiedName(source: string, offset: number): string {
  const lines = source.split('\n');
  const starts = lineStarts(source);
  let lineIndex = 0;
  for (let i = 0; i < starts.length; i++) {
    if (starts[i] <= offset) lineIndex = i;
    else break;
  }

  const frames: EnclosingFrame[] = [];
  const own = /^(\s*)/.exec(lines[lineIndex] ?? '')?.[1].length ?? 0;
  let indent = own;

  for (let i = lineIndex; i >= 0; i--) {
    const line = lines[i];
    if (!line.trim()) continue;
    const lead = /^(\s*)/.exec(line)?.[1].length ?? 0;
    if (i !== lineIndex && lead >= indent) continue;
    const match = /^\s*(?:async\s+)?(def|class)\s+([A-Za-z_$][\w$]*)/.exec(line);
    if (match) {
      frames.push({ name: match[2], indent: lead });
      indent = lead;
      if (lead === 0) break;
    } else if (lead < indent) {
      indent = lead;
    }
  }

  return frames.length ? frames.map((f) => f.name).reverse().join('.') : '<module>';
}

function scriptQualifiedName(source: string, offset: number): string {
  const tokens = meaningfulTokens(tokenize(source, 'ts'));
  const names: string[] = [];

  // Bracket stack with the name of the construct each `{` belongs to, if any.
  const stack: Array<{ char: string; name: string | null }> = [];

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.start >= offset) break;
    if (t.type !== 'punct') continue;

    if (OPENERS.has(t.value)) {
      stack.push({ char: t.value, name: t.value === '{' ? nameOfBlock(tokens, i) : null });
      continue;
    }
    if (CLOSERS.has(t.value)) {
      const open = stack.pop();
      if (open && open.char !== MATCHING[t.value]) {
        // Mismatched brackets in half-written code: keep going rather than guessing.
      }
    }
  }

  for (const frame of stack) {
    if (frame.name) names.push(frame.name);
  }
  return names.length ? names.join('.') : '<module>';
}

/** Which function or class does the `{` at `index` open? */
function nameOfBlock(tokens: readonly Token[], index: number): string | null {
  // class X { … }
  for (let i = index - 1; i >= 0 && i >= index - 8; i--) {
    const t = tokens[i];
    if (t.type === 'keyword' && t.value === 'class') {
      const next = tokens[i + 1];
      return next?.type === 'identifier' ? next.value : '<anonymous class>';
    }
    if (t.type === 'punct' && (t.value === '{' || t.value === ';')) break;
  }

  // Arrow function: `) => {`
  if (tokens[index - 1]?.value === '>' && tokens[index - 2]?.value === '=') {
    const closeParen = findMatchingBackwards(tokens, index - 3);
    if (closeParen !== null) {
      const named = assignedName(tokens, closeParen) ?? callbackName(tokens, closeParen);
      return named ?? '<anonymous>';
    }
    // Single-parameter arrow without brackets: `req => {`
    const named = assignedName(tokens, index - 3) ?? callbackName(tokens, index - 3);
    return named ?? '<anonymous>';
  }

  // function name(…) { … } or method shorthand name(…) { … }
  const closeParen = index - 1;
  if (tokens[closeParen]?.type === 'punct' && tokens[closeParen].value === ')') {
    const openParen = findMatchingBackwards(tokens, closeParen);
    if (openParen !== null && openParen >= 1) {
      const before = tokens[openParen - 1];
      if (before.type === 'identifier') {
        const keyword = tokens[openParen - 2];
        if (keyword?.type === 'keyword' && keyword.value === 'function') return before.value;
        return before.value; // method shorthand or a plain declaration
      }
      if (before.type === 'keyword' && before.value === 'function') {
        return assignedName(tokens, openParen - 1) ?? callbackName(tokens, openParen - 1) ?? '<anonymous>';
      }
      const named = assignedName(tokens, openParen) ?? callbackName(tokens, openParen);
      if (named) return named;
    }
  }

  return null;
}

/** Index of the `(` matching the `)` at `index`, or null. */
function findMatchingBackwards(tokens: readonly Token[], index: number): number | null {
  if (tokens[index]?.value !== ')') return null;
  let depth = 0;
  for (let i = index; i >= 0; i--) {
    const t = tokens[i];
    if (t.type !== 'punct') continue;
    if (t.value === ')') depth += 1;
    else if (t.value === '(') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return null;
}

/** The two readable halves of a fingerprint, for tests and for explaining a finding. */
export function fingerprintParts(source: string, language: ScanLanguage, location: Location): FingerprintParts {
  const offset = offsetOf(source, location.startLine, location.startCol ?? 1);
  const span = sinkSpan(source, language, offset);
  return {
    qualifiedName: qualifiedName(source, language, span.start),
    normalised: normaliseRange(source, language, span.start, span.end),
  };
}

export function hashFingerprint(parts: readonly string[]): string {
  return crypto.createHash('sha256').update(parts.join('')).digest('hex');
}

/**
 * Fingerprints for a scan's findings. Identical sinks inside one function are numbered in source
 * order, so two copies of the same bug stay two findings and stay stable between scans.
 */
export function assignFingerprints(findings: readonly FingerprintInput[], files: Record<string, string>): string[] {
  const keyed = findings.map((f) => {
    const source = files[f.location.path] ?? '';
    const parts = fingerprintParts(source, f.language, f.location);
    return {
      key: [f.ruleId, f.location.path, parts.qualifiedName, parts.normalised] as const,
      order: [f.location.startLine, f.location.startCol ?? 1] as const,
    };
  });

  const order = keyed
    .map((k, i) => i)
    .sort((a, b) => keyed[a].order[0] - keyed[b].order[0] || keyed[a].order[1] - keyed[b].order[1] || a - b);

  const seen = new Map<string, number>();
  const result = new Array<string>(keyed.length).fill('');
  for (const i of order) {
    const key = keyed[i].key.join('');
    const occurrence = seen.get(key) ?? 0;
    seen.set(key, occurrence + 1);
    result[i] = hashFingerprint([...keyed[i].key, String(occurrence)]);
  }
  return result;
}

/** Secrets: the same key in five files is one finding, wherever it appears. */
export function secretFingerprint(detector: string, secretSha256: string): string {
  return hashFingerprint(['secret', detector, secretSha256]);
}

/** Dependencies: upgrading to another still-vulnerable version keeps the same finding. */
export function dependencyFingerprint(advisoryId: string, ecosystem: string, name: string, manifest: string): string {
  return hashFingerprint(['dependency', advisoryId, ecosystem, name, manifest]);
}

/** Hygiene findings are about a file, not a line: a missing lockfile, a stale configuration. */
export function hygieneFingerprint(ruleId: string, target: string): string {
  return hashFingerprint(['hygiene', ruleId, target]);
}
