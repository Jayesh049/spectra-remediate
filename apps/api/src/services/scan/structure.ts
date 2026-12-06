/**
 * The shape of code in the Phase 1b languages: statements, blocks, assignments and calls.
 *
 * The taint engine asks the same questions of every language: where does a statement end, which
 * function is it in, what does it assign, which variables does it read, is a value built by joining
 * strings. The JavaScript and Python answers live in taint.ts and are frozen. This file answers them
 * for Java, Kotlin, C#, Go, PHP and Ruby, working from tokens so a quote or brace inside a string or
 * comment never moves a boundary.
 *
 * Two things differ from the JavaScript path on purpose:
 *  - A block restarts bracket counting, so each statement in a callback body is its own statement.
 *  - Scopes nest. A statement sees the variables of every block around it, so a query inside a
 *    `try { }` still knows the request parameter read just above it.
 */
import { embeddedCode, isMemberAccess, type Phase1bLanguage } from './lexers';
import type { Statement } from './taint';
import { familyOf, meaningfulTokens, tokenize, type ScanLanguage, type Token } from './tokenize';

export interface BlockScope {
  id: number;
  /** The function or type this block belongs to, or null for an `if`, a loop, a plain block. */
  name: string | null;
  /** A type body, a function body (methods, lambdas, callbacks, Ruby blocks), or plain control flow. */
  kind: 'type' | 'function' | 'block';
  /** Offsets: the block covers [open, close). */
  open: number;
  close: number;
  parent: number;
}

export interface Structure {
  statements: Statement[];
  scopes: BlockScope[];
}

type Frame =
  | { kind: 'scope'; savedDepth: number; savedHome: number; scope: BlockScope }
  | { kind: 'literal' }
  | { kind: 'same' };

/** Languages whose statements end at a line break unless the line clearly continues. */
const NEWLINE_TERMINATED = new Set<ScanLanguage>(['go', 'kotlin', 'ruby']);

/** A line ending in one of these carries on to the next line. */
const CONTINUES_AFTER: Partial<Record<ScanLanguage, ReadonlySet<string>>> = {
  go: new Set(['+', '-', '*', '/', '%', '&', '|', '^', '<', '>', '=', '!', ',', '.', '(', '[']),
  kotlin: new Set(['+', '-', '*', '/', '%', '&', '|', '<', '>', '=', ',', '.', '(', '[', '->', '?.', '::']),
  ruby: new Set(['+', '-', '*', '/', '%', '&', '<', '>', '=', ',', '.', '(', '[', '\\', '&.', '::', '=>', '->', '?', ':']),
};

/** A line starting with one of these continues the line before it (Kotlin and Ruby call chains). */
const LEADING_CONTINUATION: Partial<Record<ScanLanguage, ReadonlySet<string>>> = {
  kotlin: new Set(['.', '?.', '?', '&', '|']),
  ruby: new Set(['.', '&.']),
};

const RUBY_CONTINUES_KEYWORDS = new Set(['and', 'or', 'not']);

/** Go statements whose brace opens a block rather than a composite literal. */
const GO_BLOCK_HEADS = new Set(['if', 'for', 'switch', 'select', 'else', 'func', 'go', 'defer', 'type']);

/** Keywords that name a type being declared. */
const TYPE_KEYWORDS = new Set(['class', 'interface', 'enum', 'record', 'struct', 'object', 'trait']);

/** Keywords whose parenthesised part is a condition, not a parameter list. */
const CONTROL_KEYWORDS = new Set([
  'if', 'for', 'foreach', 'while', 'switch', 'catch', 'using', 'lock', 'fixed', 'synchronized', 'when', 'elseif',
  'return', 'match', 'checked', 'unchecked',
]);

/** C# type keywords that can sit between `new` and an initialiser brace. */
const CSHARP_TYPE_WORDS = new Set([
  'int', 'string', 'bool', 'object', 'var', 'long', 'double', 'decimal', 'byte', 'char', 'float', 'short', 'uint',
  'ulong', 'ushort', 'sbyte', 'dynamic',
]);

const isPunct = (t: Token | undefined, value: string) => t?.type === 'punct' && t.value === value;
const isKeyword = (t: Token | undefined, value: string) => t?.type === 'keyword' && t.value === value;
const isMember = (t: Token | undefined, language: ScanLanguage) => t?.type === 'punct' && isMemberAccess(t.value, language);

function lineStartsOf(source: string): number[] {
  const starts = [0];
  for (let i = 0; i < source.length; i++) if (source[i] === '\n') starts.push(i + 1);
  return starts;
}

function lineAt(starts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

/** Index of the bracket matching the closer at `index`, walking backwards; -1 if unbalanced. */
function matchingOpen(tokens: readonly Token[], index: number): number {
  const close = tokens[index]?.value;
  const open = close === ')' ? '(' : close === ']' ? '[' : close === '}' ? '{' : null;
  if (!open) return -1;
  let depth = 0;
  for (let k = index; k >= 0; k--) {
    const t = tokens[k];
    if (t.type !== 'punct') continue;
    if (t.value === close) depth += 1;
    else if (t.value === open) {
      depth -= 1;
      if (depth === 0) return k;
    }
  }
  return -1;
}

/** Index of the bracket matching the opener at `index`, walking forwards; -1 if unbalanced. */
function matchingClose(tokens: readonly Token[], index: number): number {
  const open = tokens[index]?.value;
  const close = open === '(' ? ')' : open === '[' ? ']' : open === '{' ? '}' : null;
  if (!close) return -1;
  let depth = 0;
  for (let k = index; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.type !== 'punct') continue;
    if (t.value === open) depth += 1;
    else if (t.value === close) {
      depth -= 1;
      if (depth === 0) return k;
    }
  }
  return -1;
}

// ---------------------------------------------------------------------------------------------
// Blocks and literals
// ---------------------------------------------------------------------------------------------

/** In C#, does the brace start an initialiser: `new User { ... }`, `new List<int>() { ... }`? */
function followsNew(buffer: readonly Token[]): boolean {
  for (let k = buffer.length - 1; k >= 0; k--) {
    const t = buffer[k];
    if (t.type === 'keyword' && t.value === 'new') return true;
    if (t.type === 'identifier') continue;
    if (t.type === 'keyword' && CSHARP_TYPE_WORDS.has(t.value)) continue;
    if (t.type === 'punct' && ['.', '<', '>', ',', '?', '[', ']', '::'].includes(t.value)) continue;
    if (t.type === 'punct' && t.value === ')') {
      const open = matchingOpen(buffer, k);
      if (open < 0) return false;
      k = open;
      continue;
    }
    return false;
  }
  return false;
}

/**
 * Does this `{` open a block of code, or a literal (an array initialiser, a Go composite literal,
 * a C# object initialiser)? A literal is part of the statement it appears in; a block is not.
 */
function braceKind(buffer: readonly Token[], language: ScanLanguage, frames: readonly Frame[]): 'block' | 'literal' {
  if (language === 'kotlin') return 'block'; // Kotlin braces are always code: a body or a lambda
  const prev = buffer[buffer.length - 1];
  if (!prev) return 'block';
  if (language === 'php') return isMember(prev, language) || isPunct(prev, '$') ? 'literal' : 'block';
  // A Go if, for, switch or select header always ends in a block, even after an index:
  // `for _, v := range r.URL.Query()["id"] {`.
  if (language === 'go' && buffer[0]?.type === 'keyword' && ['if', 'for', 'switch', 'select'].includes(buffer[0].value)) return 'block';

  if (prev.type === 'punct' && ['=', '(', ',', '[', ']'].includes(prev.value)) return 'literal';
  if (isPunct(prev, '{') && frames[frames.length - 1]?.kind === 'literal') return 'literal';

  switch (language) {
    case 'csharp':
      if (isKeyword(prev, 'with')) return 'literal';
      return followsNew(buffer) ? 'literal' : 'block';
    case 'go': {
      if (isPunct(prev, ')')) return 'block';
      if (goFunctionLiteralWithResult(buffer)) return 'block';
      // `interface{}` and `struct{ ... }` inside a signature or a literal are types, not blocks.
      if (isKeyword(prev, 'interface') || isKeyword(prev, 'struct')) return isKeyword(buffer[0], 'type') ? 'block' : 'literal';
      const first = buffer[0];
      if (first.type === 'keyword' && GO_BLOCK_HEADS.has(first.value)) return 'block';
      return 'literal';
    }
    default:
      return 'block';
  }
}

/**
 * `return func(mode string, in string) string {`: a function literal whose result is a plain type
 * name. The name before the brace looks like the start of a composite literal (`Sink{...}`), but
 * the brace opens the function's body. `[]func() string{a, b}` is a slice of functions: a literal.
 */
function goFunctionLiteralWithResult(buffer: readonly Token[]): boolean {
  let k = buffer.length - 1;
  while (k >= 0 && (buffer[k].type === 'identifier' || isPunct(buffer[k], '.') || isPunct(buffer[k], '*') || isPunct(buffer[k], ']') || isPunct(buffer[k], '['))) k -= 1;
  if (k < 0 || !isPunct(buffer[k], ')')) return false;
  const open = matchingOpen(buffer, k);
  return open > 0 && isKeyword(buffer[open - 1], 'func') && !isPunct(buffer[open - 2], ']');
}

// ---------------------------------------------------------------------------------------------
// Naming blocks, for the qualified name in a fingerprint
// ---------------------------------------------------------------------------------------------

function firstStringArgument(tokens: readonly Token[], open: number): string {
  const first = tokens[open + 1];
  return first?.type === 'string' ? first.value : '';
}

/**
 * The callee in front of index `end` (inclusive): `app.get`, `Route::get`, `$router->post`. A chain
 * reads as `V.get` so the variable holding the router does not matter; a bare call keeps its name.
 */
function calleeLabel(tokens: readonly Token[], end: number, language: ScanLanguage): string | null {
  if (tokens[end]?.type !== 'identifier') return null;
  let start = end;
  while (start >= 2 && isMember(tokens[start - 1], language) && tokens[start - 2].type === 'identifier') start -= 2;
  if (start === end) return tokens[end].value;
  return tokens
    .slice(start, end + 1)
    .map((t, k) => (k === 0 ? 'V' : t.value))
    .join('');
}

/** `<callback V.get("/users")>`: a function passed to a call is named by the call and its first argument. */
function callbackName(tokens: readonly Token[], before: number, language: ScanLanguage): string | null {
  let depth = 0;
  for (let k = before; k >= 0; k--) {
    const t = tokens[k];
    if (t.type !== 'punct') continue;
    if (t.value === ')' || t.value === ']' || t.value === '}') depth += 1;
    else if (t.value === '(' || t.value === '[' || t.value === '{') {
      if (depth > 0) {
        depth -= 1;
        continue;
      }
      if (t.value !== '(') return null;
      const callee = calleeLabel(tokens, k - 1, language);
      return callee ? `<callback ${callee}(${firstStringArgument(tokens, k)})>` : null;
    }
  }
  return null;
}

/** `var handler = (x) => {`: named by the variable it is assigned to. */
function assignedName(tokens: readonly Token[], before: number): string | null {
  for (let k = before; k >= Math.max(0, before - 4); k--) {
    if (isPunct(tokens[k], '=') && tokens[k - 1]?.type === 'identifier') return tokens[k - 1].value;
  }
  return null;
}

/** `run: (cmd) =>` / `run: function (cmd)` — property name before the nearest `:`. */
function objectPropNameBefore(tokens: readonly Token[], before: number): string | null {
  for (let k = before - 1; k >= 1; k--) {
    if (!isPunct(tokens[k], ':')) continue;
    const name = tokens[k - 1];
    return name?.type === 'identifier' ? name.value : null;
  }
  return null;
}

function goFunctionName(tokens: readonly Token[], func: number): string {
  let k = func + 1;
  let receiver: string | null = null;
  if (isPunct(tokens[k], '(')) {
    const close = matchingClose(tokens, k);
    if (close > 0 && tokens[close + 1]?.type === 'identifier' && isPunct(tokens[close + 2], '(')) {
      const names = tokens.slice(k + 1, close).filter((t) => t.type === 'identifier');
      receiver = (names.length >= 2 ? names[1] : names[0])?.value ?? null;
      k = close + 1;
    } else {
      return assignedName(tokens, func - 1) ?? callbackName(tokens, func - 1, 'go') ?? '<anonymous>';
    }
  }
  const name = tokens[k]?.type === 'identifier' ? tokens[k].value : null;
  if (!name) return '<anonymous>';
  return receiver ? `${receiver}.${name}` : name;
}

/** The `)` that closes a declaration's parameter list, skipping what may follow it before the brace. */
function parameterListClose(tokens: readonly Token[]): number {
  let k = tokens.length - 1;
  while (k >= 0) {
    const t = tokens[k];
    if (isPunct(t, ')')) {
      const open = matchingOpen(tokens, k);
      if (open < 0) return -1;
      const before = tokens[open - 1];
      // `: base(x)`, `: this(x)` in C#, `use ($x)` in PHP: keep looking for the parameters.
      if (before?.type === 'keyword' && ['base', 'this', 'use'].includes(before.value)) {
        k = open - 2;
        continue;
      }
      return k;
    }
    // A return type, a throws clause, generic constraints: tolerated between `)` and `{`. So is the
    // arrow of a C# lambda body, `app.MapGet("/x", (string id) => {`. JavaScript's tokeniser splits
    // `=>` into `=` and `>`, so a lone `=` right before `>` is the same arrow.
    const splitArrow = isPunct(t, '=') && isPunct(tokens[k + 1], '>');
    const tolerated =
      isPunct(t, '=>') ||
      splitArrow ||
      t.type === 'identifier' ||
      (t.type === 'keyword' && !['else', 'try', 'finally', 'do', 'get', 'set', 'init', 'static'].includes(t.value)) ||
      (t.type === 'punct' && [':', '?', ',', '.', '<', '>', '[', ']', '\\', '|', '&', '*', '@', '::'].includes(t.value));
    if (!tolerated) return -1;
    k -= 1;
  }
  return -1;
}

/**
 * Parameter tokens of a JavaScript/TypeScript arrow, preferring the list right before `=>` so
 * expression-body forms (`(cmd) => exec(cmd)`) are not confused with the call's parentheses.
 * Returns null when the header is not an arrow (block `function`, method shorthand, etc.).
 */
function jsArrowParamTokens(tokens: readonly Token[]): Token[] | null {
  for (let k = 0; k < tokens.length; k++) {
    const splitArrow = isPunct(tokens[k], '=') && isPunct(tokens[k + 1], '>');
    const gluedArrow = isPunct(tokens[k], '=>');
    if (!splitArrow && !gluedArrow) continue;
    // Skip the assignment `=` in `exports.run = (` — that `=` is followed by `(` / `async` / ident,
    // not `>`. A true arrow is `=` then `>`.
    const before = tokens[k - 1];
    if (isPunct(before, ')')) {
      const open = matchingOpen(tokens, k - 1);
      if (open < 0) return null;
      return tokens.slice(open + 1, k - 1);
    }
    if (before?.type === 'identifier') return [before];
    return null;
  }
  return null;
}

/** Can this token come right before a method name in a declaration? A type, a modifier, `function`. */
function declaresBefore(t: Token | undefined, language: ScanLanguage): boolean {
  if (!t) return language !== 'kotlin'; // Java, C#, PHP: a constructor may start the header
  if (language === 'kotlin') return isKeyword(t, 'fun') || isMember(t, language);
  if (t.type === 'identifier') return true;
  if (t.type === 'keyword') return t.value !== 'new' && t.value !== 'return';
  return t.type === 'punct' && ['>', ']', '?', '*', '&'].includes(t.value);
}

/** `scope :hits_by_ip, ->(...)` — Rails names the lambda for ProjectIndex like a class method. */
function rubyScopeName(tokens: readonly Token[], arrow: number): string | null {
  for (let k = 0; k < arrow; k++) {
    if (tokens[k].type !== 'identifier' || tokens[k].value !== 'scope') continue;
    const next = tokens[k + 1];
    if (next?.type !== 'string') continue;
    const name = next.value.replace(/^[:'"]+|['"]+$/g, '');
    if (/^[A-Za-z_]\w*[!?]?$/.test(name)) return name;
  }
  return null;
}

/** Does the buffer end with a stabby lambda head: `->` or `->(...)`? */
function isRubyStabbyLambda(buffer: readonly Token[]): boolean {
  if (!buffer.length) return false;
  const last = buffer.length - 1;
  if (isPunct(buffer[last], ')')) {
    const open = matchingOpen(buffer, last);
    return open > 0 && isPunct(buffer[open - 1], '->');
  }
  return isPunct(buffer[last], '->');
}

function rubyHeaderName(tokens: readonly Token[]): string | null {
  const def = tokens.findIndex((t) => isKeyword(t, 'def'));
  if (def >= 0) {
    let k = def + 1;
    if (isKeyword(tokens[k], 'self') && isPunct(tokens[k + 1], '.')) k += 2;
    const name = tokens[k];
    return name ? name.value : '<anonymous>';
  }
  const declaration = tokens.findIndex((t) => isKeyword(t, 'class') || isKeyword(t, 'module'));
  if (declaration >= 0) {
    if (isPunct(tokens[declaration + 1], '<')) return '<singleton>';
    const parts: string[] = [];
    for (let k = declaration + 1; k < tokens.length; k++) {
      const t = tokens[k];
      if (t.type === 'identifier') parts.push(t.value);
      else if (!isPunct(t, '::')) break;
    }
    return parts.length ? parts.join('::') : '<anonymous>';
  }
  const doAt = tokens.findIndex((t) => isKeyword(t, 'do'));
  if (doAt >= 0) {
    // `get '/users' do`, `items.each do |x|`, `x = foo.map do`: named by the call in front of `do`.
    let start = 0;
    const equals = tokens.findIndex((t, k) => k < doAt && isPunct(t, '='));
    if (equals >= 0) start = equals + 1;
    let end = start;
    while (end + 2 < doAt && isMember(tokens[end + 1], 'ruby') && tokens[end + 2].type === 'identifier') end += 2;
    const callee = calleeLabel(tokens, end, 'ruby');
    if (!callee) return '<block>';
    const route = tokens.slice(end + 1, doAt).find((t) => t.type === 'string');
    return `<callback ${callee}(${route?.value ?? ''})>`;
  }
  // `scope :name, ->(args) {`, `handler = ->(x) {`, or a callback stabby lambda.
  const arrow = tokens.findIndex((t) => isPunct(t, '->'));
  if (arrow >= 0) {
    return rubyScopeName(tokens, arrow) ?? assignedName(tokens, arrow) ?? callbackName(tokens, arrow, 'ruby') ?? '<anonymous>';
  }
  return null;
}

/** Does this header declare a type (class, interface, struct, Ruby class or module)? */
function declaresType(header: readonly Token[], language: ScanLanguage): boolean {
  if (language === 'ruby') {
    const opener = header.find((t) => t.type === 'keyword' && ['def', 'class', 'module', 'do'].includes(t.value));
    return Boolean(opener && (opener.value === 'class' || opener.value === 'module'));
  }
  if (language === 'go') return isKeyword(header[0], 'type');
  return header.some(
    (t, k) => t.type === 'keyword' && TYPE_KEYWORDS.has(t.value) && !isPunct(header[k - 1], ':') && !isPunct(header[k - 1], ',')
  );
}

/** The name of the block a header opens, or null for control flow and plain blocks. */
export function nameOfHeader(header: readonly Token[], language: ScanLanguage): string | null {
  if (language === 'ruby') return rubyHeaderName(header);
  const tokens = isPunct(header[header.length - 1], '{') ? header.slice(0, -1) : header;
  if (!tokens.length) return null;

  // Declared types: class Foo, interface Bar, Kotlin object Baz, Go type Server struct.
  if (language === 'go' && isKeyword(tokens[0], 'type')) return tokens[1]?.type === 'identifier' ? tokens[1].value : null;
  for (let k = 0; k < tokens.length && language !== 'go'; k++) {
    const t = tokens[k];
    if (t.type !== 'keyword' || !TYPE_KEYWORDS.has(t.value)) continue;
    const prev = tokens[k - 1];
    if (isPunct(prev, ':') || isPunct(prev, ',')) continue; // C# `where T : class`
    let n = k + 1;
    while (tokens[n]?.type === 'keyword' && TYPE_KEYWORDS.has(tokens[n].value)) n += 1;
    return tokens[n]?.type === 'identifier' ? tokens[n].value : '<anonymous>';
  }

  const last = tokens[tokens.length - 1];
  // JS tokenisers often split `=>` into `=` and `>`; treat that like a real arrow token.
  const splitArrow = isPunct(last, '>') && isPunct(tokens[tokens.length - 2], '=');
  if (isPunct(last, '->') || isPunct(last, '=>') || splitArrow) {
    const at = splitArrow ? tokens.length - 2 : tokens.length - 1;
    return (
      objectPropNameBefore(tokens, at) ??
      assignedName(tokens, at) ??
      callbackName(tokens, at, language) ??
      '<anonymous>'
    );
  }

  if (language === 'go') {
    const func = tokens.findIndex((t) => isKeyword(t, 'func'));
    return func >= 0 ? goFunctionName(tokens, func) : null;
  }

  const close = parameterListClose(tokens);
  if (close < 0) {
    // Kotlin blocks without a parameter list: `routing {`, `transaction {`, `list.forEach {`.
    if (language === 'kotlin' && last.type === 'identifier') {
      const callee = calleeLabel(tokens, tokens.length - 1, language);
      return callee ? `<callback ${callee}()>` : null;
    }
    return null;
  }
  const open = matchingOpen(tokens, close);
  const before = tokens[open - 1];
  if (!before) return null;
  if (before.type === 'keyword') {
    if (before.value === 'function' || before.value === 'fun' || before.value === 'fn') {
      return (
        objectPropNameBefore(tokens, open - 1) ??
        assignedName(tokens, open - 1) ??
        callbackName(tokens, open - 2, language) ??
        '<anonymous>'
      );
    }
    return null; // if, while, catch, switch, using...
  }
  if (before.type !== 'identifier') return null;
  const prior = tokens[open - 2];
  if (isKeyword(prior, 'new')) return `<anonymous ${before.value}>`;
  if (declaresBefore(prior, language)) return before.value;
  // Object-literal method shorthand: `module.exports = { run(cmd) {`.
  if (isPunct(prior, '{') || isPunct(prior, ',')) return before.value;
  // A call followed by a block: a Kotlin trailing lambda such as `get("/users") {`.
  const callee = calleeLabel(tokens, open - 1, language);
  return callee ? `<callback ${callee}(${firstStringArgument(tokens, open)})>` : null;
}

// ---------------------------------------------------------------------------------------------
// Ruby: blocks that end in `end`
// ---------------------------------------------------------------------------------------------

/** `def name(x) = expr` has no `end`. A setter `def name=(v)` does. */
function isEndlessDef(tokens: readonly Token[], def: number): boolean {
  let k = def + 1;
  if (isKeyword(tokens[k], 'self') && isPunct(tokens[k + 1], '.')) k += 2;
  const name = tokens[k];
  if (!name || name.type === 'punct') return false; // operator methods: def ==(other)
  k += 1;
  if (isPunct(tokens[k], '=') && tokens[k].start === name.end) return false; // setter
  if (isPunct(tokens[k], '(')) {
    const close = matchingClose(tokens, k);
    if (close < 0) return false;
    k = close + 1;
  }
  return isPunct(tokens[k], '=') && !isPunct(tokens[k + 1], '=');
}

/** The blocks a Ruby statement opens: each needs an `end`. `scope` blocks start a new function scope. */
function rubyOpeners(tokens: readonly Token[]): Array<'scope' | 'same'> {
  const out: Array<'scope' | 'same'> = [];
  const loopHead = tokens[0]?.type === 'keyword' && ['while', 'until', 'for'].includes(tokens[0].value);
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.type !== 'keyword') continue;
    const prev = tokens[k - 1];
    const leading = k === 0 || (prev?.type === 'punct' && ['=', '(', ',', '['].includes(prev.value)) || isKeyword(prev, 'return');
    switch (t.value) {
      case 'def':
        if (!isEndlessDef(tokens, k)) out.push('scope');
        break;
      case 'class':
      case 'module':
        out.push('scope');
        break;
      case 'do':
        if (!loopHead) out.push('scope');
        break;
      case 'begin':
      case 'case':
      case 'for':
        out.push('same');
        break;
      case 'if':
      case 'unless':
      case 'while':
      case 'until':
        if (leading) out.push('same');
        break;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------------------------

let cached: { source: string; language: ScanLanguage; structure: Structure } | null = null;

/**
 * Split a file into statements and blocks. Each statement records its own scope and the scopes
 * around it, innermost first, so taint read in a method is visible inside the `try` block below it.
 */
export function splitStatements(source: string, language: Phase1bLanguage): Structure {
  if (cached && cached.source === source && cached.language === language) return cached.structure;

  const tokens = tokenize(source, language);
  const starts = lineStartsOf(source);
  const ruby = language === 'ruby';
  const newlineEnds = NEWLINE_TERMINATED.has(language);
  const continuesAfter = CONTINUES_AFTER[language];
  const leadingContinuation = LEADING_CONTINUATION[language];

  const statements: Statement[] = [];
  const scopes: BlockScope[] = [];
  const frames: Frame[] = [];
  let chain: number[] = [0];
  let depth = 0;
  let buffer: Token[] = [];
  // The innermost function or type around the current position: where a plain reassignment lands
  // when the variable was never declared in a block (PHP and Ruby variables belong to the function).
  let home = 0;

  const openScope = (header: Statement | null, at: number) => {
    const headerTokens = header?.tokens ?? [];
    const name = header ? nameOfHeader(headerTokens, language) : null;
    const scope: BlockScope = {
      id: scopes.length + 1,
      name,
      kind: name === null ? 'block' : declaresType(headerTokens, language) ? 'type' : 'function',
      open: at,
      close: source.length,
      parent: chain[0],
    };
    scopes.push(scope);
    if (header) {
      header.opens = scope.id;
      header.opensKind = scope.kind;
      header.opensName = scope.name;
    }
    frames.push({ kind: 'scope', savedDepth: depth, savedHome: home, scope });
    chain = [scope.id, ...chain];
    depth = 0;
    if (scope.kind !== 'block') home = scope.id;
  };

  const closeFrame = (at: number) => {
    const frame = frames.pop();
    if (frame?.kind !== 'scope') return;
    frame.scope.close = at;
    chain = chain.slice(1);
    depth = frame.savedDepth;
    home = frame.savedHome;
  };

  const flush = (): Statement | null => {
    if (!buffer.length) return null;
    const start = buffer[0].start;
    const end = buffer[buffer.length - 1].end;
    const statement: Statement = {
      text: source.slice(start, end),
      start,
      end,
      line: lineAt(starts, start),
      scope: chain[0],
      enclosing: chain.slice(1),
      home,
      tokens: buffer,
    };
    statements.push(statement);
    buffer = [];
    if (ruby) {
      for (const kind of rubyOpeners(statement.tokens ?? [])) {
        if (kind === 'same') frames.push({ kind: 'same' });
        else openScope(statement, end);
      }
    }
    return statement;
  };

  const nextMeaningful = (k: number): Token | undefined => {
    for (let n = k + 1; n < tokens.length; n++) {
      if (tokens[n].type !== 'whitespace' && tokens[n].type !== 'comment') return tokens[n];
    }
    return undefined;
  };

  /** Does the statement carry on past this line break? */
  const continues = (k: number): boolean => {
    const last = buffer[buffer.length - 1];
    if (!last) return false;
    if (last.type === 'punct' && continuesAfter?.has(last.value)) {
      const before = buffer[buffer.length - 2];
      const doubled = before?.type === 'punct' && before.value === last.value && before.end === last.start;
      if (doubled && (last.value === '+' || last.value === '-')) return false; // i++
      return true;
    }
    if (ruby && last.type === 'keyword' && RUBY_CONTINUES_KEYWORDS.has(last.value)) return true;
    const next = nextMeaningful(k);
    return Boolean(next && next.type === 'punct' && leadingContinuation?.has(next.value));
  };

  for (let k = 0; k < tokens.length; k++) {
    const token = tokens[k];
    if (token.type === 'comment') continue;
    if (token.type === 'whitespace') {
      if (newlineEnds && depth === 0 && token.value.includes('\n') && !continues(k)) flush();
      continue;
    }

    if (token.type === 'punct') {
      const v = token.value;
      if (language === 'php' && v === '?>') {
        flush();
        continue;
      }
      if (v === '(' || v === '[') depth += 1;
      else if (v === ')' || v === ']') depth = Math.max(0, depth - 1);
      else if (v === '{') {
        if (ruby) {
          // Stabby lambdas `->(args) { ... }` are function scopes (for ProjectIndex). Hashes and
          // brace-blocks that are not stabby only nest depth; `do`/`end` still open named scopes.
          if (isRubyStabbyLambda(buffer)) {
            buffer.push(token);
            openScope(flush(), token.end);
            continue;
          }
          depth += 1;
          buffer.push(token);
          continue;
        }
        if (braceKind(buffer, language, frames) === 'literal') {
          frames.push({ kind: 'literal' });
          depth += 1;
          buffer.push(token);
          continue;
        }
        buffer.push(token);
        openScope(flush(), token.end);
        continue;
      } else if (v === '}') {
        if (ruby) {
          if (depth > 0) {
            depth = Math.max(0, depth - 1);
            buffer.push(token);
            continue;
          }
          // depth 0: closing a brace-opened stabby-lambda scope (hashes nest with depth > 0).
          if (frames[frames.length - 1]?.kind === 'scope') {
            flush();
            closeFrame(token.start);
            continue;
          }
          buffer.push(token);
          continue;
        }
        if (frames[frames.length - 1]?.kind === 'literal') {
          frames.pop();
          depth = Math.max(0, depth - 1);
          buffer.push(token);
          continue;
        }
        flush();
        closeFrame(token.start);
        continue;
      } else if (v === ';' && depth === 0) {
        // Go's `if x := f(); x > 0 {` and `for i := 0; i < n; i++ {` keep going to the brace.
        const header = language === 'go' && buffer[0]?.type === 'keyword' && ['if', 'for', 'switch'].includes(buffer[0].value);
        if (!header) {
          buffer.push(token);
          flush();
          continue;
        }
      } else if (v === ':' && depth === 0 && (isKeyword(buffer[0], 'case') || isKeyword(buffer[0], 'default'))) {
        // A case label is not part of the statement after it.
        buffer.push(token);
        flush();
        continue;
      }
    }

    if (ruby && isKeyword(token, 'end')) {
      flush();
      const top = frames[frames.length - 1];
      if (top?.kind === 'scope') closeFrame(token.start);
      else frames.pop();
      continue;
    }

    buffer.push(token);
  }
  flush();

  const structure = { statements, scopes };
  cached = { source, language, structure };
  return structure;
}

/** The chain of named blocks around `offset`, outermost first: `UserController.show`. */
export function blockNamesAt(source: string, language: Phase1bLanguage, offset: number): string[] {
  const { scopes } = splitStatements(source, language);
  return scopes
    .filter((s) => s.open <= offset && offset < s.close)
    .sort((a, b) => a.open - b.open)
    .map((s) => s.name)
    .filter((name): name is string => Boolean(name));
}

// ---------------------------------------------------------------------------------------------
// Assignments, references and construction
// ---------------------------------------------------------------------------------------------

export interface Assignment {
  /** The variables that receive the value. Empty for a field or property. */
  names: string[];
  /** The text of the value being assigned. */
  rhs: string;
  /**
   * True when the statement declares the variables (`String sql =`, `val x =`, `x :=`), so they
   * live in this block. A plain `sql = ...` updates a variable declared further out.
   */
  declares: boolean;
  /** The declared type, when it is one plain name: `Long` in `Long total =`, `Int` in `val n: Int =`. */
  type?: string;
}

/** Does the left side of an assignment declare what it assigns? */
function isDeclaration(left: readonly Token[], operator: string, language: ScanLanguage): boolean {
  switch (language) {
    case 'kotlin':
      return left.some((t) => isKeyword(t, 'val') || isKeyword(t, 'var'));
    case 'go':
      return operator === ':=' || isKeyword(left[0], 'var') || isKeyword(left[0], 'const');
    case 'java':
    case 'csharp':
      // A type in front of the name (`String sql`, `var x`, `Map<K, V> m`), not a tuple of existing names.
      return operator === '=' && left.length > 1 && !isPunct(left[0], '(') && targetsMemberOrIndex(left, language) === null;
    default:
      return false; // PHP and Ruby have no declarations: the first assignment decides
  }
}

function statementTokens(statement: Statement, language: ScanLanguage): { tokens: readonly Token[]; base: number } {
  if (statement.tokens) return { tokens: statement.tokens, base: statement.start };
  return { tokens: meaningfulTokens(tokenize(statement.text, language, { fragment: true })), base: 0 };
}

/** Split a token list at commas outside any brackets. */
function splitTopLevel(tokens: readonly Token[]): Token[][] {
  const parts: Token[][] = [[]];
  let depth = 0;
  for (const t of tokens) {
    if (t.type === 'punct' && ['(', '[', '{'].includes(t.value)) depth += 1;
    else if (t.type === 'punct' && [')', ']', '}'].includes(t.value)) depth -= 1;
    if (depth === 0 && isPunct(t, ',')) {
      parts.push([]);
      continue;
    }
    parts[parts.length - 1].push(t);
  }
  return parts.filter((p) => p.length);
}

/**
 * Does the left side assign to a member (`this.sql`, `$obj->x`) or an element (`args[2]`), rather
 * than to a variable? Decided by the target itself, the last thing on the left, so a declaration with
 * a qualified type (`java.util.List<String> names`, `System.Text.StringBuilder sb`) is a variable.
 */
function targetsMemberOrIndex(tokens: readonly Token[], language: ScanLanguage): 'member' | 'index' | null {
  const last = tokens[tokens.length - 1];
  if (isPunct(last, ']')) {
    const open = matchingOpen(tokens, tokens.length - 1);
    return open >= 0 && open < tokens.length - 2 ? 'index' : null; // `x[] =` appends in PHP; `x[i] =` is an element
  }
  return last?.type === 'identifier' && isMember(tokens[tokens.length - 2], language) ? 'member' : null;
}

function lastIdentifier(tokens: readonly Token[]): string | null {
  for (let k = tokens.length - 1; k >= 0; k--) if (tokens[k].type === 'identifier') return tokens[k].value;
  return null;
}

/** The names on the left of an assignment, by the declaration rules of each language. */
function assignedNamesOf(left: readonly Token[], language: ScanLanguage): string[] {
  if (!left.length) return [];
  // `val x: kotlin.String =` and `var x pkg.Type =` end in a qualified type, not a member.
  const keywordDeclaration =
    (language === 'kotlin' && left.some((t) => isKeyword(t, 'val') || isKeyword(t, 'var'))) ||
    (language === 'go' && (isKeyword(left[0], 'var') || isKeyword(left[0], 'const')));
  const target = keywordDeclaration ? null : targetsMemberOrIndex(left, language);
  if (target === 'member') {
    // `psi.Arguments = x`, `options.Url = x`: a plain local object now carries the value. The
    // object's own state (`this.x`, `$this->x`, `self.x`) is not a local and is left alone.
    const [object, access, property] = left;
    const plainLocal = left.length === 3 && object.type === 'identifier' && object.value !== '$this' && isMember(access, language);
    return plainLocal && property.type === 'identifier' ? [object.value] : [];
  }
  // `args[2] = param`, `$rows[] = $x`: the collection now holds the value.
  if (target === 'index') return left[0].type === 'identifier' ? [left[0].value] : [];

  switch (language) {
    case 'kotlin': {
      const decl = left.findIndex((t) => isKeyword(t, 'val') || isKeyword(t, 'var'));
      if (decl < 0) return left.length === 1 && left[0].type === 'identifier' ? [left[0].value] : [lastIdentifier(left) ?? ''].filter(Boolean);
      const next = left[decl + 1];
      if (isPunct(next, '(')) {
        const close = matchingClose(left, decl + 1);
        return splitTopLevel(left.slice(decl + 2, close < 0 ? left.length : close))
          .map((part) => (part[0]?.type === 'identifier' ? part[0].value : ''))
          .filter((n) => n && n !== '_');
      }
      return next?.type === 'identifier' ? [next.value] : [];
    }
    case 'go': {
      if (isKeyword(left[0], 'var') || isKeyword(left[0], 'const')) {
        const names: string[] = [];
        for (let k = 1; k < left.length; k++) {
          if (left[k].type !== 'identifier') break;
          names.push(left[k].value);
          if (!isPunct(left[k + 1], ',')) break;
          k += 1;
        }
        return names.filter((n) => n !== '_');
      }
      return splitTopLevel(left)
        .map((part) => lastIdentifier(part) ?? '')
        .filter((n) => n && n !== '_');
    }
    case 'ruby':
      return splitTopLevel(left)
        .map((part) => (part.length === 1 || isPunct(part[0], '*') ? lastIdentifier(part) ?? '' : ''))
        .filter(Boolean);
    case 'php': {
      const destructure = (left[0].type === 'identifier' && left[0].value.toLowerCase() === 'list') || isPunct(left[0], '[');
      if (destructure) return left.filter((t) => t.type === 'identifier' && t.value.startsWith('$')).map((t) => t.value);
      const name = lastIdentifier(left);
      return name ? [name] : [];
    }
    default: {
      // Java and C#: `String sql`, `final var x`, `Map<String, String> m`, C# `var (a, b)`.
      const open = left.findIndex((t) => isPunct(t, '('));
      if (open >= 0 && language === 'csharp') {
        const close = matchingClose(left, open);
        return splitTopLevel(left.slice(open + 1, close < 0 ? left.length : close))
          .map((part) => lastIdentifier(part) ?? '')
          .filter((n) => n && n !== '_');
      }
      const name = lastIdentifier(left);
      return name ? [name] : [];
    }
  }
}

/**
 * The assignment a statement makes, if any: `String sql = "..." + id`, `$q .= $x`, `a, err := f()`,
 * `@user ||= find(params[:id])`. Comparisons (`==`, `!=`, `<=`, `===`) are not assignments.
 */
/** Keywords whose `(...)` can be followed by a single statement with no braces. */
const ONE_LINE_BRANCHES = new Set(['if', 'while', 'for', 'foreach', 'elseif', 'lock', 'using', 'fixed']);

export function parseAssignment(statement: Statement, language: ScanLanguage): Assignment | null {
  const { tokens, base } = statementTokens(statement, language);
  // `if (values != null) param = values[0];`: a one-line branch assigns to `param`. The condition in
  // front is not part of the target, and must not read as a type declaring a new variable.
  let from = isKeyword(tokens[0], 'else') ? 1 : 0;
  if (tokens[from]?.type === 'keyword' && ONE_LINE_BRANCHES.has(tokens[from].value) && isPunct(tokens[from + 1], '(')) {
    const close = matchingClose(tokens, from + 1);
    if (close > 0) from = close + 1;
  }
  let depth = 0;
  let op = -1;
  for (let k = from; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.type !== 'punct') continue;
    if (['(', '[', '{'].includes(t.value)) depth += 1;
    else if ([')', ']', '}'].includes(t.value)) depth = Math.max(0, depth - 1);
    if (depth !== 0 || t.value !== '=') continue;

    let run = k;
    while (isPunct(tokens[run + 1], '=') && tokens[run + 1].start === tokens[run].end) run += 1;
    const next = tokens[run + 1];
    if (run > k || (next && next.start === tokens[run].end && next.type === 'punct' && ['>', '~'].includes(next.value))) {
      k = run; // ==, ===, =>, =~
      continue;
    }
    const prev = tokens[k - 1];
    if (prev && prev.end === t.start && prev.type === 'punct' && ['!', '<', '>', '='].includes(prev.value)) continue; // !=, <=, >=
    op = k;
    break;
  }
  if (op < 0) return null;

  // Compound operators (+=, .=, ||=, ??=, :=) are assignments too: drop the operator from the left.
  let leftEnd = op;
  while (
    leftEnd > from &&
    tokens[leftEnd - 1].type === 'punct' &&
    tokens[leftEnd - 1].end === tokens[leftEnd].start &&
    ['+', '-', '*', '/', '%', '.', '|', '&', '?', ':', '^'].includes(tokens[leftEnd - 1].value)
  ) {
    leftEnd -= 1;
  }
  const left = tokens.slice(from, leftEnd);
  const names = assignedNamesOf(left, language);
  const rhs = statement.text
    .slice(tokens[op].end - base)
    .trim()
    .replace(/;$/, '')
    .trim();
  const operator = tokens
    .slice(leftEnd, op + 1)
    .map((t) => t.value)
    .join('');
  const declares = isDeclaration(left, operator, language);
  const type = declares ? declaredType(left, language) : undefined;
  return { names, rhs, declares, ...(type ? { type } : {}) };
}

/** `final Long total`, `java.lang.Long total`, `val total: Long`: the type's own name, or undefined. */
function declaredType(left: readonly Token[], language: ScanLanguage): string | undefined {
  const named = (t: Token | undefined) => (t && (t.type === 'identifier' || t.type === 'keyword') ? t.value : undefined);
  if (language === 'java' || language === 'csharp') return left.length >= 2 ? named(left[left.length - 2]) : undefined;
  if (language === 'kotlin') {
    const colon = left.findIndex((t) => isPunct(t, ':'));
    return colon >= 0 && colon === left.length - 2 ? named(left[colon + 1]) : undefined;
  }
  return undefined;
}

export interface Parameter {
  name: string;
  /** The whole parameter as written: annotations, type, name, default. */
  text: string;
}

/**
 * The parameters a function header declares: `@RequestParam String name`, `[FromQuery] string q`,
 * `name: String`, `$id`, Ruby `def show(id)` and `do |item|`.
 */
export function parametersOf(header: readonly Token[], language: ScanLanguage): Parameter[] {
  const tokens = isPunct(header[header.length - 1], '{') ? header.slice(0, -1) : header;
  let inner: Token[] = [];

  if (language === 'ruby') {
    const pipe = tokens.findIndex((t) => isPunct(t, '|'));
    if (pipe >= 0) {
      const close = tokens.findIndex((t, k) => k > pipe && isPunct(t, '|'));
      inner = tokens.slice(pipe + 1, close < 0 ? tokens.length : close);
    } else {
      const arrow = tokens.findIndex((t) => isPunct(t, '->'));
      if (arrow >= 0) {
        if (isPunct(tokens[arrow + 1], '(')) {
          const close = matchingClose(tokens, arrow + 1);
          inner = tokens.slice(arrow + 2, close < 0 ? tokens.length : close);
        } else {
          return [];
        }
      } else {
        const def = tokens.findIndex((t) => isKeyword(t, 'def'));
        if (def < 0) return [];
        const open = tokens.findIndex((t, k) => k > def && isPunct(t, '('));
        if (open >= 0) {
          const close = matchingClose(tokens, open);
          inner = tokens.slice(open + 1, close < 0 ? tokens.length : close);
        } else {
          // def name a, b
          let k = def + 2;
          if (isKeyword(tokens[def + 1], 'self')) k += 2;
          inner = tokens.slice(k);
        }
      }
    }
  } else if (language === 'go') {
    // func Name(params) results {, func (r *T) Name(params) results {, func(params) results {
    const func = tokens.findIndex((t) => isKeyword(t, 'func'));
    if (func < 0) return [];
    let open = func + 1;
    if (isPunct(tokens[open], '(')) {
      const receiverClose = matchingClose(tokens, open);
      if (receiverClose > 0 && tokens[receiverClose + 1]?.type === 'identifier' && isPunct(tokens[receiverClose + 2], '(')) open = receiverClose + 2;
    } else if (tokens[open]?.type === 'identifier' && isPunct(tokens[open + 1], '(')) {
      open += 1;
    } else {
      return [];
    }
    const close = matchingClose(tokens, open);
    if (close < 0) return [];
    inner = tokens.slice(open + 1, close);
  } else {
    // JS/TS expression-body arrows: `exports.run = (cmd) => exec(cmd)`. The tokenizer splits `=>`
    // into `=` `>`, and walking from the trailing `)` would take `exec(cmd)`'s args. Prefer the
    // list (or bare name) immediately before the first arrow.
    const arrowParams = familyOf(language) === 'script' ? jsArrowParamTokens(tokens) : null;
    if (arrowParams) {
      inner = arrowParams;
    } else {
      const close = parameterListClose(tokens);
      if (close < 0) return [];
      const open = matchingOpen(tokens, close);
      if (open < 0 || (tokens[open - 1]?.type === 'keyword' && CONTROL_KEYWORDS.has(tokens[open - 1].value))) return [];
      inner = tokens.slice(open + 1, close);
    }
  }

  // Rebuilt with the original spacing collapsed, so `@RequestParam` stays one word.
  const source = (part: readonly Token[]) =>
    part.map((t, k) => (k > 0 && part[k - 1].end !== t.start ? ' ' : '') + t.value).join('');
  const params: Parameter[] = [];
  for (const part of splitTopLevel(inner)) {
    // Drop a default value: `string q = null`, `$limit = 10`, `name: String = ""`.
    const eq = part.findIndex((t) => isPunct(t, '='));
    const declared = eq >= 0 ? part.slice(0, eq) : part;
    let name: string | null = null;
    if (language === 'kotlin' || familyOf(language) === 'script') {
      // `cmd: string` / `name: String = ""` — name is before the type annotation colon.
      const colon = declared.findIndex((t) => isPunct(t, ':'));
      const before = (colon >= 0 ? declared.slice(0, colon) : declared).filter((t) => t.type === 'identifier');
      name = before[before.length - 1]?.value ?? null;
    } else if (language === 'go') {
      name = declared.find((t) => t.type === 'identifier')?.value ?? null;
    } else if (language === 'php') {
      name = declared.find((t) => t.type === 'identifier' && t.value.startsWith('$'))?.value ?? null;
    } else {
      name = lastIdentifier(declared);
    }
    if (name) params.push({ name: name.replace(/^[*&]+/, ''), text: source(part) });
  }
  return params;
}

/** The variables an expression reads: not member names, not called functions, not hash keys. */
export function referencedNames(expression: string, language: ScanLanguage): string[] {
  const tokens = meaningfulTokens(tokenize(expression, language, { fragment: true }));
  const names = new Set<string>();
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.type === 'string') {
      for (const code of embeddedCode(t.value, language)) for (const name of referencedNames(code, language)) names.add(name);
      continue;
    }
    if (t.type !== 'identifier') continue;
    if (isMember(tokens[k - 1], language)) continue;
    const next = tokens[k + 1];
    if (isPunct(next, '(') && language !== 'php') continue; // a call, not a variable (PHP `$fn(x)` is a variable)
    if (isPunct(next, ':') && next!.start === t.end && language !== 'go') continue; // name: value
    names.add(t.value);
  }
  return [...names];
}

/** Calls that build a string out of their arguments. */
const FORMATTERS =
  /\b(?:String\.format|MessageFormat\.format|String\.join|String\.Format|string\.Format|String\.Concat|string\.Concat|string\.Join|String\.Join|fmt\.Sprintf|strings\.Join|strings\.Replace(?:All)?|sprintf|vsprintf|str_replace|implode|format)\s*\(|\.(?:formatted|concat)\s*\(/;

/**
 * Is the value built rather than passed? Concatenation, formatting and interpolation all make the
 * value part of the text, which is what turns a query into an injectable one.
 */
export function isBuilt(expression: string, language: ScanLanguage): boolean {
  if (FORMATTERS.test(expression)) return true;
  const tokens = meaningfulTokens(tokenize(expression, language, { fragment: true }));
  const operand = (t: Token | undefined) =>
    Boolean(t && (t.type === 'identifier' || t.type === 'string' || t.type === 'number' || isPunct(t, ')') || isPunct(t, ']')));
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.type === 'string' && embeddedCode(t.value, language).length) return true;
    if (t.type !== 'punct') continue;
    if (t.value === '+' && operand(tokens[k - 1]) && !isPunct(tokens[k + 1], '+')) return true;
    if (language === 'php' && t.value === '.' && operand(tokens[k - 1])) return true; // PHP joins strings with a dot
    if (language === 'ruby' && (t.value === '%' || t.value === '<') && tokens[k - 1]?.type === 'string') return true; // "..." % x, "..." << x
  }
  return false;
}

/**
 * The pieces a value is built from, or null when it is not built: the operands of a top-level
 * concatenation and the code inside each interpolation. `"cp #{path} bak#{Time.now.to_i}"` is
 * `path` and `Time.now.to_i`, so a conversion on one piece says nothing about the other.
 */
export function builtParts(expression: string, language: ScanLanguage): string[] | null {
  const tokens = expressionTokens(expression, language);
  const parts: string[] = [];
  let built = false;
  let depth = 0;
  let start = 0;
  const flush = (end: number) => {
    const piece = tokens.slice(start, end);
    if (!piece.length) return;
    const code = piece.length === 1 && piece[0].type === 'string' ? embeddedCode(piece[0].value, language) : [];
    if (code.length) {
      built = true;
      parts.push(...code);
    } else {
      parts.push(expression.slice(piece[0].start, piece[piece.length - 1].end));
    }
  };
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.type !== 'punct') continue;
    if (['(', '[', '{'].includes(t.value)) depth += 1;
    else if ([')', ']', '}'].includes(t.value)) depth -= 1;
    else if (depth === 0 && (t.value === '+' || (language === 'php' && t.value === '.'))) {
      built = true;
      flush(k);
      start = k + 1;
    }
  }
  flush(tokens.length);
  return built ? parts : null;
}

/** Methods that put a value into the object they are called on: a builder, a list, a map. */
const MUTATORS = new Set([
  'append', 'Append', 'AppendLine', 'AppendFormat', 'add', 'Add', 'addAll', 'AddRange', 'put', 'putAll', 'insert',
  'Insert', 'push', 'concat', 'WriteString', 'Write', 'prepend',
  // Loading a document from a stream: `doc.Load(Request.Body)` fills `doc` with the request.
  'Load', 'LoadXml',
  // PHP DOMDocument: loadXML/loadHTML of request XML → later ->textContent is still attacker-controlled.
  'loadXML', 'loadHtml', 'loadHTML', 'loadHTMLFile',
]);
/** The mutators that build a string, as opposed to filling a collection. */
const STRING_BUILDERS = new Set(['append', 'Append', 'AppendLine', 'AppendFormat', 'insert', 'Insert', 'concat', 'WriteString', 'prepend']);

/**
 * `sb.append(x)`, `cmd.add(x)`, `$parts[] = $x`, `sql << x`: a statement that stores a value in a
 * variable without assigning to it. Returns the variable and the text of what went in.
 */
export function mutation(statement: Statement, language: ScanLanguage): { name: string; value: string; builds: boolean } | null {
  const { tokens, base } = statementTokens(statement, language);
  const receiver = tokens[0];
  if (receiver?.type !== 'identifier') return null;
  if (language === 'ruby' && isPunct(tokens[1], '<') && isPunct(tokens[2], '<') && tokens[2].start === tokens[1].end) {
    return { name: receiver.value, value: statement.text.slice(tokens[2].end - base), builds: true };
  }
  // Follow a chain of them: sb.append("...").append(param).append("'").
  const pieces: string[] = [];
  let builds = false;
  let k = 1;
  while (isMember(tokens[k], language) && tokens[k + 1]?.type === 'identifier' && MUTATORS.has(tokens[k + 1].value) && isPunct(tokens[k + 2], '(')) {
    const close = matchingClose(tokens, k + 2);
    const end = close < 0 ? statement.end : tokens[close].start;
    pieces.push(statement.text.slice(tokens[k + 2].end - base, end - base));
    if (STRING_BUILDERS.has(tokens[k + 1].value)) builds = true;
    if (close < 0) break;
    k = close + 1;
  }
  return pieces.length ? { name: receiver.value, value: pieces.join(', '), builds } : null;
}

// ---------------------------------------------------------------------------------------------
// Calls
// ---------------------------------------------------------------------------------------------

/**
 * The call that starts at `offset` and its arguments, read from tokens. A Ruby call without
 * brackets (`system "ls #{dir}"`) takes the rest of its statement as its arguments.
 */
export function callAt(source: string, offset: number, language: ScanLanguage, statementEnd: number): { callText: string; args: string[] } | null {
  const readFrom = (end: number) => meaningfulTokens(tokenize(source.slice(offset, end), language, { fragment: true }));
  let tokens = readFrom(Math.min(source.length, offset + 64 * 1024));

  // Skip the callee: `new`, names, member access, generic arguments.
  let k = 0;
  while (k < tokens.length) {
    const t = tokens[k];
    // Two names in a row: `send_file Rails.root...` is a call whose arguments have begun.
    if (t.type === 'identifier' && tokens[k - 1]?.type === 'identifier') break;
    if (t.type === 'identifier' || isKeyword(t, 'new') || isMember(t, language) || (t.type === 'keyword' && CSHARP_TYPE_WORDS.has(t.value))) {
      k += 1;
      continue;
    }
    if (isPunct(t, '<') && language !== 'ruby' && language !== 'php') {
      let n = k + 1;
      while (n < tokens.length && !isPunct(tokens[n], '>') && !isPunct(tokens[n], '(') && !isPunct(tokens[n], ';')) n += 1;
      if (isPunct(tokens[n], '>')) {
        k = n + 1;
        continue;
      }
    }
    break;
  }

  if (!isPunct(tokens[k], '(')) {
    if (language !== 'ruby' || k === 0) return null;
    // A call without brackets: the arguments run to the end of the statement.
    const rest = tokens.filter((t) => t.start + offset < statementEnd).slice(k);
    const args = splitTopLevel(rest.filter((t) => !isKeyword(t, 'do'))).map((part) =>
      source.slice(offset + part[0].start, offset + part[part.length - 1].end)
    );
    return { callText: source.slice(offset, statementEnd), args };
  }

  let close = matchingClose(tokens, k);
  if (close < 0 && offset + 64 * 1024 < source.length) {
    tokens = readFrom(source.length);
    close = matchingClose(tokens, k);
  }
  const inner = tokens.slice(k + 1, close < 0 ? tokens.length : close);
  const args = splitTopLevel(inner).map((part) => source.slice(offset + part[0].start, offset + part[part.length - 1].end));
  const end = close < 0 ? source.length : offset + tokens[close].end;
  return { callText: source.slice(offset, end), args };
}

/**
 * A loop that hands out the items of a collection: `for (Cookie c : cookies)`, `for (x in list)`,
 * `foreach (var h in headers)`, `foreach ($rows as $k => $row)`, `for _, v := range values`,
 * `params.each do |key, value|`. The loop variables hold whatever the collection held.
 */
export function loopBinding(header: readonly Token[], language: ScanLanguage): { names: string[]; iterable: string } | null {
  const tokens = isPunct(header[header.length - 1], '{') ? header.slice(0, -1) : header;
  const text = (part: readonly Token[]) =>
    part.map((t, k) => (k > 0 && part[k - 1].end !== t.start ? ' ' : '') + t.value).join('');
  const identifiers = (part: readonly Token[]) =>
    part.filter((t) => t.type === 'identifier' && t.value !== '_').map((t) => t.value);

  if (language === 'ruby') {
    const doAt = tokens.findIndex((t) => isKeyword(t, 'do'));
    if (doAt < 0) return null;
    const pipe = tokens.findIndex((t, k) => k > doAt && isPunct(t, '|'));
    const each = tokens.findIndex((t, k) => k < doAt && t.type === 'identifier' && /^(?:each\w*|map|flat_map|select|reject|filter_map|collect|find|detect|each_with_object|inject|reduce)$/.test(t.value));
    if (pipe < 0 || each < 1 || !isMember(tokens[each - 1], language)) return null;
    const close = tokens.findIndex((t, k) => k > pipe && isPunct(t, '|'));
    return { names: identifiers(tokens.slice(pipe + 1, close < 0 ? tokens.length : close)), iterable: text(tokens.slice(0, each - 1)) };
  }

  const head = tokens[0];
  if (language === 'go') {
    if (!isKeyword(head, 'for')) return null;
    const range = tokens.findIndex((t) => isKeyword(t, 'range'));
    if (range < 0) return null;
    const assign = tokens.findIndex((t, k) => k < range && isPunct(t, '='));
    return { names: identifiers(tokens.slice(1, assign < 0 ? range : assign)), iterable: text(tokens.slice(range + 1)) };
  }

  const loopKeyword = language === 'csharp' || language === 'php' ? 'foreach' : 'for';
  if (!isKeyword(head, loopKeyword) || !isPunct(tokens[1], '(')) return null;
  const close = matchingClose(tokens, 1);
  const inner = tokens.slice(2, close < 0 ? tokens.length : close);
  let depth = 0;
  for (let k = 0; k < inner.length; k++) {
    const t = inner[k];
    if (t.type === 'punct' && ['(', '[', '<'].includes(t.value)) depth += 1;
    else if (t.type === 'punct' && [')', ']', '>'].includes(t.value)) depth = Math.max(0, depth - 1);
    if (depth !== 0) continue;
    if (language === 'java' && isPunct(t, ':')) {
      const name = lastIdentifier(inner.slice(0, k));
      return name ? { names: [name], iterable: text(inner.slice(k + 1)) } : null;
    }
    if ((language === 'kotlin' || language === 'csharp') && isKeyword(t, 'in')) {
      const left = inner.slice(0, k);
      const names = isPunct(left[0], '(') || isPunct(left[1], '(') ? identifiers(left) : [lastIdentifier(left) ?? ''].filter(Boolean);
      return { names, iterable: text(inner.slice(k + 1)) };
    }
    if (language === 'php' && isKeyword(t, 'as')) {
      return { names: identifiers(inner.slice(k + 1)), iterable: text(inner.slice(0, k)) };
    }
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// Constants: enough evaluation to see that a branch can never run
// ---------------------------------------------------------------------------------------------

export type ConstValue = number | string | boolean;

/**
 * Evaluate a constant expression: numbers, characters and strings, names already known to hold a
 * constant, arithmetic, comparisons, `!`, `&&`, `||`, and `charAt` on a constant string. Returns
 * undefined as soon as anything is not constant: a branch is only ever pruned on proof.
 */
export function evaluateConstant(tokens: readonly Token[], constants: ReadonlyMap<string, ConstValue>): ConstValue | undefined {
  let k = 0;
  let failed = false;
  const peek = (offset = 0): Token | undefined => tokens[k + offset];
  const adjacent = (a: string, b: string) => isPunct(peek(), a) && isPunct(peek(1), b) && peek(1)!.start === peek()!.end;
  const fail = (): undefined => {
    failed = true;
    return undefined;
  };

  const primary = (): ConstValue | undefined => {
    const t = peek();
    if (!t) return fail();
    if (isPunct(t, '(')) {
      k += 1;
      const value = or();
      if (!isPunct(peek(), ')')) return fail();
      k += 1;
      return value;
    }
    let value: ConstValue | undefined;
    if (t.type === 'number') {
      const n = Number(t.value.replace(/[lLfFdDmM]+$/, '').replace(/_/g, ''));
      if (Number.isNaN(n)) return fail();
      value = n;
      k += 1;
    } else if (t.type === 'string') {
      const m = /^(["'])([\s\S]*)\1$/.exec(t.value);
      if (!m || /\\|\$\{|#\{|\{\$|\$[A-Za-z_]/.test(m[2])) return fail();
      value = m[2];
      k += 1;
    } else if (t.type === 'identifier' || t.type === 'keyword') {
      if (t.value === 'true' || t.value === 'false') value = t.value === 'true';
      else if (constants.has(t.value)) value = constants.get(t.value);
      else return fail();
      k += 1;
    } else {
      return fail();
    }
    // "ABC".charAt(1), guess.charAt(2)
    if (isPunct(peek(), '.') && peek(1)?.value === 'charAt' && isPunct(peek(2), '(') && peek(3)?.type === 'number' && isPunct(peek(4), ')')) {
      if (typeof value !== 'string') return fail();
      value = value.charAt(Number(peek(3)!.value));
      k += 5;
    }
    return value;
  };
  const unary = (): ConstValue | undefined => {
    if (isPunct(peek(), '!') && !isPunct(peek(1), '=')) {
      k += 1;
      const v = unary();
      return v === undefined ? fail() : !v;
    }
    if (isPunct(peek(), '-')) {
      k += 1;
      const v = unary();
      return typeof v === 'number' ? -v : fail();
    }
    return primary();
  };
  const mul = (): ConstValue | undefined => {
    let left = unary();
    while (!failed && (isPunct(peek(), '*') || isPunct(peek(), '/') || isPunct(peek(), '%'))) {
      const op = peek()!.value;
      k += 1;
      const right = unary();
      if (typeof left !== 'number' || typeof right !== 'number') return fail();
      if (op !== '*' && right === 0) return fail();
      left = op === '*' ? left * right : op === '/' ? Math.trunc(left / right) : left % right;
    }
    return left;
  };
  const add = (): ConstValue | undefined => {
    let left = mul();
    while (!failed && (isPunct(peek(), '+') || isPunct(peek(), '-')) && !isPunct(peek(1), '=')) {
      const op = peek()!.value;
      k += 1;
      const right = mul();
      if (left === undefined || right === undefined) return fail();
      if (op === '+') left = typeof left === 'number' && typeof right === 'number' ? left + right : `${left}${right}`;
      else if (typeof left === 'number' && typeof right === 'number') left = left - right;
      else return fail();
    }
    return left;
  };
  const compare = (): ConstValue | undefined => {
    const left = add();
    let op: string | null = null;
    if (adjacent('=', '=') || adjacent('!', '=') || adjacent('<', '=') || adjacent('>', '=')) {
      op = peek()!.value + peek(1)!.value;
      k += 2;
      if ((op === '==' || op === '!=') && isPunct(peek(), '=')) k += 1; // === and !==
    } else if (isPunct(peek(), '<') || isPunct(peek(), '>')) {
      op = peek()!.value;
      k += 1;
    }
    if (!op) return left;
    const right = add();
    if (left === undefined || right === undefined) return fail();
    switch (op) {
      case '==':
        return left === right;
      case '!=':
        return left !== right;
      case '<':
        return left < right;
      case '>':
        return left > right;
      case '<=':
        return left <= right;
      default:
        return left >= right;
    }
  };
  const and = (): ConstValue | undefined => {
    let left = compare();
    while (!failed && adjacent('&', '&')) {
      k += 2;
      const right = compare();
      if (left === undefined || right === undefined) return fail();
      left = Boolean(left) && Boolean(right);
    }
    return left;
  };
  const or = (): ConstValue | undefined => {
    let left = and();
    while (!failed && adjacent('|', '|')) {
      k += 2;
      const right = and();
      if (left === undefined || right === undefined) return fail();
      left = Boolean(left) || Boolean(right);
    }
    return left;
  };

  const value = or();
  return failed || k !== tokens.length ? undefined : value;
}

/** Split a top-level `cond ? a : b` into its parts, or null. `?.` and `::` are not part of it. */
export function splitTernary(tokens: readonly Token[]): { condition: Token[]; whenTrue: Token[]; whenFalse: Token[] } | null {
  let depth = 0;
  let question = -1;
  let nested = 0;
  for (let k = 0; k < tokens.length; k++) {
    const t = tokens[k];
    if (t.type !== 'punct') continue;
    if (['(', '[', '{'].includes(t.value)) depth += 1;
    else if ([')', ']', '}'].includes(t.value)) depth -= 1;
    else if (depth === 0 && t.value === '?') {
      if (question < 0) question = k;
      else nested += 1;
    } else if (depth === 0 && t.value === ':' && question >= 0) {
      if (nested > 0) {
        nested -= 1;
        continue;
      }
      return { condition: tokens.slice(0, question), whenTrue: tokens.slice(question + 1, k), whenFalse: tokens.slice(k + 1) };
    }
  }
  return null;
}

/** Tokens of an expression, for the evaluator. */
export function expressionTokens(text: string, language: ScanLanguage): Token[] {
  return meaningfulTokens(tokenize(text, language, { fragment: true }));
}

/** The condition of `if (...)`, `else if (...)` or `switch (...)` at the start of a statement, and what follows it. */
export function leadingCondition(tokens: readonly Token[]): { keyword: 'if' | 'else if' | 'switch'; condition: Token[]; rest: Token[] } | null {
  let k = 0;
  if (isKeyword(tokens[0], 'else') && isKeyword(tokens[1], 'if')) k = 1;
  const head = tokens[k];
  if (!head || head.type !== 'keyword' || !['if', 'switch'].includes(head.value) || !isPunct(tokens[k + 1], '(')) return null;
  const close = matchingClose(tokens, k + 1);
  if (close < 0) return null;
  const keyword = k === 1 ? 'else if' : (head.value as 'if' | 'switch');
  return { keyword, condition: tokens.slice(k + 2, close), rest: tokens.slice(close + 1) };
}

/**
 * A call on a named variable that is the whole statement or expression: `list.add(x);`,
 * `map.put("k", v);`, `(String) map.get("k")`, `return list.get(0)`. A leading cast or `return` is allowed.
 */
export function receiverCall(text: string, language: ScanLanguage): { name: string; method: string; args: string[] } | null {
  const tokens = expressionTokens(text, language).filter((t, k, all) => !(isPunct(t, ';') && k === all.length - 1));
  let k = 0;
  if (isKeyword(tokens[0], 'return')) k = 1;
  if (isPunct(tokens[k], '(')) {
    const close = matchingClose(tokens, k);
    const cast = tokens.slice(k + 1, close);
    if (close > k && close + 1 < tokens.length && cast.length && cast.every((t) => t.type === 'identifier' || t.type === 'keyword' || ['.', '<', '>', '[', ']', ','].includes(t.value))) {
      k = close + 1;
    }
  }
  const receiver = tokens[k];
  if (receiver?.type !== 'identifier' || !isMember(tokens[k + 1], language) || tokens[k + 2]?.type !== 'identifier' || !isPunct(tokens[k + 3], '(')) return null;
  const close = matchingClose(tokens, k + 3);
  if (close !== tokens.length - 1) return null;
  const args = splitTopLevel(tokens.slice(k + 4, close)).map((part) => text.slice(part[0].start, part[part.length - 1].end));
  return { name: receiver.value, method: tokens[k + 2].value, args };
}

/**
 * The last call of an expression that is only a call: `doSomething(request, param)`,
 * `new Test().doSomething(...)`, `this.helper(x)`, possibly behind a cast. Returns its name and arguments.
 */
export function namedCall(text: string, language: ScanLanguage): { method: string; qualifier: string | null; args: string[] } | null {
  const tokens = expressionTokens(text, language);
  let k = 0;
  if (isPunct(tokens[0], '(')) {
    const close = matchingClose(tokens, 0);
    const cast = tokens.slice(1, close);
    if (close > 0 && close + 1 < tokens.length && cast.length && cast.every((t) => t.type === 'identifier' || t.type === 'keyword' || isPunct(t, '.'))) k = close + 1;
  }
  let method = -1;
  for (let n = k; n < tokens.length; n++) {
    const t = tokens[n];
    if (t.type === 'identifier' && isPunct(tokens[n + 1], '(')) {
      const close = matchingClose(tokens, n + 1);
      if (close < 0) return null;
      if (close === tokens.length - 1) {
        method = n;
        break;
      }
      n = close;
      continue;
    }
    if (isKeyword(t, 'new') || isKeyword(t, 'this') || t.type === 'identifier' || isMember(t, language)) continue;
    return null;
  }
  if (method < 0) return null;
  const args = splitTopLevel(tokens.slice(method + 2, tokens.length - 1)).map((part) => text.slice(part[0].start, part[part.length - 1].end));
  return { method: tokens[method].value, qualifier: receiverOf(tokens, method, language), args };
}

/** The receiver of a call on the result of another expression: `sb.append(x).toString()`. */
export const EXPRESSION_RECEIVER = '<expression>';

/**
 * What a call was made on: a package, a class or a variable (`vulnerable.GetProducts`, `Benefits.save`),
 * `EXPRESSION_RECEIVER` when it is the result of something else, or null for a bare call.
 */
export function receiverOf(tokens: readonly Token[], method: number, language: ScanLanguage): string | null {
  if (!isMember(tokens[method - 1], language)) return null;
  const before = tokens[method - 2];
  if (before && (before.type === 'identifier' || before.type === 'keyword')) return before.value;
  return EXPRESSION_RECEIVER;
}
