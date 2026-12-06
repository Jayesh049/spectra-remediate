/**
 * Tokenisers for the languages added in Phase 1b: Java, Kotlin, C#, Go, PHP and Ruby.
 *
 * Same contract as the JavaScript and Python tokeniser in tokenize.ts: one pass over the text,
 * strings kept whole with their quotes, comments kept with their markers, every token carrying its
 * offsets. What differs is string syntax, which is where a simple tokeniser goes wrong: a C# verbatim
 * string ending in a backslash, a Kotlin template with quotes inside it, a PHP heredoc, a Ruby %w[]
 * list or regular expression. Getting a string wrong shifts every token after it, so each form the
 * language allows is read here, including the expressions embedded in interpolated strings.
 */
import type { ScanLanguage, Token, TokenType } from './tokenize';

export type Phase1bLanguage = Exclude<ScanLanguage, 'js' | 'jsx' | 'ts' | 'tsx' | 'python'>;

/** Tokens that reach into an object: after one of these, a word is a member name, never a keyword. */
export const MEMBER_ACCESS = new Set(['.', '->', '?->', '::', '?.', '&.']);

/** PHP joins strings with a dot, so only its arrows and `::` reach into an object. */
const PHP_MEMBER_ACCESS = new Set(['->', '?->', '::']);

export function isMemberAccess(value: string, language: ScanLanguage): boolean {
  return language === 'php' ? PHP_MEMBER_ACCESS.has(value) : MEMBER_ACCESS.has(value);
}

const KEYWORDS: Record<Phase1bLanguage, ReadonlySet<string>> = {
  java: new Set([
    'abstract', 'assert', 'boolean', 'break', 'byte', 'case', 'catch', 'char', 'class', 'continue', 'default', 'do',
    'double', 'else', 'enum', 'extends', 'final', 'finally', 'float', 'for', 'if', 'implements', 'import',
    'instanceof', 'int', 'interface', 'long', 'native', 'new', 'package', 'private', 'protected', 'public', 'return',
    'short', 'static', 'strictfp', 'super', 'switch', 'synchronized', 'this', 'throw', 'throws', 'transient', 'try',
    'void', 'volatile', 'while', 'var', 'record', 'yield', 'sealed', 'permits',
  ]),
  kotlin: new Set([
    'as', 'break', 'catch', 'class', 'continue', 'do', 'else', 'finally', 'for', 'fun', 'if', 'import', 'in',
    'interface', 'is', 'object', 'package', 'return', 'super', 'this', 'throw', 'try', 'typealias', 'typeof', 'val',
    'var', 'when', 'while',
  ]),
  csharp: new Set([
    'abstract', 'as', 'async', 'await', 'base', 'bool', 'break', 'byte', 'case', 'catch', 'char', 'checked', 'class',
    'const', 'continue', 'decimal', 'default', 'delegate', 'do', 'double', 'dynamic', 'else', 'enum', 'event',
    'explicit', 'extern', 'finally', 'fixed', 'float', 'for', 'foreach', 'get', 'goto', 'if', 'implicit', 'in', 'init',
    'int', 'interface', 'internal', 'is', 'lock', 'long', 'namespace', 'new', 'object', 'operator', 'out', 'override',
    'params', 'private', 'protected', 'public', 'readonly', 'record', 'ref', 'return', 'sbyte', 'sealed', 'set',
    'short', 'sizeof', 'stackalloc', 'static', 'string', 'struct', 'switch', 'this', 'throw', 'try', 'typeof', 'uint',
    'ulong', 'unchecked', 'unsafe', 'ushort', 'using', 'var', 'virtual', 'void', 'volatile', 'where', 'while', 'with',
    'yield',
  ]),
  go: new Set([
    'break', 'case', 'chan', 'const', 'continue', 'default', 'defer', 'else', 'fallthrough', 'for', 'func', 'go',
    'goto', 'if', 'import', 'interface', 'map', 'package', 'range', 'return', 'select', 'struct', 'switch', 'type',
    'var',
  ]),
  // PHP keywords are case-insensitive, so they are compared in lower case. Function-like constructs
  // (isset, empty, eval, exit, die, array, list, unset) stay identifiers: they read as calls.
  php: new Set([
    'abstract', 'and', 'as', 'break', 'callable', 'case', 'catch', 'class', 'clone', 'const', 'continue', 'declare',
    'default', 'do', 'echo', 'else', 'elseif', 'enddeclare', 'endfor', 'endforeach', 'endif', 'endswitch', 'endwhile',
    'enum', 'extends', 'final', 'finally', 'fn', 'for', 'foreach', 'function', 'global', 'goto', 'if', 'implements',
    'include', 'include_once', 'instanceof', 'insteadof', 'interface', 'match', 'namespace', 'new', 'or', 'print',
    'private', 'protected', 'public', 'readonly', 'require', 'require_once', 'return', 'static', 'switch', 'throw',
    'trait', 'try', 'use', 'var', 'while', 'xor', 'yield',
  ]),
  ruby: new Set([
    'alias', 'and', 'begin', 'BEGIN', 'break', 'case', 'class', 'def', 'defined?', 'do', 'else', 'elsif', 'end', 'END',
    'ensure', 'for', 'if', 'in', 'module', 'next', 'not', 'or', 'redo', 'rescue', 'retry', 'return', 'self', 'super',
    'then', 'undef', 'unless', 'until', 'when', 'while', 'yield',
  ]),
};

/** Words that are literal values in each language: a fingerprint treats them like any literal. */
export const LITERAL_WORDS: Record<Phase1bLanguage, ReadonlySet<string>> = {
  java: new Set(['true', 'false', 'null']),
  kotlin: new Set(['true', 'false', 'null']),
  csharp: new Set(['true', 'false', 'null']),
  go: new Set(['true', 'false', 'nil']),
  php: new Set(['true', 'false', 'null', 'TRUE', 'FALSE', 'NULL', 'True', 'False', 'Null']),
  ruby: new Set(['true', 'false', 'nil']),
};

/** Multi-character operators kept as one token, longest first. */
const MULTI_PUNCT: Record<Phase1bLanguage, readonly string[]> = {
  java: ['->', '::'],
  kotlin: ['?.', '->', '::'],
  csharp: ['?.', '=>', '::', '->'],
  go: [],
  php: ['?->', '->', '::', '=>'],
  ruby: ['&.', '::', '=>', '->'],
};

const IDENT_START = /[A-Za-z_¡-￿]/;
const IDENT_PART = /[A-Za-z0-9_¡-￿]/;

export function isPhase1bLanguage(language: ScanLanguage): language is Phase1bLanguage {
  return language in KEYWORDS;
}

function isOperand(token: Token | null): boolean {
  if (!token) return false;
  if (token.type === 'identifier' || token.type === 'number' || token.type === 'string') return true;
  if (token.type === 'punct') return token.value === ')' || token.value === ']' || token.value === '}';
  return token.type === 'keyword' && (token.value === 'self' || token.value === 'end');
}

function atLineStart(source: string, i: number): boolean {
  for (let k = i - 1; k >= 0; k--) {
    const c = source[k];
    if (c === '\n') return true;
    if (c !== ' ' && c !== '\t' && c !== '\r') return false;
  }
  return true;
}

/** A plain quoted string: `quote` at `i`, optional backslash escapes, optionally spanning lines. */
function endOfPlainString(source: string, i: number, quote: string, escapes: boolean, multiline: boolean): number {
  let j = i + 1;
  while (j < source.length) {
    const c = source[j];
    if (escapes && c === '\\') {
      j += 2;
      continue;
    }
    if (c === quote) return j + 1;
    if (c === '\n' && !multiline) return j; // unterminated: the line end is as far as it can go
    j += 1;
  }
  return source.length;
}

/**
 * An expression embedded in a string, from its opening brace at `j` to just past the matching close.
 * Strings inside it are read with the language's own rules, so `"${f("x")}"` is one string.
 */
function endOfEmbedded(source: string, j: number, language: Phase1bLanguage, nesting: number): number {
  let depth = 0;
  let k = j;
  while (k < source.length) {
    const c = source[k];
    if (c === '{') depth += 1;
    else if (c === '}') {
      depth -= 1;
      if (depth === 0) return k + 1;
    } else if ((c === '"' || c === "'") && nesting < 16) {
      k = endOfStringAt(source, k, language, nesting + 1);
      continue;
    }
    k += 1;
  }
  return source.length;
}

/** Any string that starts with a quote at `k`, by the language's rules. Used inside embedded code. */
function endOfStringAt(source: string, k: number, language: Phase1bLanguage, nesting: number): number {
  const c = source[k];
  switch (language) {
    case 'kotlin':
      return c === '"' ? endOfKotlinString(source, k, nesting) : endOfPlainString(source, k, c, true, false);
    case 'csharp':
      return c === '"' ? endOfCSharpString(source, k, nesting) : endOfPlainString(source, k, c, true, false);
    case 'php':
      return c === '"' ? endOfInterpolated(source, k, '"', 'php', nesting) : endOfPlainString(source, k, c, true, true);
    case 'ruby':
      return c === '"' ? endOfInterpolated(source, k, '"', 'ruby', nesting) : endOfPlainString(source, k, c, true, true);
    default:
      return endOfPlainString(source, k, c, true, false);
  }
}

/** Kotlin: "..." and """...""", both with ${...} templates. */
function endOfKotlinString(source: string, i: number, nesting = 0): number {
  if (source.startsWith('"""', i)) {
    let j = i + 3;
    while (j < source.length) {
      if (source.startsWith('"""', j)) {
        let k = j;
        while (source[k] === '"') k += 1; // a raw string may end in extra quotes: """a""""
        return k;
      }
      if (source[j] === '$' && source[j + 1] === '{') {
        j = endOfEmbedded(source, j + 1, 'kotlin', nesting);
        continue;
      }
      j += 1;
    }
    return source.length;
  }
  let j = i + 1;
  while (j < source.length) {
    const c = source[j];
    if (c === '\\') {
      j += 2;
      continue;
    }
    if (c === '"') return j + 1;
    if (c === '\n') return j;
    if (c === '$' && source[j + 1] === '{') {
      j = endOfEmbedded(source, j + 1, 'kotlin', nesting);
      continue;
    }
    j += 1;
  }
  return source.length;
}

/**
 * C#: "...", @"..." (verbatim: "" is a quote, a backslash is just a backslash, lines may break),
 * $"..." with {expressions}, the combinations $@ and @$, and raw """...""" literals.
 */
function endOfCSharpString(source: string, i: number, nesting = 0): number {
  let j = i;
  let dollars = 0;
  let verbatim = false;
  while (source[j] === '$' || source[j] === '@') {
    if (source[j] === '$') dollars += 1;
    else verbatim = true;
    j += 1;
  }
  let quotes = 0;
  while (source[j + quotes] === '"') quotes += 1;

  if (!verbatim && quotes >= 3) {
    const fence = '"'.repeat(quotes);
    let k = j + quotes;
    while (k < source.length) {
      if (source.startsWith(fence, k)) return k + quotes;
      if (dollars && source.startsWith('{'.repeat(dollars), k)) {
        k = endOfEmbedded(source, k + dollars - 1, 'csharp', nesting);
        continue;
      }
      k += 1;
    }
    return source.length;
  }
  if (!verbatim && quotes === 2) return j + 2; // ""

  let k = j + 1;
  while (k < source.length) {
    const c = source[k];
    if (verbatim) {
      if (c === '"') {
        if (source[k + 1] === '"') {
          k += 2;
          continue;
        }
        return k + 1;
      }
    } else {
      if (c === '\\') {
        k += 2;
        continue;
      }
      if (c === '"') return k + 1;
      if (c === '\n') return k;
    }
    if (dollars && c === '{') {
      if (source[k + 1] === '{') {
        k += 2;
        continue;
      }
      k = endOfEmbedded(source, k, 'csharp', nesting);
      continue;
    }
    k += 1;
  }
  return source.length;
}

/** PHP "..." and `...`, Ruby "..." and `...`: escapes, line breaks, and embedded expressions. */
function endOfInterpolated(source: string, i: number, quote: string, language: 'php' | 'ruby', nesting = 0): number {
  let j = i + 1;
  while (j < source.length) {
    const c = source[j];
    if (c === '\\') {
      j += 2;
      continue;
    }
    if (c === quote) return j + 1;
    if (language === 'ruby' && c === '#' && source[j + 1] === '{') {
      j = endOfEmbedded(source, j + 1, 'ruby', nesting);
      continue;
    }
    if (language === 'php' && ((c === '{' && source[j + 1] === '$') || (c === '$' && source[j + 1] === '{'))) {
      j = endOfEmbedded(source, c === '{' ? j : j + 1, 'php', nesting);
      continue;
    }
    j += 1;
  }
  return source.length;
}

/** PHP heredoc and nowdoc: <<<ID ... ID, the closing identifier possibly indented. */
function endOfPhpHeredoc(source: string, i: number): number {
  const opener = /^<<<[ \t]*(["']?)([A-Za-z_]\w*)\1[ \t]*\r?\n/.exec(source.slice(i, i + 200));
  if (!opener) return i;
  const id = opener[2];
  let lineStart = i + opener[0].length;
  while (lineStart < source.length) {
    const lineEnd = source.indexOf('\n', lineStart);
    const line = source.slice(lineStart, lineEnd < 0 ? source.length : lineEnd);
    const trimmed = line.replace(/^[ \t]+/, '');
    if (trimmed.startsWith(id) && !/\w/.test(trimmed[id.length] ?? '')) {
      return lineStart + (line.length - trimmed.length) + id.length;
    }
    if (lineEnd < 0) break;
    lineStart = lineEnd + 1;
  }
  return source.length;
}

const RUBY_PAIRS: Record<string, string> = { '(': ')', '[': ']', '{': '}', '<': '>' };

/** Ruby %w[...], %i(...), %q{...}, %Q<...>, %(...), %x(...), %r{...}: any delimiter, brackets nest. */
function endOfRubyPercent(source: string, i: number): number {
  const m = /^%([qQwWiIxrs]?)([^\w\s])/.exec(source.slice(i, i + 3));
  if (!m) return i;
  const open = m[2];
  const close = RUBY_PAIRS[open] ?? open;
  let depth = 1;
  let j = i + m[0].length;
  while (j < source.length) {
    const c = source[j];
    if (c === '\\') {
      j += 2;
      continue;
    }
    if (c === close && open !== close) {
      depth -= 1;
      if (depth === 0) break;
    } else if (c === open && open !== close) depth += 1;
    else if (c === close) break;
    j += 1;
  }
  j += 1;
  if (m[1] === 'r') while (/[a-z]/.test(source[j] ?? '')) j += 1; // regex flags
  return Math.min(j, source.length);
}

/** Ruby /regex/flags on one line; returns `i` when the slash turns out to be division. */
function endOfRubyRegex(source: string, i: number): number {
  let j = i + 1;
  let inClass = false;
  while (j < source.length) {
    const c = source[j];
    if (c === '\n') return i;
    if (c === '\\') {
      j += 2;
      continue;
    }
    if (c === '[') inClass = true;
    else if (c === ']') inClass = false;
    else if (c === '/' && !inClass) {
      j += 1;
      while (/[a-z]/.test(source[j] ?? '')) j += 1;
      return j;
    }
    j += 1;
  }
  return i;
}

interface PendingHeredoc {
  id: string;
}

/** Ruby heredoc bodies start at the end of the line that introduced them and run to each terminator. */
function endOfRubyHeredocs(source: string, newline: number, pending: readonly PendingHeredoc[]): number {
  let lineStart = newline + 1;
  let end = newline + 1;
  for (const heredoc of pending) {
    while (lineStart <= source.length) {
      const lineEnd = source.indexOf('\n', lineStart);
      const stop = lineEnd < 0 ? source.length : lineEnd;
      const line = source.slice(lineStart, stop).replace(/\r$/, '');
      if (line.trim() === heredoc.id) {
        end = stop - (source[stop - 1] === '\r' ? 1 : 0);
        lineStart = stop + 1;
        break;
      }
      if (lineEnd < 0) return source.length;
      lineStart = stop + 1;
    }
  }
  return Math.min(end, source.length);
}

/**
 * Tokenise one of the Phase 1b languages. `fragment` says the text is a piece of code rather than a
 * whole file, which only matters for PHP: a whole file starts as HTML until `<?php`.
 */
export function lexLanguage(source: string, language: Phase1bLanguage, fragment = false): Token[] {
  const tokens: Token[] = [];
  const keywords = KEYWORDS[language];
  const multi = MULTI_PUNCT[language];
  const pendingHeredocs: PendingHeredoc[] = [];
  let html = language === 'php' && !fragment;
  let last = null as Token | null;
  let i = 0;

  const push = (type: TokenType, start: number, end: number) => {
    const token: Token = { type, value: source.slice(start, end), start, end };
    tokens.push(token);
    if (type !== 'whitespace' && type !== 'comment') last = token;
  };

  while (i < source.length) {
    // PHP outside <?php ... ?> is page text: kept as a comment token so it never joins a statement.
    if (html) {
      const open = source.indexOf('<?', i);
      const stop = open < 0 ? source.length : open;
      if (stop > i) push('comment', i, stop);
      if (open < 0) break;
      if (/^<\?php/i.test(source.slice(open, open + 5))) {
        push('comment', open, open + 5);
        i = open + 5;
      } else if (source.startsWith('<?=', open)) {
        push('punct', open, open + 3);
        i = open + 3;
      } else {
        push('comment', open, open + 2);
        i = open + 2;
      }
      html = false;
      continue;
    }

    const ch = source[i];
    const next = source[i + 1];

    if (ch === '\n' && pendingHeredocs.length) {
      const end = endOfRubyHeredocs(source, i, pendingHeredocs.splice(0));
      push('string', i, end);
      i = end;
      continue;
    }

    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      const start = i;
      while (i < source.length && /[ \t\r\n]/.test(source[i]) && !(source[i] === '\n' && pendingHeredocs.length)) i += 1;
      push('whitespace', start, i);
      continue;
    }

    // Comments
    if (language === 'ruby' && ch === '=' && source.startsWith('=begin', i) && atLineStart(source, i)) {
      const close = source.indexOf('\n=end', i);
      const lineEnd = close < 0 ? -1 : source.indexOf('\n', close + 1);
      const end = close < 0 ? source.length : lineEnd < 0 ? source.length : lineEnd;
      push('comment', i, end);
      i = end;
      continue;
    }
    if (language === 'ruby' && ch === '_' && source.startsWith('__END__', i) && atLineStart(source, i) && /^\r?(\n|$)/.test(source.slice(i + 7, i + 9))) {
      push('comment', i, source.length); // everything after __END__ is data, not code
      i = source.length;
      continue;
    }
    const lineComment =
      (language !== 'ruby' && ch === '/' && next === '/') ||
      ((language === 'ruby' || language === 'php') && ch === '#' && !(language === 'php' && next === '[')) ||
      (language === 'csharp' && ch === '#' && atLineStart(source, i));
    if (lineComment) {
      const start = i;
      while (i < source.length && source[i] !== '\n') {
        if (language === 'php' && source[i] === '?' && source[i + 1] === '>') break; // ?> ends a PHP comment
        i += 1;
      }
      push('comment', start, i);
      continue;
    }
    if (language !== 'ruby' && ch === '/' && next === '*') {
      const start = i;
      const close = source.indexOf('*/', i + 2);
      i = close < 0 ? source.length : close + 2;
      push('comment', start, i);
      continue;
    }

    // Strings
    const stringEnd = stringEndAt(source, i, language, last, pendingHeredocs);
    if (stringEnd > i) {
      push('string', i, stringEnd);
      i = stringEnd;
      continue;
    }

    // Numbers
    if (/[0-9]/.test(ch) || (ch === '.' && /[0-9]/.test(next ?? '') && !isOperand(last))) {
      const start = i;
      i += 1;
      while (i < source.length && /[0-9A-Za-z_]/.test(source[i])) i += 1;
      if (source[i] === '.' && /[0-9]/.test(source[i + 1] ?? '')) {
        i += 1;
        while (i < source.length && /[0-9A-Za-z_]/.test(source[i])) i += 1;
      }
      push('number', start, i);
      continue;
    }

    // Identifiers and keywords
    const identEnd = identifierEndAt(source, i, language);
    if (identEnd > i) {
      const word = source.slice(i, identEnd);
      const afterMember = last?.type === 'punct' && isMemberAccess(last.value, language);
      const key = language === 'php' ? word.toLowerCase() : word;
      // Ruby `if:` or `class:` is a hash key, not a keyword.
      const hashKey = language === 'ruby' && source[identEnd] === ':' && source[identEnd + 1] !== ':';
      push(!afterMember && !hashKey && keywords.has(key) ? 'keyword' : 'identifier', i, identEnd);
      i = identEnd;
      continue;
    }

    // Punctuation
    const op = multi.find((m) => source.startsWith(m, i) && !(m === '?.' && /[0-9]/.test(source[i + 2] ?? '')));
    if (op) {
      push('punct', i, i + op.length);
      i += op.length;
      continue;
    }
    if (language === 'php' && ch === '?' && next === '>') {
      push('punct', i, i + 2);
      i += 2;
      html = true;
      continue;
    }
    push('punct', i, i + 1);
    i += 1;
  }

  return tokens;
}

function identifierEndAt(source: string, i: number, language: Phase1bLanguage): number {
  const ch = source[i];
  let j = i;
  if (ch === '$' && (language === 'php' || language === 'ruby' || language === 'java' || language === 'kotlin')) {
    while (source[j] === '$') j += 1;
    if (!IDENT_PART.test(source[j] ?? '') && language !== 'java') return i;
  } else if (ch === '@' && language === 'ruby') {
    while (source[j] === '@') j += 1;
    if (!IDENT_START.test(source[j] ?? '')) return i;
  } else if (ch === '@' && language === 'csharp') {
    j += 1; // @class: a verbatim identifier
    if (!IDENT_START.test(source[j] ?? '')) return i;
  } else if (ch === '`' && language === 'kotlin') {
    const close = source.indexOf('`', i + 1);
    const lineEnd = source.indexOf('\n', i);
    return close > i && (lineEnd < 0 || close < lineEnd) ? close + 1 : i;
  } else if (!IDENT_START.test(ch)) {
    return i;
  }
  const dollarInside = language === 'java' || language === 'kotlin' || language === 'php';
  while (j < source.length && (IDENT_PART.test(source[j]) || (dollarInside && source[j] === '$'))) j += 1;
  // Ruby method names may end in ? or !: empty?, save!. Not when it is really != or ?=.
  if (language === 'ruby' && (source[j] === '?' || source[j] === '!') && source[j + 1] !== '=') {
    if (!(source[j] === '?' && source[j + 1] === ':')) j += 1;
  }
  return j;
}

/** Where a string starting at `i` ends, or `i` when there is no string here. */
function stringEndAt(
  source: string,
  i: number,
  language: Phase1bLanguage,
  last: Token | null,
  pendingHeredocs: PendingHeredoc[]
): number {
  const ch = source[i];
  const next = source[i + 1];
  const spaceBefore = i > 0 && /[ \t]/.test(source[i - 1]);

  switch (language) {
    case 'java':
      if (ch === '"' && source.startsWith('"""', i)) {
        const close = source.indexOf('"""', i + 3);
        return close < 0 ? source.length : close + 3;
      }
      if (ch === '"' || ch === "'") return endOfPlainString(source, i, ch, true, false);
      return i;
    case 'kotlin':
      if (ch === '"') return endOfKotlinString(source, i);
      if (ch === "'") return endOfPlainString(source, i, ch, true, false);
      return i;
    case 'csharp':
      if (ch === '"') return endOfCSharpString(source, i);
      if ((ch === '$' || ch === '@') && /^[$@]{1,3}"/.test(source.slice(i, i + 4))) return endOfCSharpString(source, i);
      if (ch === "'") return endOfPlainString(source, i, ch, true, false);
      return i;
    case 'go':
      if (ch === '"' || ch === "'") return endOfPlainString(source, i, ch, true, false);
      if (ch === '`') return endOfPlainString(source, i, ch, false, true);
      return i;
    case 'php':
      if (ch === "'") return endOfPlainString(source, i, ch, true, true);
      if (ch === '"' || ch === '`') return endOfInterpolated(source, i, ch, 'php');
      if (ch === '<' && source.startsWith('<<<', i)) return endOfPhpHeredoc(source, i);
      return i;
    case 'ruby': {
      if (ch === "'") return endOfPlainString(source, i, ch, true, true);
      if (ch === '"' || ch === '`') return endOfInterpolated(source, i, ch, 'ruby');
      // A symbol is a literal name: :id, :empty?
      if (ch === ':' && IDENT_START.test(next ?? '') && source[i - 1] !== ':' && !IDENT_PART.test(source[i - 1] ?? '')) {
        let j = i + 1;
        while (j < source.length && IDENT_PART.test(source[j])) j += 1;
        if (source[j] === '?' || source[j] === '!') j += 1;
        return j;
      }
      // After an operand a slash or percent sign is arithmetic, unless it reads like an argument: `puts %w[a]`.
      const literalPosition = !isOperand(last) || (last?.type === 'identifier' && spaceBefore && next !== ' ' && next !== '=');
      if (ch === '%' && literalPosition && /^%[qQwWiIxrs]?[^\w\s]/.test(source.slice(i, i + 3))) return endOfRubyPercent(source, i);
      if (ch === '/' && literalPosition) return endOfRubyRegex(source, i);
      if (ch === '<' && next === '<') {
        const m = /^<<([~-]?)(["'`]?)([A-Za-z_]\w*)\2/.exec(source.slice(i, i + 80));
        if (m && (m[1] || (/^[A-Z_][A-Z0-9_]*$/.test(m[3]) && literalPosition))) {
          pendingHeredocs.push({ id: m[3] });
          return i + m[0].length;
        }
      }
      return i;
    }
  }
}

/**
 * The code embedded in an interpolated string token: `${expr}` in Kotlin, `{expr}` in a C# `$""`,
 * `$name` and `{$expr}` in PHP, `#{expr}` in Ruby. A plain variable comes back as its own name.
 */
export function embeddedCode(value: string, language: ScanLanguage): string[] {
  const out: string[] = [];
  switch (language) {
    case 'kotlin': {
      if (!value.startsWith('"')) return out;
      for (let j = 0; j < value.length; j++) {
        if (value[j] === '\\') {
          j += 1;
          continue;
        }
        if (value[j] !== '$') continue;
        if (value[j + 1] === '{') {
          const end = endOfEmbedded(value, j + 1, 'kotlin', 0);
          out.push(value.slice(j + 2, end - 1));
          j = end - 1;
        } else {
          const m = /^[A-Za-z_]\w*/.exec(value.slice(j + 1));
          if (m) out.push(m[0]);
        }
      }
      return out;
    }
    case 'csharp': {
      const prefix = /^[$@]*/.exec(value)?.[0] ?? '';
      if (!prefix.includes('$')) return out;
      for (let j = prefix.length; j < value.length; j++) {
        if (value[j] === '{') {
          if (value[j + 1] === '{') {
            j += 1;
            continue;
          }
          const end = endOfEmbedded(value, j, 'csharp', 0);
          out.push(value.slice(j + 1, end - 1).replace(/^\{+/, '').replace(/(?::[^:}]*|,[^}]*)$/, ''));
          j = end - 1;
        }
      }
      return out;
    }
    case 'php': {
      if (value.startsWith("'") || /^<<<[ \t]*'/.test(value)) return out;
      for (let j = 0; j < value.length; j++) {
        if (value[j] === '\\') {
          j += 1;
          continue;
        }
        if (value[j] === '{' && value[j + 1] === '$') {
          const end = endOfEmbedded(value, j, 'php', 0);
          out.push(value.slice(j + 1, end - 1));
          j = end - 1;
        } else if (value[j] === '$' && value[j + 1] === '{') {
          const end = endOfEmbedded(value, j + 1, 'php', 0);
          out.push(`$${value.slice(j + 2, end - 1)}`);
          j = end - 1;
        } else if (value[j] === '$') {
          const m = /^\$[A-Za-z_]\w*/.exec(value.slice(j));
          if (m) {
            out.push(m[0]);
            j += m[0].length - 1;
          }
        }
      }
      return out;
    }
    case 'ruby': {
      const interpolates = /^(?:"|`|\n|%[QWIx]?[^\w\s'qwis])/.test(value) && !/^%[qwis]/.test(value);
      if (!interpolates) return out;
      for (let j = 0; j < value.length; j++) {
        if (value[j] === '\\') {
          j += 1;
          continue;
        }
        if (value[j] === '#' && value[j + 1] === '{') {
          const end = endOfEmbedded(value, j + 1, 'ruby', 0);
          out.push(value.slice(j + 2, end - 1));
          j = end - 1;
        } else if (value[j] === '#' && (value[j + 1] === '@' || value[j + 1] === '$')) {
          const m = /^[@$]+[A-Za-z_]\w*/.exec(value.slice(j + 1));
          if (m) out.push(m[0]);
        }
      }
      return out;
    }
    default:
      return out;
  }
}
