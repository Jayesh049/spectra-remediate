/**
 * A small tokeniser for the languages we scan (Phase 1, WP-1.5).
 *
 * Fingerprints need to see structure: which parts of a line are strings, which identifiers name an
 * API and which merely name a variable. The source documents use tree-sitter for this; the grammars
 * are a native dependency we cannot install here, so this walks the text once instead. It is enough
 * for what a fingerprint needs (literals, identifiers, calls, attributes) and it never has to be
 * right about the whole grammar, only about the statement around a finding.
 *
 * Phase 1b adds Java, Kotlin, C#, Go, PHP and Ruby. Their tokenisers live in lexers.ts; the
 * JavaScript and Python tokeniser below is unchanged, because every existing fingerprint depends on it.
 */
import { isPhase1bLanguage, lexLanguage, LITERAL_WORDS as PHASE_1B_LITERALS } from './lexers';

export type ScanLanguage =
  | 'js'
  | 'jsx'
  | 'ts'
  | 'tsx'
  | 'python'
  | 'java'
  | 'kotlin'
  | 'csharp'
  | 'go'
  | 'php'
  | 'ruby';

/**
 * Languages that share sources, sinks and sanitisers. Kotlin runs on the same libraries as Java
 * (Spring, JDBC, the servlet API), so it shares Java's tables while keeping its own syntax.
 */
export type LanguageFamily = 'script' | 'python' | 'java' | 'csharp' | 'go' | 'php' | 'ruby';

export function familyOf(language: ScanLanguage): LanguageFamily {
  switch (language) {
    case 'js':
    case 'jsx':
    case 'ts':
    case 'tsx':
      return 'script';
    case 'kotlin':
      return 'java';
    default:
      return language;
  }
}

/** JavaScript, TypeScript and Python: the languages Phase 1 shipped, whose behaviour is frozen. */
export function isPhase1Language(language: ScanLanguage): boolean {
  return !isPhase1bLanguage(language);
}

export interface TokenizeOptions {
  /** The text is a piece of code, not a whole file. Only PHP cares: a whole file starts as HTML. */
  fragment?: boolean;
}

export type TokenType = 'string' | 'comment' | 'number' | 'identifier' | 'keyword' | 'punct' | 'whitespace';

export interface Token {
  type: TokenType;
  value: string;
  start: number;
  end: number;
}

const SCRIPT_KEYWORDS = new Set([
  'await', 'break', 'case', 'catch', 'class', 'const', 'continue', 'default', 'delete', 'do', 'else',
  'export', 'extends', 'finally', 'for', 'function', 'if', 'import', 'in', 'instanceof', 'let', 'new',
  'of', 'return', 'super', 'switch', 'this', 'throw', 'try', 'typeof', 'var', 'void', 'while', 'yield',
  'async', 'static',
]);
// `get`, `set`, `of` and friends are contextual: `app.get(...)` is an API name, not a keyword, and
// the fingerprint depends on keeping that name.

const PYTHON_KEYWORDS = new Set([
  'and', 'as', 'assert', 'async', 'await', 'break', 'class', 'continue', 'def', 'del', 'elif', 'else',
  'except', 'finally', 'for', 'from', 'global', 'if', 'import', 'in', 'is', 'lambda', 'nonlocal', 'not',
  'or', 'pass', 'raise', 'return', 'try', 'while', 'with', 'yield',
]);

/** Literal words: they carry no identity, so a fingerprint treats them as any other literal. */
const LITERAL_WORDS = new Set(['true', 'false', 'null', 'undefined', 'True', 'False', 'None', 'NaN', 'Infinity']);

export function isLiteralWord(value: string, language?: ScanLanguage): boolean {
  if (language && isPhase1bLanguage(language)) return PHASE_1B_LITERALS[language].has(value);
  return LITERAL_WORDS.has(value);
}

export function languageOfPath(filePath: string): ScanLanguage | null {
  const ext = /\.[^./\\]+$/.exec(filePath.toLowerCase())?.[0];
  switch (ext) {
    case '.js':
    case '.cjs':
    case '.mjs':
      return 'js';
    case '.jsx':
      return 'jsx';
    case '.ts':
    case '.mts':
    case '.cts':
      return 'ts';
    case '.tsx':
      return 'tsx';
    case '.py':
    case '.pyi':
      return 'python';
    case '.java':
      return 'java';
    case '.kt':
    case '.kts':
      return 'kotlin';
    case '.cs':
      return 'csharp';
    case '.go':
      return 'go';
    case '.php':
    case '.phtml':
      return 'php';
    case '.rb':
    case '.rake':
      return 'ruby';
    default:
      return null;
  }
}

export function isPython(language: ScanLanguage): boolean {
  return language === 'python';
}

function isIdentifierStart(ch: string): boolean {
  return /[A-Za-z_$¡-￿]/.test(ch);
}

function isIdentifierPart(ch: string): boolean {
  return /[A-Za-z0-9_$¡-￿]/.test(ch);
}

/**
 * Tokenise `source`. Strings keep their quotes, comments keep their markers, and every token
 * carries its offsets so callers can map back to the text.
 */
export function tokenize(source: string, language: ScanLanguage, options: TokenizeOptions = {}): Token[] {
  if (isPhase1bLanguage(language)) return lexLanguage(source, language, options.fragment ?? false);
  const python = isPython(language);
  const keywords = python ? PYTHON_KEYWORDS : SCRIPT_KEYWORDS;
  const tokens: Token[] = [];
  let i = 0;

  const push = (type: TokenType, start: number, end: number) => {
    tokens.push({ type, value: source.slice(start, end), start, end });
  };

  while (i < source.length) {
    const ch = source[i];

    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      const start = i;
      while (i < source.length && /[ \t\r\n]/.test(source[i])) i++;
      push('whitespace', start, i);
      continue;
    }

    // Comments
    if (python && ch === '#') {
      const start = i;
      while (i < source.length && source[i] !== '\n') i++;
      push('comment', start, i);
      continue;
    }
    if (!python && ch === '/' && source[i + 1] === '/') {
      const start = i;
      while (i < source.length && source[i] !== '\n') i++;
      push('comment', start, i);
      continue;
    }
    if (!python && ch === '/' && source[i + 1] === '*') {
      const start = i;
      i += 2;
      while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) i++;
      i = Math.min(source.length, i + 2);
      push('comment', start, i);
      continue;
    }

    // Strings, including Python triple quotes and script template literals.
    if (ch === '"' || ch === "'" || (!python && ch === '`')) {
      const start = i;
      const quote = ch;
      const triple = python && source.startsWith(quote.repeat(3), i);
      if (triple) {
        i += 3;
        while (i < source.length && !source.startsWith(quote.repeat(3), i)) {
          if (source[i] === '\\') i++;
          i++;
        }
        i = Math.min(source.length, i + 3);
      } else {
        i += 1;
        while (i < source.length) {
          const c = source[i];
          if (c === '\\') {
            i += 2;
            continue;
          }
          if (c === quote) {
            i += 1;
            break;
          }
          // A plain quote never runs past the end of its line; a template literal may.
          if (c === '\n' && quote !== '`') break;
          i += 1;
        }
      }
      push('string', start, i);
      continue;
    }

    // Numbers
    if (/[0-9]/.test(ch) || (ch === '.' && /[0-9]/.test(source[i + 1] ?? ''))) {
      const start = i;
      while (i < source.length && /[0-9a-fA-FxXbBoO._]/.test(source[i])) i++;
      push('number', start, i);
      continue;
    }

    // Identifiers and keywords. A Python string prefix (f"", rb'') belongs to its string.
    if (isIdentifierStart(ch)) {
      const start = i;
      while (i < source.length && isIdentifierPart(source[i])) i++;
      const word = source.slice(start, i);
      const next = source[i];
      if (python && /^[bBrRfFuU]{1,3}$/.test(word) && (next === '"' || next === "'")) {
        i = start; // let the string branch take it, prefix included
        const quote = next;
        const triple = source.startsWith(quote.repeat(3), start + word.length);
        i = start + word.length;
        if (triple) {
          i += 3;
          while (i < source.length && !source.startsWith(quote.repeat(3), i)) {
            if (source[i] === '\\') i++;
            i++;
          }
          i = Math.min(source.length, i + 3);
        } else {
          i += 1;
          while (i < source.length) {
            const c = source[i];
            if (c === '\\') {
              i += 2;
              continue;
            }
            if (c === quote) {
              i += 1;
              break;
            }
            if (c === '\n') break;
            i += 1;
          }
        }
        push('string', start, i);
        continue;
      }
      push(keywords.has(word) ? 'keyword' : 'identifier', start, i);
      continue;
    }

    push('punct', i, i + 1);
    i += 1;
  }

  return tokens;
}

/** Tokens with whitespace and comments removed, which is what structure questions want. */
export function meaningfulTokens(tokens: readonly Token[]): Token[] {
  return tokens.filter((t) => t.type !== 'whitespace' && t.type !== 'comment');
}

/** Index of the first meaningful token at or after `offset`. */
export function tokenIndexAt(tokens: readonly Token[], offset: number): number {
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].end > offset) return i;
  }
  return Math.max(0, tokens.length - 1);
}
