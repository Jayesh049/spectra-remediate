import type { Language, Span } from './types';

export type MaskKind = 'comment' | 'string';

export interface MaskSpan extends Span {
  kind: MaskKind;
}

/**
 * One linear pass that marks comments and string/template text.
 *
 * Detection uses it to ignore pattern hits inside comments (the legacy scanner
 * flagged `// ... dangerouslySetInnerHTML` as a vulnerability). Scope location
 * uses it so brackets inside strings and comments never count.
 *
 * Deliberate limits, kept small because the cost of a miss is bounded:
 *  - `'` and `"` strings end at a newline, so an apostrophe in JSX text or a
 *    quote inside a regex literal can only ever mask the rest of one line.
 *  - Regex literals are not recognised.
 */
export function lexMasks(content: string, language: Language): MaskSpan[] {
  switch (language) {
    case 'js':
    case 'jsx':
    case 'ts':
    case 'tsx':
      return lexScript(content);
    case 'cs':
      return lexCSharp(content);
    case 'html':
    case 'cshtml':
      return lexMarkup(content, language === 'cshtml');
    default:
      return [];
  }
}

/** Binary search: is `offset` inside a masked span (optionally of one kind)? */
export function maskAt(spans: readonly MaskSpan[], offset: number): MaskSpan | null {
  let lo = 0;
  let hi = spans.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const s = spans[mid];
    if (offset < s.start) hi = mid - 1;
    else if (offset >= s.end) lo = mid + 1;
    else return s;
  }
  return null;
}

function lexScript(src: string): MaskSpan[] {
  const spans: MaskSpan[] = [];
  const n = src.length;
  // Brace depth at which each open `${` expression started, innermost last.
  const templateStack: number[] = [];
  let braceDepth = 0;
  let inTemplate = false;
  let segStart = 0;
  let i = 0;

  while (i < n) {
    const c = src[i];
    const d = src[i + 1];

    if (inTemplate) {
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === '`') {
        spans.push({ start: segStart, end: i + 1, kind: 'string' });
        inTemplate = false;
        i += 1;
        continue;
      }
      if (c === '$' && d === '{') {
        // Mask `${` itself so bracket scanning never sees a half pair.
        spans.push({ start: segStart, end: i + 2, kind: 'string' });
        templateStack.push(braceDepth);
        braceDepth += 1;
        inTemplate = false;
        i += 2;
        continue;
      }
      i += 1;
      continue;
    }

    if (c === '/' && d === '/') {
      const nl = src.indexOf('\n', i);
      const end = nl < 0 ? n : nl;
      spans.push({ start: i, end, kind: 'comment' });
      i = end;
      continue;
    }
    if (c === '/' && d === '*') {
      const close = src.indexOf('*/', i + 2);
      const end = close < 0 ? n : close + 2;
      spans.push({ start: i, end, kind: 'comment' });
      i = end;
      continue;
    }
    if (c === "'" || c === '"') {
      const end = scanQuoted(src, i, c);
      spans.push({ start: i, end, kind: 'string' });
      i = end;
      continue;
    }
    if (c === '`') {
      inTemplate = true;
      segStart = i;
      i += 1;
      continue;
    }
    if (c === '{') {
      braceDepth += 1;
    } else if (c === '}') {
      braceDepth -= 1;
      const top = templateStack[templateStack.length - 1];
      if (templateStack.length && braceDepth === top) {
        templateStack.pop();
        inTemplate = true;
        segStart = i; // the closing `}` of `${...}` is masked with the text after it
      }
    }
    i += 1;
  }

  if (inTemplate) spans.push({ start: segStart, end: n, kind: 'string' });
  return spans;
}

/** A quoted string that may not cross a newline; returns the offset after it. */
function scanQuoted(src: string, start: number, quote: string): number {
  let j = start + 1;
  while (j < src.length && src[j] !== quote && src[j] !== '\n') {
    if (src[j] === '\\') j += 1;
    j += 1;
  }
  return j < src.length && src[j] === quote ? j + 1 : j;
}

function lexCSharp(src: string): MaskSpan[] {
  const spans: MaskSpan[] = [];
  const n = src.length;
  let i = 0;

  while (i < n) {
    const c = src[i];
    const d = src[i + 1];

    if (c === '/' && d === '/') {
      const nl = src.indexOf('\n', i);
      const end = nl < 0 ? n : nl;
      spans.push({ start: i, end, kind: 'comment' });
      i = end;
      continue;
    }
    if (c === '/' && d === '*') {
      const close = src.indexOf('*/', i + 2);
      const end = close < 0 ? n : close + 2;
      spans.push({ start: i, end, kind: 'comment' });
      i = end;
      continue;
    }

    // Raw string literal (C# 11): """ ... """
    if (src.startsWith('"""', i)) {
      const close = src.indexOf('"""', i + 3);
      const end = close < 0 ? n : close + 3;
      spans.push({ start: i, end, kind: 'string' });
      i = end;
      continue;
    }

    // Prefixes: @"  $"  $@"  @$"
    let p = i;
    let verbatim = false;
    while ((src[p] === '@' || src[p] === '$') && p - i < 2) {
      if (src[p] === '@') verbatim = true;
      p += 1;
    }
    if (src[p] === '"' && (p > i || c === '"')) {
      let j = p + 1;
      if (verbatim) {
        while (j < n) {
          if (src[j] === '"') {
            if (src[j + 1] === '"') {
              j += 2;
              continue;
            }
            break;
          }
          j += 1;
        }
      } else {
        while (j < n && src[j] !== '"' && src[j] !== '\n') {
          if (src[j] === '\\') j += 1;
          j += 1;
        }
      }
      const end = j < n && src[j] === '"' ? j + 1 : j;
      spans.push({ start: i, end, kind: 'string' });
      i = end;
      continue;
    }

    if (c === "'") {
      const end = scanQuoted(src, i, "'");
      spans.push({ start: i, end, kind: 'string' });
      i = end;
      continue;
    }
    i += 1;
  }
  return spans;
}

function lexMarkup(src: string, razor: boolean): MaskSpan[] {
  const spans: MaskSpan[] = [];
  const pairs: Array<[string, string]> = [['<!--', '-->']];
  if (razor) pairs.push(['@*', '*@']);
  let i = 0;
  while (i < src.length) {
    const pair = pairs.find(([open]) => src.startsWith(open, i));
    if (!pair) {
      i += 1;
      continue;
    }
    const close = src.indexOf(pair[1], i + pair[0].length);
    const end = close < 0 ? src.length : close + pair[1].length;
    spans.push({ start: i, end, kind: 'comment' });
    i = end;
  }
  return spans;
}
