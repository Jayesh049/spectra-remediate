import { isScriptLanguage } from './language';
import { LineIndex } from './lineIndex';
import { lexMasks, maskAt, type MaskSpan } from './lexer';
import type { CodeScope, Language, Span } from './types';

/** A statement longer than this is not a sensible edit boundary; fall back to the matched lines. */
const MAX_SCOPE_LINES = 60;

/** A `{` after one of these words opens an object literal, not a block. */
const OBJECT_KEYWORDS = new Set([
  'return', 'yield', 'typeof', 'case', 'in', 'of', 'await', 'throw',
  'new', 'delete', 'void', 'default', 'export',
]);

const CONTINUES_AFTER = new Set('({[,=+-*/%|&?:.!<>~^'.split(''));
const CONTINUES_BEFORE = new Set('.?:+-*/%|&,)]=<>'.split(''));

type FrameKind = 'block' | 'object' | 'paren' | 'bracket';

interface Frame {
  kind: FrameKind;
  /** Offset just after the last statement terminator seen while this frame was on top. */
  lastTerm: number;
}

/**
 * Finds the statement that encloses a pattern match: the only region a fix for
 * that finding may edit.
 *
 * One forward pass over unmasked code maintains a bracket stack. Each block
 * frame remembers where its last statement ended, so when the scan reaches the
 * match, the statement start is already known; the scan then continues until
 * that statement's terminator. O(n) per call, with masked spans skipped whole.
 */
export class ScopeLocator {
  readonly lines: LineIndex;
  readonly masks: MaskSpan[];

  constructor(private readonly content: string, private readonly language: Language) {
    this.lines = new LineIndex(content);
    this.masks = lexMasks(content, language);
  }

  isInComment(offset: number): boolean {
    return maskAt(this.masks, offset)?.kind === 'comment';
  }

  isInString(offset: number): boolean {
    return maskAt(this.masks, offset)?.kind === 'string';
  }

  locate(match: Span): CodeScope {
    const statementLike = isScriptLanguage(this.language) || this.language === 'cs';
    let span = statementLike ? this.statementAround(match) : this.linesAround(match);

    const tooLong =
      this.lines.lineOf(Math.max(span.start, span.end - 1)) - this.lines.lineOf(span.start) + 1 >
      MAX_SCOPE_LINES;
    if (tooLong || span.start > match.start || span.end < match.end) span = this.linesAround(match);

    return {
      start: span.start,
      end: span.end,
      startLine: this.lines.lineOf(span.start),
      endLine: this.lines.lineOf(Math.max(span.start, span.end - 1)),
    };
  }

  private linesAround(match: Span): Span {
    const first = this.lines.lineOf(match.start);
    const last = this.lines.lineOf(Math.max(match.start, match.end - 1));
    let start = this.lines.startOf(first);
    while (start < match.start && /[ \t]/.test(this.content[start])) start += 1;
    return { start, end: this.lines.endOf(last) };
  }

  private statementAround(match: Span): Span {
    const src = this.content;
    const n = src.length;
    const masks = this.masks;
    const script = isScriptLanguage(this.language);
    const stack: Frame[] = [{ kind: 'block', lastTerm: 0 }];
    let owner: Frame | null = null;
    let startTerm = 0;
    let maskIdx = 0;

    for (let i = 0; i < n; i++) {
      if (owner === null && i >= match.start) {
        owner = innermostBlock(stack);
        startTerm = owner.lastTerm;
      }

      while (maskIdx < masks.length && masks[maskIdx].end <= i) maskIdx += 1;
      if (maskIdx < masks.length && masks[maskIdx].start <= i) {
        i = masks[maskIdx].end - 1;
        continue;
      }

      const c = src[i];
      const top = stack[stack.length - 1];

      if (owner && top === owner) {
        if (c === ';' && i >= match.end - 1) {
          return { start: this.firstCodeFrom(startTerm, match.start), end: i + 1 };
        }
        if (c === '}' && stack.length > 1) {
          return { start: this.firstCodeFrom(startTerm, match.start), end: this.trimEnd(i) };
        }
        if (script && c === '\n' && i >= match.end && this.isStatementBreak(i)) {
          return { start: this.firstCodeFrom(startTerm, match.start), end: this.trimEnd(i) };
        }
      }

      switch (c) {
        case '(':
          stack.push({ kind: 'paren', lastTerm: i + 1 });
          break;
        case '[':
          stack.push({ kind: 'bracket', lastTerm: i + 1 });
          break;
        case '{':
          stack.push({ kind: this.braceKind(i), lastTerm: i + 1 });
          break;
        case ')':
        case ']':
        case '}': {
          const expected: FrameKind[] = c === ')' ? ['paren'] : c === ']' ? ['bracket'] : ['block', 'object'];
          if (stack.length > 1 && expected.includes(top.kind)) {
            stack.pop();
            const parent = stack[stack.length - 1];
            if (c === '}' && top.kind === 'block' && parent.kind === 'block') parent.lastTerm = i + 1;
          }
          break;
        }
        case ';':
          if (top.kind === 'block') top.lastTerm = i + 1;
          break;
      }
    }

    const fallback = owner ?? stack[0];
    return { start: this.firstCodeFrom(owner ? startTerm : fallback.lastTerm, match.start), end: this.trimEnd(n) };
  }

  /** Classify a `{` by the significant character before it. */
  private braceKind(i: number): FrameKind {
    const src = this.content;
    let j = this.prevSignificant(i - 1);
    if (j < 0) return 'block';
    const ch = src[j];
    if (ch === ')' || ch === ';' || ch === '{' || ch === '}') return 'block';
    if (ch === '>' && src[j - 1] === '=') return 'block';
    if (/[A-Za-z0-9_$]/.test(ch)) {
      let k = j;
      while (k >= 0 && /[A-Za-z0-9_$]/.test(src[k])) k -= 1;
      return OBJECT_KEYWORDS.has(src.slice(k + 1, j + 1)) ? 'object' : 'block';
    }
    return 'object';
  }

  /** ASI: does this newline end the statement, or does the expression continue? */
  private isStatementBreak(newline: number): boolean {
    const before = this.prevSignificant(newline - 1, true);
    if (before < 0 || CONTINUES_AFTER.has(this.content[before])) return false;
    const after = this.nextSignificant(newline + 1);
    if (after >= this.content.length) return true;
    return !CONTINUES_BEFORE.has(this.content[after]);
  }

  private prevSignificant(from: number, sameLineOnly = false): number {
    let j = from;
    while (j >= 0) {
      const m = maskAt(this.masks, j);
      if (m?.kind === 'comment') {
        j = m.start - 1;
        continue;
      }
      if (m) return j; // a string ends here: that is significant
      const ch = this.content[j];
      if (ch === '\n' && sameLineOnly) return -1;
      if (/\s/.test(ch)) {
        j -= 1;
        continue;
      }
      return j;
    }
    return -1;
  }

  private nextSignificant(from: number): number {
    let j = from;
    while (j < this.content.length) {
      const m = maskAt(this.masks, j);
      if (m?.kind === 'comment') {
        j = m.end;
        continue;
      }
      if (/\s/.test(this.content[j])) {
        j += 1;
        continue;
      }
      return j;
    }
    return j;
  }

  /** From a statement terminator, skip whitespace and comments to the first code character. */
  private firstCodeFrom(term: number, limit: number): number {
    let s = term;
    while (s < limit) {
      const m = maskAt(this.masks, s);
      if (m?.kind === 'comment') {
        s = m.end;
        continue;
      }
      if (/\s/.test(this.content[s])) {
        s += 1;
        continue;
      }
      break;
    }
    return Math.min(s, limit);
  }

  private trimEnd(i: number): number {
    let e = i;
    while (e > 0 && /\s/.test(this.content[e - 1])) e -= 1;
    return e;
  }
}

function innermostBlock(stack: Frame[]): Frame {
  for (let j = stack.length - 1; j >= 0; j--) {
    if (stack[j].kind === 'block') return stack[j];
  }
  return stack[0];
}
