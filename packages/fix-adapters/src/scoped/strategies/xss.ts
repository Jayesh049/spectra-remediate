import type { FixContext, FixStrategy, HelperRequirement, Span, StrategyOutcome } from '../types';
import { callArguments, skipLiteral } from './parse';
import { findIn } from './util';

const DOMPURIFY_IMPORT: HelperRequirement = {
  id: 'import-dompurify',
  name: 'DOMPurify',
  code: "import DOMPurify from 'dompurify';",
};

const hasDompurify = (ctx: FixContext) => ctx.project.npmDependencies.has('dompurify');

/** Parenthesise anything that is not a plain identifier or member chain, so `??` stays legal. */
function wrap(expr: string): string {
  return /^[\w$]+(?:\??\.[\w$]+)*$/.test(expr) ? expr : `(${expr})`;
}

/** Offset just past the `}` closing the `{` at `open`, skipping literals; -1 if unbalanced. */
function closeBrace(src: string, open: number, limit: number): number {
  let depth = 0;
  for (let i = open; i < limit; i++) {
    const c = src[i];
    if (c === '"' || c === "'" || c === '`') {
      i = skipLiteral(src, i) - 1;
      continue;
    }
    if (c === '{') depth += 1;
    else if (c === '}') {
      depth -= 1;
      if (depth === 0) return i + 1;
    }
  }
  return -1;
}

// ---------------------------------------------------------------------------
// React: dangerouslySetInnerHTML
// ---------------------------------------------------------------------------

interface JsxSink {
  element: Span;
  tag: string;
  attrsBefore: string;
  attrsAfter: string;
  value: Span;
}

const HTML_VALUE = /^\{\s*\{\s*__html\s*:\s*([\s\S]*?)\s*,?\s*\}\s*\}$/d;

function locateJsxSink(ctx: FixContext): JsxSink | { refused: string } {
  const src = ctx.content;
  const { scope, match } = ctx;
  const attr = findIn(ctx, /dangerouslySetInnerHTML\s*=\s*\{/, { start: match.start, end: scope.end });
  if (!attr || attr.start !== match.start) {
    return { refused: 'dangerouslySetInnerHTML is not written as an attribute with a { } value here.' };
  }

  const valueOpen = attr.end - 1;
  const attrEnd = closeBrace(src, valueOpen, scope.end);
  if (attrEnd < 0) return { refused: 'The attribute value is not a balanced { } expression.' };
  const value = HTML_VALUE.exec(src.slice(valueOpen, attrEnd));
  if (!value || !value[1] || !value.indices?.[1]) {
    return { refused: 'The value is not the plain { __html: value } form, so the markup it builds is unclear.' };
  }

  let t = match.start - 1;
  while (t >= scope.start && src[t] !== '<') t -= 1;
  const tagHead = t >= scope.start ? /^<([A-Za-z][\w.:-]*)/.exec(src.slice(t, match.start)) : null;
  if (!tagHead) return { refused: 'Could not find the JSX element that owns this attribute.' };

  let j = attrEnd;
  let selfClosing = false;
  while (j < scope.end) {
    const c = src[j];
    if (c === '"' || c === "'" || c === '`') {
      j = skipLiteral(src, j);
      continue;
    }
    if (c === '{') {
      const close = closeBrace(src, j, scope.end);
      if (close < 0) break;
      j = close;
      continue;
    }
    if (c === '/' && src[j + 1] === '>') {
      selfClosing = true;
      break;
    }
    if (c === '>') break;
    j += 1;
  }
  if (j >= scope.end) return { refused: 'The opening tag does not close inside the flagged statement.' };

  let elementEnd = j + 2;
  if (!selfClosing) {
    const tagName = tagHead[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const closing = new RegExp(`^\\s*<\\/${tagName}\\s*>`).exec(src.slice(j + 1, scope.end));
    if (!closing) {
      return {
        refused:
          'The element also has children. Rendering the HTML as text would change what else it shows, ' +
          'so this one needs a person.',
      };
    }
    elementEnd = j + 1 + closing[0].length;
  }

  return {
    element: { start: t, end: elementEnd },
    tag: tagHead[1],
    attrsBefore: src.slice(t + tagHead[0].length, match.start),
    attrsAfter: src.slice(attrEnd, j),
    value: { start: valueOpen + value.indices[1][0], end: valueOpen + value.indices[1][1] },
  };
}

const JSX_WHY =
  'dangerouslySetInnerHTML turns whatever string it receives into live HTML, so a value containing ' +
  '<img src=x onerror=...> runs script in the visitor\'s browser. ';

export const jsxTextChild: FixStrategy = {
  id: 'jsx-text-child',
  title: 'Render the value as text',
  vulnClasses: ['react-html-sink'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 2 },
  appliesTo: (ctx) => ctx.language === 'jsx' || ctx.language === 'tsx' || ctx.language === 'js',
  propose(ctx): StrategyOutcome {
    const sink = locateJsxSink(ctx);
    if ('refused' in sink) return { kind: 'no_safe_fix', reason: sink.refused };
    const expr = ctx.content.slice(sink.value.start, sink.value.end);
    const before = sink.attrsBefore.replace(/\s+$/, '');
    const after = sink.attrsAfter.trim();
    return {
      kind: 'fix',
      edits: [
        {
          ...sink.element,
          text: `<${sink.tag}${before}${after ? ` ${after}` : ''}>{String(${wrap(expr)} ?? '')}</${sink.tag}>`,
        },
      ],
      helpers: [],
      summary: `<${sink.tag}> now renders ${expr} as a text child instead of injecting it as HTML. Its other props are unchanged.`,
      whySafer: `${JSX_WHY}React escapes text children, so the same value is shown literally and never executed. Markup in the value will appear as text.`,
    };
  },
};

export const jsxDompurify: FixStrategy = {
  id: 'jsx-dompurify',
  title: 'Keep the HTML, sanitize it with DOMPurify',
  vulnClasses: ['react-html-sink'],
  traits: { addsHelper: true, rejectsInput: false, keepsHtml: true, strictness: 2 },
  appliesTo: (ctx) => hasDompurify(ctx) && (ctx.language === 'jsx' || ctx.language === 'tsx' || ctx.language === 'js'),
  propose(ctx): StrategyOutcome {
    const sink = locateJsxSink(ctx);
    if ('refused' in sink) return { kind: 'no_safe_fix', reason: sink.refused };
    const expr = ctx.content.slice(sink.value.start, sink.value.end);
    return {
      kind: 'fix',
      edits: [{ ...sink.value, text: `DOMPurify.sanitize(String(${wrap(expr)} ?? ''))` }],
      helpers: [DOMPURIFY_IMPORT],
      summary: `${expr} is passed through DOMPurify.sanitize() before it is injected.`,
      whySafer: `${JSX_WHY}DOMPurify removes scripts, event handlers and javascript: URLs while keeping formatting tags, so the markup still renders but cannot run code.`,
    };
  },
};

// ---------------------------------------------------------------------------
// DOM: element.innerHTML = value
// ---------------------------------------------------------------------------

const DOM_ASSIGN = /\.innerHTML(\s*)(\+?=)(?!=)/;
const DOM_WHY =
  'Assigning to innerHTML parses the string as HTML, so an injected <img onerror=...> or <svg onload=...> runs. ';

function locateDomSink(ctx: FixContext): { property: Span; rhs: Span } | { refused: string } {
  const hit = findIn(ctx, DOM_ASSIGN, { start: ctx.match.start, end: ctx.scope.end });
  if (!hit) return { refused: 'This is not a plain element.innerHTML = value assignment.' };
  if (hit.groups[1] === '+=') {
    return { refused: 'innerHTML += appends to existing markup, so switching it to text would change the page. It needs a person.' };
  }
  let end = ctx.scope.end;
  while (end > hit.end && /[\s;]/.test(ctx.content[end - 1])) end -= 1;
  let start = hit.end;
  while (start < end && /\s/.test(ctx.content[start])) start += 1;
  if (start >= end) return { refused: 'The assigned value could not be isolated.' };
  return { property: { start: hit.start + 1, end: hit.start + 1 + 'innerHTML'.length }, rhs: { start, end } };
}

export const domTextContent: FixStrategy = {
  id: 'dom-textcontent',
  title: 'Assign textContent instead',
  vulnClasses: ['dom-html-sink'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 2 },
  appliesTo: () => true,
  propose(ctx): StrategyOutcome {
    const sink = locateDomSink(ctx);
    if ('refused' in sink) return { kind: 'no_safe_fix', reason: sink.refused };
    return {
      kind: 'fix',
      edits: [{ ...sink.property, text: 'textContent' }],
      helpers: [],
      summary: 'innerHTML → textContent on the flagged assignment.',
      whySafer: `${DOM_WHY}textContent inserts the value as plain text, so nothing in it is parsed or executed.`,
    };
  },
};

export const domSanitize: FixStrategy = {
  id: 'dom-sanitize',
  title: 'Keep innerHTML, sanitize with DOMPurify',
  vulnClasses: ['dom-html-sink'],
  traits: { addsHelper: true, rejectsInput: false, keepsHtml: true, strictness: 2 },
  appliesTo: hasDompurify,
  propose(ctx): StrategyOutcome {
    const sink = locateDomSink(ctx);
    if ('refused' in sink) return { kind: 'no_safe_fix', reason: sink.refused };
    const expr = ctx.content.slice(sink.rhs.start, sink.rhs.end);
    return {
      kind: 'fix',
      edits: [{ ...sink.rhs, text: `DOMPurify.sanitize(String(${wrap(expr)} ?? ''))` }],
      helpers: [DOMPURIFY_IMPORT],
      summary: `The value assigned to innerHTML is passed through DOMPurify.sanitize() first.`,
      whySafer: `${DOM_WHY}DOMPurify strips scripts and event handlers but keeps safe formatting, so the markup still renders.`,
    };
  },
};

// ---------------------------------------------------------------------------
// Angular: sanitizer.bypassSecurityTrustHtml(value)
// ---------------------------------------------------------------------------

const BYPASS = /\bbypassSecurityTrustHtml\s*\(/g;

export const ngSanitize: FixStrategy = {
  id: 'ng-sanitize',
  title: 'Sanitize instead of bypassing',
  vulnClasses: ['angular-trust-bypass'],
  traits: { addsHelper: true, rejectsInput: false, keepsHtml: true, strictness: 2 },
  appliesTo: (ctx) => ctx.language === 'ts' || ctx.language === 'js',
  propose(ctx): StrategyOutcome {
    const src = ctx.content;
    const text = src.slice(ctx.scope.start, ctx.scope.end);
    BYPASS.lastIndex = 0;
    for (let m = BYPASS.exec(text); m; m = BYPASS.exec(text)) {
      const nameStart = ctx.scope.start + m.index;
      const call = callArguments(src, nameStart + m[0].length - 1, ctx.scope.end);
      if (!call || ctx.match.start > call.close) continue;
      if (call.args.length !== 1) {
        return { kind: 'no_safe_fix', reason: 'bypassSecurityTrustHtml is called with an unexpected number of arguments.' };
      }

      const target = /^this\.([\w$]+)\s*=/.exec(text.trimStart());
      if (target && new RegExp(`\\b${target[1]}\\s*[?!]?\\s*:\\s*SafeHtml\\b`).test(src)) {
        return {
          kind: 'no_safe_fix',
          reason:
            `this.${target[1]} is declared as SafeHtml, and sanitize() returns string | null. ` +
            'Changing the property type is a public interface change, so it is left to a person.',
        };
      }

      const arg = src.slice(call.args[0].start, call.args[0].end);
      return {
        kind: 'fix',
        edits: [{ start: nameStart, end: call.close + 1, text: `sanitize(SecurityContext.HTML, ${arg})` }],
        helpers: [{ id: 'import-angular-security-context', name: 'SecurityContext', code: "import { SecurityContext } from '@angular/core';" }],
        summary: 'bypassSecurityTrustHtml(...) → sanitize(SecurityContext.HTML, ...) on the same sanitizer.',
        whySafer:
          'bypassSecurityTrustHtml tells Angular to trust the string completely, which switches off its built-in XSS ' +
          'protection for that value. sanitize(SecurityContext.HTML, ...) runs Angular\'s own HTML sanitizer instead, ' +
          'so formatting survives but scripts and event handlers are removed.',
      };
    }
    return { kind: 'no_safe_fix', reason: 'No bypassSecurityTrustHtml(...) call was found in the flagged statement.' };
  },
};

// ---------------------------------------------------------------------------
// Razor: @Html.Raw(value)
// ---------------------------------------------------------------------------

const RAZOR_RAW = /@Html\.Raw\s*\(/g;

export const razorEncode: FixStrategy = {
  id: 'razor-encode',
  title: 'Let Razor encode the value',
  vulnClasses: ['razor-raw-html'],
  traits: { addsHelper: false, rejectsInput: false, keepsHtml: false, strictness: 2 },
  appliesTo: (ctx) => ctx.language === 'cshtml' || ctx.language === 'html',
  propose(ctx): StrategyOutcome {
    const src = ctx.content;
    const text = src.slice(ctx.scope.start, ctx.scope.end);
    RAZOR_RAW.lastIndex = 0;
    for (let m = RAZOR_RAW.exec(text); m; m = RAZOR_RAW.exec(text)) {
      const start = ctx.scope.start + m.index;
      const call = callArguments(src, start + m[0].length - 1, ctx.scope.end);
      if (!call || ctx.match.start > call.close) continue;
      if (call.args.length !== 1) continue;
      const arg = src.slice(call.args[0].start, call.args[0].end);
      return {
        kind: 'fix',
        edits: [{ start, end: call.close + 1, text: `@(${arg})` }],
        helpers: [],
        summary: `@Html.Raw(${arg}) → @(${arg}).`,
        whySafer:
          'Html.Raw writes the string into the page without encoding, so HTML in the value executes. ' +
          'A plain @(...) expression is HTML-encoded by Razor, so the value is shown as text.',
      };
    }
    return { kind: 'no_safe_fix', reason: 'No @Html.Raw(...) call was found in the flagged markup.' };
  },
};
