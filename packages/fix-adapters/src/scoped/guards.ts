import { diffLines } from 'diff';
import type * as TS from 'typescript';
import { IntervalSet } from './intervals';
import { isScriptLanguage } from './language';
import { lexMasks, maskAt } from './lexer';
import type { CodeScope, GuardVerdict, Language } from './types';

/** Everything a guard needs to judge one composed file. */
export interface FileCheck {
  filePath: string;
  language: Language;
  original: string;
  fixed: string;
  scopes: readonly CodeScope[];
  /** Lines of the fixed file occupied by inserted helpers, if any. */
  helperBlock: { startLine: number; endLine: number } | null;
}

/** Chain of responsibility: the first failing guard vetoes the proposal. */
export interface FileGuard {
  readonly name: string;
  check(input: FileCheck): GuardVerdict;
}

let tsModule: typeof TS | null = null;
/** Loaded on first use: the compiler is large and only needed once fixes are generated. */
function typescript(): typeof TS {
  if (!tsModule) tsModule = require('typescript') as typeof TS;
  return tsModule;
}

const pass = (guard: string): GuardVerdict => ({ ok: true, guard });
const fail = (guard: string, reason: string): GuardVerdict => ({ ok: false, guard, reason });

/**
 * No existing line outside a flagged scope may be removed or changed, and lines
 * may only be added inside a scope or inside the declared helper block.
 */
export const scopeGuard: FileGuard = {
  name: 'scope',
  check({ original, fixed, scopes, helperBlock }) {
    const inScope = new IntervalSet(scopes.map((s) => [s.startLine, s.endLine] as const));
    // One line of slack either side: the line differ may pair the block's blank separator differently.
    const inHelper = helperBlock
      ? new IntervalSet([[helperBlock.startLine - 1, helperBlock.endLine + 1] as const])
      : null;

    let oldLine = 1;
    let newLine = 1;
    let replacingInScope = false;

    for (const part of diffLines(original, fixed)) {
      const count = part.count ?? countLines(part.value);
      if (part.removed) {
        for (let l = oldLine; l < oldLine + count; l++) {
          if (!inScope.contains(l)) return fail('scope', `line ${l} would change, but it is outside the flagged scope`);
        }
        oldLine += count;
        replacingInScope = true;
        continue;
      }
      if (part.added) {
        const insideScope =
          replacingInScope || inScope.contains(oldLine - 1) || inScope.contains(oldLine);
        if (!insideScope) {
          for (let l = newLine; l < newLine + count; l++) {
            if (!inHelper?.contains(l)) {
              return fail('scope', `line ${l} of the fixed file is added outside the flagged scope`);
            }
          }
        }
        newLine += count;
        replacingInScope = false;
        continue;
      }
      oldLine += count;
      newLine += count;
      replacingInScope = false;
    }
    return pass('scope');
  },
};

/** The fix must not introduce syntax errors (or, for C#/markup, unbalance brackets). */
export const parseGuard: FileGuard = {
  name: 'parse',
  check({ language, original, fixed }) {
    if (isScriptLanguage(language)) {
      const before = syntaxErrors(original, language);
      const after = syntaxErrors(fixed, language);
      return after > before
        ? fail('parse', `the fix would introduce ${after - before} syntax error(s)`)
        : pass('parse');
    }
    if (language === 'cs' || language === 'html' || language === 'cshtml') {
      return bracketBalance(original, language) === bracketBalance(fixed, language)
        ? pass('parse')
        : fail('parse', 'the fix would change bracket balance');
    }
    if (language === 'config') {
      // A configuration fix changes an attribute value, never the markup around it; or, for a
      // protection that is missing, it only adds: new balanced elements, new attributes on an
      // element, or children inside an element that had none. Every existing tag stays as it was.
      // The caller still checks the fixed file is well-formed XML with a real parser.
      if (markupCounts(original) === markupCounts(fixed)) return pass('parse');
      const additive = onlyAddsMarkup(original, fixed);
      return additive === null ? pass('parse') : fail('parse', `the fix would change the XML markup, not only add to it: ${additive}`);
    }
    return pass('parse');
  },
};

/** Exported names, parameter counts and CommonJS export keys must be identical. */
export const exportsGuard: FileGuard = {
  name: 'exports',
  check({ language, original, fixed }) {
    if (!isScriptLanguage(language)) return pass('exports');
    const before = exportSignature(original, language);
    const after = exportSignature(fixed, language);
    return before === after
      ? pass('exports')
      : fail('exports', `the public interface would change (${before || 'none'} → ${after || 'none'})`);
  },
};

export const DEFAULT_GUARDS: readonly FileGuard[] = [scopeGuard, parseGuard, exportsGuard];

export function runGuards(input: FileCheck, guards: readonly FileGuard[] = DEFAULT_GUARDS): GuardVerdict {
  for (const guard of guards) {
    const verdict = guard.check(input);
    if (!verdict.ok) return verdict;
  }
  return pass('all');
}

function countLines(value: string): number {
  if (!value) return 0;
  const parts = value.split('\n').length;
  return value.endsWith('\n') ? parts - 1 : parts;
}

function syntaxErrors(text: string, language: 'js' | 'jsx' | 'ts' | 'tsx'): number {
  const ts = typescript();
  const out = ts.transpileModule(text, {
    fileName: `check.${language}`,
    reportDiagnostics: true,
    compilerOptions: {
      allowJs: true,
      jsx: ts.JsxEmit.Preserve,
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.ESNext,
    },
  });
  return (out.diagnostics ?? []).filter((d) => d.category === ts.DiagnosticCategory.Error).length;
}

/** How many of each markup character an XML file has: tags, and the quotes around attribute values. */
const TAG = /<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<[^>]*>/g;

const START_TAG = /^<([\w:.-]+)((?:\s+[\w:.-]+\s*=\s*(?:"[^"<>]*"|'[^'<>]*'))*)\s*(\/?)>$/;

/** The element name, attribute names in order, and whether the start tag closes itself. */
function startTag(tag: string): { name: string; attributes: string[]; selfClosing: boolean } | null {
  const m = START_TAG.exec(tag);
  if (!m) return null;
  return { name: m[1], attributes: [...m[2].matchAll(/([\w:.-]+)\s*=/g)].map((a) => a[1].toLowerCase()), selfClosing: m[3] === '/' };
}

/**
 * How a fixed tag relates to the original one it stands for, or null when it does not: the same
 * element keeps every attribute it had (a value may change, as a setting fix does), may gain new
 * ones, and a self-closing element may be opened to take children ("<a />" became "<a>").
 */
function tagRelation(orig: string, next: string): 'same' | 'extended' | 'opened' | null {
  if (orig === next) return 'same';
  const a = startTag(orig);
  const b = startTag(next);
  if (!a || !b || a.name !== b.name) return null;
  let at = 0;
  for (const attribute of a.attributes) {
    at = b.attributes.indexOf(attribute, at);
    if (at < 0) return null;
    at += 1;
  }
  if (a.selfClosing === b.selfClosing) return 'extended';
  return a.selfClosing && !b.selfClosing ? 'opened' : null;
}

const tagName = (tag: string) => /^<\/?([\w:.-]+)/.exec(tag)?.[1]?.toLowerCase() ?? '';

/**
 * Null when `fixed` keeps every tag of `original` in order (unchanged, given attributes, or opened)
 * and every tag it adds belongs to a balanced element; otherwise what broke the rule.
 */
function onlyAddsMarkup(original: string, fixed: string): string | null {
  const before = original.match(TAG) ?? [];
  const after = fixed.match(TAG) ?? [];
  const stack: string[] = [];
  let i = 0;
  for (const tag of after) {
    const relation = i < before.length ? tagRelation(before[i], tag) : null;
    if (relation) {
      if (relation === 'opened') stack.push(tagName(tag));
      i += 1;
      continue;
    }
    // An added tag: comments and self-closing elements stand alone; others must pair up.
    if (tag.startsWith('<!--') || tag.startsWith('<?') || /\/>$/.test(tag)) continue;
    if (tag.startsWith('</')) {
      if (stack.pop() !== tagName(tag)) return `${tag} closes an element the fix did not open`;
    } else {
      stack.push(tagName(tag));
    }
  }
  if (i < before.length) return `${before[i]} was changed or removed`;
  if (stack.length) return `<${stack[stack.length - 1]}> is opened and never closed`;
  return null;
}

function markupCounts(text: string): string {
  const count = (ch: string) => text.split(ch).length - 1;
  return ['<', '>', '"', "'", '='].map(count).join(',');
}

function bracketBalance(text: string, language: Language): string {
  const masks = lexMasks(text, language);
  let paren = 0;
  let square = 0;
  let curly = 0;
  for (let i = 0; i < text.length; i++) {
    const m = maskAt(masks, i);
    if (m) {
      i = m.end - 1;
      continue;
    }
    const c = text[i];
    if (c === '(') paren += 1;
    else if (c === ')') paren -= 1;
    else if (c === '[') square += 1;
    else if (c === ']') square -= 1;
    else if (c === '{') curly += 1;
    else if (c === '}') curly -= 1;
  }
  return `${paren},${square},${curly}`;
}

function exportSignature(text: string, language: 'js' | 'jsx' | 'ts' | 'tsx'): string {
  const ts = typescript();
  const kinds = { js: ts.ScriptKind.JS, jsx: ts.ScriptKind.JSX, ts: ts.ScriptKind.TS, tsx: ts.ScriptKind.TSX };
  const sf = ts.createSourceFile(`sig.${language}`, text, ts.ScriptTarget.Latest, false, kinds[language]);
  const exported = (node: TS.Node) =>
    ts.canHaveModifiers(node) && (ts.getModifiers(node) ?? []).some((m) => m.kind === ts.SyntaxKind.ExportKeyword);

  const sig: string[] = [];
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && exported(st)) {
      sig.push(`fn ${st.name?.text ?? 'default'}/${st.parameters.length}`);
    } else if (ts.isClassDeclaration(st) && exported(st)) {
      const members = st.members
        .map((m) => {
          if (ts.isConstructorDeclaration(m)) return `ctor/${m.parameters.length}`;
          if (ts.isMethodDeclaration(m)) return `method ${m.name.getText(sf)}/${m.parameters.length}`;
          if (ts.isPropertyDeclaration(m)) return `prop ${m.name.getText(sf)}`;
          return null;
        })
        .filter((m): m is string => m !== null);
      sig.push(`class ${st.name?.text ?? 'default'}{${members.join(',')}}`);
    } else if (ts.isVariableStatement(st) && exported(st)) {
      for (const d of st.declarationList.declarations) sig.push(`var ${d.name.getText(sf)}`);
    } else if (ts.isExportDeclaration(st) || ts.isExportAssignment(st)) {
      sig.push(`export ${st.getText(sf).replace(/\s+/g, ' ')}`);
    } else if (
      ts.isExpressionStatement(st) &&
      ts.isBinaryExpression(st.expression) &&
      st.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken
    ) {
      const left = st.expression.left.getText(sf);
      if (left === 'module.exports' || left.startsWith('module.exports.') || left.startsWith('exports.')) {
        const right = st.expression.right;
        const keys = ts.isObjectLiteralExpression(right)
          ? right.properties.map((p) => p.name?.getText(sf) ?? '...').join(',')
          : '';
        sig.push(`cjs ${left}${keys ? `{${keys}}` : ''}`);
      }
    }
  }
  return sig.sort().join('; ');
}
