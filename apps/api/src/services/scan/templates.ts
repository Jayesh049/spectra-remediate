/**
 * Server-side templates: the places a template writes a value out without escaping it (added 28 Sep 2026).
 *
 * Every template language escapes what it outputs by default, and each has one spelling that does
 * not: EJS `<%- %>`, Pug `!{ }` and `!=`, Handlebars and Mustache `{{{ }}}`, Nunjucks `| safe`, Razor
 * `@Html.Raw(...)`, Blazor `(MarkupString)`, Blade `{!! !!}`, ERB `<%== %>` / `raw(`. What reaches a
 * template is whatever the handler passed it, often from the database, so these are pattern rules:
 * a variable written out unescaped is reported, a literal, a partial or a layout's `body` is not.
 *
 * Fixtures live under test/fixtures/templates.
 */
import type { RawFinding } from './sast';
import type { ScanRule } from './rules/types';
import type { ScanLanguage } from './tokenize';

const INJECTION = 'A05:2025 - Injection';

interface TemplateSyntax {
  /** Shown in the coverage report. */
  name: string;
  extension: RegExp;
  rule: ScanRule;
  /** The language whose reader normalises a finding's line for its fingerprint. */
  language: ScanLanguage;
}

/** Values that are meant to be written out unescaped: a layout's rendered body, a partial. */
const NODE_SAFE_OUTPUT = /^(?:body|yield|>.*|[`'"][^`'"]*[`'"]|\d+)$|^(?:include|partial|contentFor|defineContent|block)\s*\(/;
const RAZOR_SAFE_OUTPUT = /^(?:"[^"]*"|@"[^"]*"|(?:Json|JsonSerializer|System\.Text\.Json\.JsonSerializer)\s*\.\s*Serialize\s*\(|\d+)/;

const NODE_RULE: ScanRule = {
  id: 'aise.javascript.xss.template-unescaped',
  languages: ['js'],
  mode: 'pattern',
  cwe: [79],
  owasp: [INJECTION],
  severity: 'high',
  confidence: 'medium',
  likelihood: 'medium',
  impact: 'medium',
  frameworks: ['ejs', 'pug', 'handlebars', 'mustache', 'nunjucks', 'express'],
  title: 'Template writes a value out without escaping it',
  message:
    'The template outputs this value as raw HTML instead of escaping it. If it holds anything a user wrote, a script tag in it runs in the browser of whoever views the page.',
  remediation: 'Use the escaping form (EJS <%= %>, Pug #{ } or =, Handlebars {{ }}), or sanitise the HTML with DOMPurify or sanitize-html before passing it to the template.',
  sinks: [
    { re: /<%-\s*([\s\S]*?)\s*-?%>/, focus: 'match', label: 'sink: EJS <%- %>' },
    { re: /!\{([^}]*)\}/, focus: 'match', label: 'sink: Pug !{ }' },
    { re: /^[ \t]*[\w.#:-]*(?:\([^)\n]*\))?!=[ \t]*(.+)$/m, focus: 'match', label: 'sink: Pug !=' },
    { re: /\{\{\{\s*([^}]*?)\s*\}\}\}/, focus: 'match', label: 'sink: Handlebars {{{ }}}' },
    { re: /\{\{&\s*([^}]*?)\s*\}\}/, focus: 'match', label: 'sink: Mustache {{& }}' },
    { re: /\{\{\s*([^}|]*?)\s*\|\s*safe\s*\}\}/, focus: 'match', label: 'sink: Nunjucks | safe' },
  ],
};

const RAZOR_RULE: ScanRule = {
  id: 'aise.csharp.xss.razor-raw',
  languages: ['csharp'],
  mode: 'pattern',
  cwe: [79],
  owasp: [INJECTION],
  severity: 'high',
  confidence: 'medium',
  likelihood: 'medium',
  impact: 'medium',
  frameworks: ['asp.net core', 'razor', 'blazor'],
  title: 'Razor writes a value out without encoding it',
  message:
    'Html.Raw, HtmlString and MarkupString tell Razor the value is already safe HTML, so it is written out as it is. If it holds anything a user wrote, a script in it runs in the page.',
  remediation: 'Let Razor encode the value (@Model.Value), or sanitise the HTML with a library such as HtmlSanitizer before wrapping it in Html.Raw or MarkupString.',
  sinks: [
    { re: /@?Html\s*\.\s*Raw\s*\(/, focus: 0, label: 'sink: Html.Raw' },
    { re: /\bnew\s+(?:HtmlString|MarkupString)\s*\(/, focus: 0, label: 'sink: HtmlString' },
    { re: /\(\s*MarkupString\s*\)\s*([\w@.]+(?:\[[^\]]*\])?)/, focus: 'match', label: 'sink: (MarkupString)' },
  ],
};

const BLADE_SAFE_OUTPUT = /^(?:['"][^'"]*['"]|\d+|\$?(?:slot|component|errors|message|status)\b)/;
const ERB_SAFE_OUTPUT = /^(?:['"][^'"]*['"]|\d+|yield(?:\s|\()|content_for|render\b|javascript_include_tag|stylesheet_link_tag)/;

const BLADE_RULE: ScanRule = {
  id: 'aise.php.xss.blade-raw',
  languages: ['php'],
  mode: 'pattern',
  cwe: [79],
  owasp: [INJECTION],
  severity: 'high',
  confidence: 'medium',
  likelihood: 'medium',
  impact: 'medium',
  frameworks: ['laravel', 'blade'],
  title: 'Blade writes a value out without escaping it',
  message:
    'Blade {!! !!} outputs raw HTML. If the value holds anything a user wrote, a script tag in it runs in the browser of whoever views the page.',
  remediation: 'Use {{ $value }} (escaped) or sanitise HTML before unescaped output.',
  sinks: [{ re: /\{!!\s*([\s\S]*?)\s*!!\}/, focus: 'match', label: 'sink: Blade {!! !!}' }],
};

const ERB_RULE: ScanRule = {
  id: 'aise.ruby.xss.erb-raw',
  languages: ['ruby'],
  mode: 'pattern',
  cwe: [79],
  owasp: [INJECTION],
  severity: 'high',
  confidence: 'medium',
  likelihood: 'medium',
  impact: 'medium',
  frameworks: ['rails', 'erb'],
  title: 'ERB writes a value out without escaping it',
  message:
    'ERB <%== %> or raw() outputs HTML without escaping. If the value holds anything a user wrote, a script tag in it runs in the browser of whoever views the page.',
  remediation: 'Use <%= %> (escaped) or sanitize with sanitize/loofah before raw output.',
  sinks: [
    { re: /<%==\s*([\s\S]*?)\s*-?%>/, focus: 'match', label: 'sink: ERB <%== %>' },
    { re: /\braw\s*\(\s*([^)]+)\s*\)/, focus: 'match', label: 'sink: raw()' },
    { re: /\.html_safe\b/, focus: 'match', label: 'sink: .html_safe' },
  ],
};

const SYNTAXES: readonly TemplateSyntax[] = [
  { name: 'EJS', extension: /\.ejs$/i, rule: NODE_RULE, language: 'js' },
  { name: 'Pug', extension: /\.(?:pug|jade)$/i, rule: NODE_RULE, language: 'js' },
  { name: 'Handlebars', extension: /\.(?:hbs|handlebars|mustache)$/i, rule: NODE_RULE, language: 'js' },
  { name: 'Nunjucks', extension: /\.(?:njk|nunjucks)$/i, rule: NODE_RULE, language: 'js' },
  { name: 'Razor', extension: /\.(?:cshtml|razor)$/i, rule: RAZOR_RULE, language: 'csharp' },
  { name: 'Blade', extension: /\.blade\.php$/i, rule: BLADE_RULE, language: 'php' },
  { name: 'ERB', extension: /\.erb$/i, rule: ERB_RULE, language: 'ruby' },
];

/** The template rules, for the rule lint and the catalogue. */
export const TEMPLATE_RULES: readonly ScanRule[] = [NODE_RULE, RAZOR_RULE, BLADE_RULE, ERB_RULE];

/** The template language of a file, or null when it is not one we read. */
export function templateOf(path: string): { name: string } | null {
  const syntax = SYNTAXES.find((s) => s.extension.test(path));
  return syntax ? { name: syntax.name } : null;
}

/** Every unescaped output of a variable in one template file. */
export function scanTemplate(path: string, source: string): RawFinding[] {
  const syntax = SYNTAXES.find((s) => s.extension.test(path));
  if (!syntax) return [];
  const { rule } = syntax;
  const findings: RawFinding[] = [];
  const lines = source.split('\n');

  for (const sink of rule.sinks) {
    const re = new RegExp(sink.re.source, `${sink.re.flags.replace('g', '')}g`);
    for (const match of source.matchAll(re)) {
      const at = match.index ?? 0;
      const expression = (sink.focus === 'match' ? match[1] ?? match[0] ?? '' : argumentAt(source, at + match[0].length)).trim();
      const safe =
        syntax.rule === RAZOR_RULE
          ? RAZOR_SAFE_OUTPUT
          : syntax.rule === BLADE_RULE
            ? BLADE_SAFE_OUTPUT
            : syntax.rule === ERB_RULE
              ? ERB_SAFE_OUTPUT
              : NODE_SAFE_OUTPUT;
      // .html_safe has no capture group — treat the matched call site as the expression.
      if (sink.label === 'sink: .html_safe') {
        /* always report unless on a string literal receiver handled below */
      } else if (!expression || safe.test(expression)) continue;
      if (sink.label === 'sink: .html_safe' && /['"`][^'"`]*['"`]\s*\.\s*html_safe/.test(match[0])) continue;

      const line = source.slice(0, at).split('\n').length;
      const col = at - source.lastIndexOf('\n', at - 1);
      findings.push({
        kind: 'sast',
        tool: 'aise-rules',
        ruleId: rule.id,
        title: rule.title,
        message: rule.message,
        severity: rule.severity,
        confidence: rule.confidence,
        cwe: [...rule.cwe],
        owasp: [...rule.owasp],
        remediation: rule.remediation,
        language: syntax.language,
        location: { path, startLine: line, startCol: col, endLine: line, endCol: col + match[0].length },
        snippet: (lines[line - 1] ?? '').trimEnd(),
        trace: [{ path, line, label: sink.label }],
        extra: { sink: sink.label, via: null, framework: rule.frameworks, template: syntax.name, value: expression.slice(0, 120) },
      });
    }
  }
  return findings;
}

/** The text inside the brackets that open at `from`, for `Html.Raw(` and friends. */
function argumentAt(source: string, from: number): string {
  let depth = 1;
  let quote: string | null = null;
  for (let i = from; i < source.length; i++) {
    const ch = source[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '(') depth += 1;
    else if (ch === ')' && --depth === 0) return source.slice(from, i);
  }
  return '';
}
