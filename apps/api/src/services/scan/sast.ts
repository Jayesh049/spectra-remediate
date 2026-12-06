/**
 * Running the rule pack over a repository (Phase 1, WP-1.2).
 *
 * One pass per file: split it into statements, work out which variables hold untrusted data, then
 * ask each rule whether any of its sinks is reached. A rule in `taint` mode only reports when the
 * dangerous value can be traced to something an attacker controls; a rule in `pattern` mode reports
 * the call itself, because some calls are dangerous whatever reaches them.
 */
import { DEFAULT_LIMITS, type IngestLimits } from './limits';
import { rulesFor } from './rules/catalog';
import type { ScanRule, SinkSpec } from './rules/types';
import {
  callTextAt,
  identifiersIn,
  isSafeName,
  isConstructed,
  isSanitised,
  isTainted,
  isTaintedStrict,
  scopeChain,
  scriptReferences,
  splitArguments,
  statementsOf,
  trackTaint,
  ProjectAnalysis,
  type ExtraSources,
  type ProjectContext,
  type Statement,
} from './taint';
import YAML from 'yaml';
import { isPhase1Language, languageOfPath, meaningfulTokens, tokenize, type ScanLanguage } from './tokenize';
import { builtParts, callAt } from './structure';
import { ProjectIndex, type FunctionRef } from './project';
import { expandPhpSameScopeIncludes } from './phpIncludes';
import { scanTemplate, templateOf } from './templates';
import { scanSqlScript, sqlScriptOf } from './sqlScripts';
import { aiConfigOf, scanAiCodeArtifacts, scanAiConfig } from './rules/aiSecurity';
import { infraOf, scanInfra } from './infra';
import { isPhase1bLanguage } from './lexers';

export interface TraceStep {
  path: string;
  line: number;
  label: string;
}

export interface RawFinding {
  kind: 'sast' | 'secret' | 'dependency' | 'hygiene';
  tool: string;
  ruleId: string;
  title: string;
  message: string;
  severity: ScanRule['severity'];
  confidence: ScanRule['confidence'];
  cwe: number[];
  owasp: string[];
  remediation: string;
  language: ScanLanguage | null;
  location: { path: string; startLine: number; startCol: number; endLine: number; endCol: number };
  snippet: string;
  trace: TraceStep[];
  extra: Record<string, unknown>;
}

export interface SastResult {
  findings: RawFinding[];
  stats: { files: number; skipped: number; bytes: number; durationMs: number; rules: number };
}

/** Words that appear in an HTML sink without being the value: JSX plumbing, mostly. */
const KNOWN_SAFE_NAMES = new Set(['__html', 'undefined', 'null']);

function positionOf(source: string, offset: number): { line: number; col: number } {
  let line = 1;
  let lastBreak = -1;
  for (let i = 0; i < offset && i < source.length; i++) {
    if (source[i] === '\n') {
      line += 1;
      lastBreak = i;
    }
  }
  return { line, col: offset - lastBreak };
}

function snippetOf(source: string, line: number, radius = 2): string {
  const lines = source.split('\n');
  const from = Math.max(0, line - 1 - radius);
  const to = Math.min(lines.length, line + radius);
  return lines.slice(from, to).join('\n');
}

/**
 * The expression a sink acts on: one argument, or the right-hand side of an assignment.
 *
 * Read from the whole file rather than from the statement, because a call whose arguments contain
 * an object literal or a callback runs past the end of the statement it started in.
 */
function focusedExpression(
  source: string,
  offset: number,
  sink: SinkSpec,
  statementEnd: number,
  language: ScanLanguage,
  matched: string
): { expression: string; callText: string } | null {
  if (sink.focus === 'match') return { expression: matched, callText: matched };
  if (sink.focus === 'rhs') {
    const equals = source.indexOf('=', offset);
    if (equals < 0) return null;
    // A JSX attribute, `dangerouslySetInnerHTML={{ __html: bio }}`: the value is the braces, not the
    // rest of the component.
    const braced = isScriptLanguage(language) ? bracedValueAt(source, equals + 1) : null;
    if (braced) return { expression: source.slice(braced[0] + 1, braced[1]).trim(), callText: source.slice(offset, braced[1] + 1) };
    const lineEnd = source.indexOf('\n', equals);
    const end = Math.max(statementEnd, lineEnd < 0 ? source.length : lineEnd);
    const expression = source.slice(equals + 1, end).trim().replace(/;$/, '');
    return { expression, callText: source.slice(offset, end) };
  }

  // Phase 1b languages read the call from tokens: a C# verbatim string or a Kotlin template can hold
  // quotes and brackets that a character scan would miscount.
  let callText: string;
  let args: string[];
  if (!isPhase1Language(language)) {
    const call = callAt(source, offset, language, statementEnd);
    if (!call) return null;
    ({ callText, args } = call);
  } else {
    callText = callTextAt(source, offset);
    args = splitArguments(callText);
  }

  if (sink.focus === 'call') return { expression: callText, callText };
  if (sink.focus === 'any') return args.length ? { expression: args.join(', '), callText } : null;
  const expression = args[sink.focus];
  if (expression === undefined) return null;
  return { expression, callText };
}

/** A value placed straight after an SQL operator, with no quote around it: `id = $id`, `= " . $id`. */
const UNQUOTED_VALUE = /(?:=|<>|<|>|\bLIKE|\bIN\s*\(|\bLIMIT|\bOFFSET|\bBY)\s*(?:\{?\$\w+|["']\s*\.\s*\$|"\s*\+)/i;

/**
 * Does `text` carry something that makes the value safe for this rule? An escaper that only works
 * inside quotes (mysqli_real_escape_string) does not count when the value is placed unquoted.
 */
function clearedBy(rule: ScanRule, text: string, expression: string, language: ScanLanguage): boolean {
  if (!isSanitised(text, language, rule.sanitisers ?? [])) return false;
  const quoted = rule.quotedSanitisers ?? [];
  if (!quoted.length || !quoted.some((re) => re.test(text))) return true;
  // Cleared by something that does not depend on quotes (intval, a cast, PDO::quote): safe anywhere.
  const others = (rule.sanitisers ?? []).filter((re) => !quoted.some((q) => q.source === re.source));
  if (isSanitised(text, language, others)) return true;
  return !UNQUOTED_VALUE.test(`${expression} ${text}`);
}

/**
 * A value built from pieces is safe only when every piece carrying the input is: in
 * `"cp #{path} bak#{Time.now.to_i}"` the `.to_i` makes the timestamp safe, not the path.
 * JavaScript and Python keep their Phase 1 behaviour, where a sanitiser anywhere clears the value.
 */
function everyTaintedPartCleared(
  rule: ScanRule,
  expression: string,
  statement: Statement,
  taint: ReturnType<typeof trackTaint>,
  language: ScanLanguage
): boolean {
  if (!isPhase1bLanguage(language)) return true;
  const parts = builtParts(expression, language);
  if (!parts) return true;
  return parts.every((part) => !isTainted(part, statement, taint, language).tainted || clearedBy(rule, part, expression, language));
}

/**
 * A value fixed in the code: a literal, a literal run through an encoder, a zero-filled buffer, or an
 * Angular `environment.x`, which is compiled into the bundle every visitor downloads.
 */
const LITERAL = String.raw`(?:@?\$?[bBrRuU]{0,2}["'\x60][^"'\x60]*["'\x60])`;
const FIXED_VALUE = new RegExp(
  [
    String.raw`^${LITERAL}$`,
    String.raw`^environment\s*\.\s*\w+$`,
    // Zero-filled: Buffer.alloc(16), new byte[16], new Uint8Array(16), Python bytes(16), b"\x00" * 16.
    String.raw`^(?:Buffer\s*\.\s*alloc|new\s+(?:Uint8Array|byte\s*\[)|new\s+byte\s*\[|bytes|bytearray|ByteArray)\s*[\(\[]?\s*\d+\s*[\)\]]?(?:\s*\{\s*\})?$`,
    String.raw`^${LITERAL}\s*\*\s*\d+$`,
    // Go: []byte("k") / []byte(`k`) used as a fixed key or IV.
    String.raw`^\[\s*\]\s*byte\s*\(\s*${LITERAL}\s*\)$`,
    // Buffer.from('k'), CryptoJS.enc.Utf8.parse('k' or environment.k), Encoding.UTF8.GetBytes("k"),
    // Convert.FromBase64String("k"), new TextEncoder().encode('k'), bytes("k", "utf-8"), bytes.fromhex("..."),
    // base64.b64decode("..."), Base64.getDecoder().decode("..."), DatatypeConverter.parseHexBinary("...").
    String.raw`^(?:Buffer\s*\.\s*from|CryptoJS\s*\.\s*enc\s*\.\s*\w+\s*\.\s*parse|(?:System\s*\.\s*Text\s*\.\s*)?Encoding\s*\.\s*\w+\s*\.\s*GetBytes|Convert\s*\.\s*FromBase64String|new\s+TextEncoder\s*\(\s*\)\s*\.\s*encode|bytes(?:\s*\.\s*fromhex)?|bytearray|(?:base64\s*\.\s*)?(?:b64decode|urlsafe_b64decode|b32decode)|(?:java\s*\.\s*util\s*\.\s*)?Base64\s*\.\s*get(?:Url|Mime)?Decoder\s*\(\s*\)\s*\.\s*decode|(?:javax\s*\.\s*xml\s*\.\s*bind\s*\.\s*)?DatatypeConverter\s*\.\s*parse(?:HexBinary|Base64Binary)|Hex\s*\.\s*decodeHex)\s*\(\s*(?:${LITERAL}|environment\s*\.\s*\w+)\s*(?:,\s*["'\x60][\w-]+["'\x60]\s*)?\)$`,
    // Java and Kotlin "k".getBytes(...) / .toByteArray(), Python "k".encode(...): the literal itself.
    String.raw`^${LITERAL}\s*\.\s*(?:getBytes|toByteArray|encode|toCharArray)\s*\([^()]*\)$`,
  ].join('|')
);

/**
 * What a name was last given before a statement, or null when it was not assigned where the statement
 * can see. `property` answers what a key is set to in the project's `.properties` and config YAML files.
 */
export type ValueOf = ((name: string, statement: Statement) => string | null) & { property?: (key: string) => string | undefined };

/** `props.getProperty("cryptoAlg1", "DES/ECB/PKCS5Padding")`: the key read. */
const GET_PROPERTY = /\bgetProperty\s*\(\s*"([^"]+)"/;

/**
 * A `getProperty("key", "default")` call stands for the value the project's properties give that key,
 * when they give one: the default in the code is only used when they do not.
 */
function withProperty(value: string, valueOf: ValueOf): string {
  const key = GET_PROPERTY.exec(value)?.[1];
  const configured = key === undefined ? undefined : valueOf.property?.(key);
  return configured === undefined ? value : JSON.stringify(configured);
}

/** A plain name, a field (`this.key`, `self.key`) or a constant: something an assignment can give a value. */
const ASSIGNABLE_NAME = /^(?:(?:this|self)\s*\.\s*)?[A-Za-z_$][\w$]*$/;

/**
 * The value an expression stands for, followed back through at most three names: the expression
 * itself, then what the name was last given, and so on. `Cipher.getInstance(algorithm)` then sees
 * `algorithm = props.getProperty("cryptoAlg1", "DESede/ECB/PKCS5Padding")`.
 */
export function valuesOf(expression: string, statement: Statement, valueOf: ValueOf): string[] {
  let value = withProperty(expression.trim().replace(/;$/, ''), valueOf);
  const values = [value];
  for (let hop = 0; hop < 3; hop++) {
    if (!ASSIGNABLE_NAME.test(value)) break;
    const next = valueOf(value.replace(/\s+/g, ''), statement);
    if (!next || next.trim() === value) break;
    value = withProperty(next.trim().replace(/;$/, ''), valueOf);
    values.push(value);
  }
  return values;
}

/**
 * Is this value fixed in the code? Either directly, or through names (`key`, `this.key`, `Key`)
 * whose last assignment the statement can see is fixed: `var key = CryptoJS.enc.Utf8.parse(environment.encKey)`.
 * A parameter has no assignment, so it is never fixed, whatever another function calls its `key`.
 */
export function isHardcoded(expression: string, statement: Statement, valueOf: ValueOf): boolean {
  return valuesOf(expression, statement, valueOf).some((value) => FIXED_VALUE.test(value));
}

/**
 * `const key = ...`, `private static readonly byte[] Key = ...`, `key: string = ...`, `this.key = ...`,
 * Kotlin `val key = ...`, Python `self.key = ...`.
 */
const SIMPLE_ASSIGNMENT =
  /^(?:export\s+)?(?:(?:const|let|var|val|readonly|private|public|protected|internal|static|final)\s+)*(?:[\w<>\[\],.?]+\s+)?((?:(?:this|self)\s*\.\s*)?[A-Za-z_$][\w$]*)\s*(?::\s*[\w<>\[\].|]+\s*)?=(?![=>])\s*([\s\S]+?);?\s*$/;

/** A buffer filled with random bytes in place: SecureRandom.nextBytes, getRandomValues, RandomNumberGenerator.Fill. */
const RANDOM_FILL = /\b(?:nextBytes|getRandomValues|randomFillSync|randomFill|Fill|GetBytes|GetNonZeroBytes|readinto)\s*\(\s*(?:[\w$.]+\s*,\s*)?([A-Za-z_$][\w$]*)\s*[,)]/;

/**
 * Where each name is assigned, per scope and in order, built once per file on first use. A field
 * written as `this.key` or `self.key`, or declared on the class, is seen from every method.
 */
function valueResolver(statements: readonly Statement[], properties?: ReadonlyMap<string, string>): ValueOf {
  let byScope: Map<number, Array<{ name: string; at: number; value: string }>> | null = null;
  let fields: Map<string, string> | null = null;
  // Buffers filled by a random generator after they were made: `byte[] iv = new byte[16]` then
  // `random.nextBytes(iv)` is not a fixed IV.
  let filled: Array<{ name: string; at: number }> | null = null;
  const field = (name: string) => name.replace(/^(?:this|self)\./, '');
  const build = () => {
    byScope = new Map();
    fields = new Map();
    filled = [];
    for (const statement of statements) {
      const fill = RANDOM_FILL.exec(statement.text);
      if (fill) filled.push({ name: fill[1], at: statement.start });
      const m = SIMPLE_ASSIGNMENT.exec(statement.text.trim());
      if (!m) continue;
      const name = m[1].replace(/\s+/g, '');
      const list = byScope.get(statement.scope) ?? [];
      list.push({ name: field(name), at: statement.start, value: m[2] });
      byScope.set(statement.scope, list);
      if (!fields.has(field(name))) fields.set(field(name), m[2]);
    }
  };
  const resolve: ValueOf = (name, statement) => {
    if (!byScope) build();
    const plain = field(name);
    const isField = plain !== name;
    if (!isField) {
      for (const scope of scopeChain(statement)) {
        const found = (byScope!.get(scope) ?? []).filter((a) => a.name === plain && a.at < statement.start).pop();
        if (found && filled!.some((f) => f.name === plain && f.at > found.at && f.at < statement.start)) return null;
        if (found) return found.value;
      }
    }
    return isField || /^[A-Z]/.test(plain) ? fields!.get(plain) ?? null : null;
  };
  resolve.property = (key) => properties?.get(key);
  return resolve;
}

const SPRING_YAML = /(?:^|[/\\])(?:application|bootstrap)(?:-[^/\\]+)?\.ya?ml$/i;

function isConfigYaml(path: string): boolean {
  return SPRING_YAML.test(path) || /(?:^|[/\\])(?:config|resources)[/\\][^/\\]+\.ya?ml$/i.test(path);
}

/**
 * Every `key=value` (or `key: value`) in the project's `.properties` files, plus flattened keys from
 * config YAML (`application*.yml`, `bootstrap*.yml`, and YAML under `config/` or `resources/`). Java code
 * often reads its algorithm from config, and the value there, not the default written in the code, is what runs.
 * `.properties` overrides the same key from YAML, matching Spring Boot.
 */
export function propertiesOf(files: Record<string, string>): Map<string, string> {
  const fromYaml = new Map<string, string>();
  const fromProperties = new Map<string, string>();
  for (const [path, source] of Object.entries(files)) {
    if (isConfigYaml(path)) flattenYamlScalars(source, fromYaml);
  }
  for (const [path, source] of Object.entries(files)) {
    if (!/\.properties$/i.test(path)) continue;
    for (const line of source.split(/\r?\n/)) {
      const m = /^\s*([^#!\s=:][^=:\s]*)\s*[=:]\s*(.*?)\s*$/.exec(line);
      if (m && !fromProperties.has(m[1])) fromProperties.set(m[1], m[2]);
    }
  }
  const properties = new Map(fromYaml);
  for (const [key, value] of fromProperties) properties.set(key, value);
  return properties;
}

/** Best-effort flatten of Spring-style YAML into dotted keys (string/number/bool leaves only). */
function flattenYamlScalars(source: string, into: Map<string, string>): void {
  try {
    const root = YAML.parse(source);
    if (!root || typeof root !== 'object') return;
    const walk = (node: unknown, prefix: string) => {
      if (node == null) return;
      if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean') {
        if (prefix && !into.has(prefix)) into.set(prefix, String(node));
        return;
      }
      if (Array.isArray(node) || typeof node !== 'object') return;
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        walk(v, prefix ? `${prefix}.${k}` : k);
      }
    };
    walk(root, '');
  } catch {
    // Malformed YAML: leave properties map unchanged for this file.
  }
}

/** The request values in this expression are all route parameters or headers, which are strings. */
export function stringOnlySources(expression: string): boolean {
  const reads = [...expression.matchAll(/\b(?:req|request|ctx)\s*\.\s*(query|body|params|cookies|headers)\b/g)].map((m) => m[1]);
  return reads.length > 0 && reads.every((part) => part === 'params' || part === 'headers');
}

/** A sink's pattern with the global flag, compiled once per sink rather than once per statement. */
const globalPatterns = new WeakMap<RegExp, RegExp>();
function globalPattern(re: RegExp): RegExp {
  let global = globalPatterns.get(re);
  if (!global) {
    global = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
    globalPatterns.set(re, global);
  }
  return global;
}

function newlinesBefore(text: string, index: number): number {
  let count = 0;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) count += 1;
  return count;
}

/** `{ ... }` starting at `from` (after spaces): the positions of the brace and its match, or null. */
function bracedValueAt(source: string, from: number): [number, number] | null {
  let i = from;
  while (source[i] === ' ' || source[i] === '\t') i += 1;
  if (source[i] !== '{') return null;
  const open = i;
  let depth = 0;
  let quote: string | null = null;
  for (; i < source.length; i++) {
    const ch = source[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '{') depth += 1;
    else if (ch === '}' && --depth === 0) return [open, i];
  }
  return null;
}

function isScriptLanguage(language: ScanLanguage): boolean {
  return language === 'js' || language === 'jsx' || language === 'ts' || language === 'tsx';
}

/**
 * Where the text of each string literal sits in a statement, as [start, end) offsets. The code inside
 * a template literal's `${...}` is left out: that part is code.
 */
function stringRanges(text: string, language: ScanLanguage): Array<[number, number]> {
  const ranges: Array<[number, number]> = [];
  for (const t of meaningfulTokens(tokenize(text, language, { fragment: true }))) {
    if (t.type !== 'string') continue;
    if (!t.value.startsWith('`')) {
      ranges.push([t.start, t.end]);
      continue;
    }
    let from = t.start;
    for (let i = 0; i < t.value.length; i++) {
      if (t.value[i] === '\\') {
        i += 1;
        continue;
      }
      if (t.value[i] !== '$' || t.value[i + 1] !== '{') continue;
      ranges.push([from, t.start + i]);
      let depth = 0;
      for (i += 1; i < t.value.length; i++) {
        if (t.value[i] === '{') depth += 1;
        else if (t.value[i] === '}' && --depth === 0) break;
      }
      from = t.start + i;
    }
    ranges.push([from, t.end]);
  }
  return ranges;
}

/** Where each comment sits in a statement, as [start, end) offsets. */
function commentRanges(text: string, language: ScanLanguage): Array<[number, number]> {
  return tokenize(text, language, { fragment: true })
    .filter((t) => t.type === 'comment')
    .map((t) => [t.start, t.end]);
}

function siteKey(finding: RawFinding): string {
  return `${finding.location.path}:${finding.location.startLine}:${finding.cwe[0] ?? finding.ruleId}`;
}

/**
 * The project index for the languages that follow data across files, and the findings those calls
 * lead to. A function is summarised for one tainted parameter at a time: whatever its rules find with
 * that parameter tainted, and did not find without it, is reached through the call.
 *
 * Phase 1b languages are indexed from their structure splitter. JavaScript/TypeScript and Python use
 * the Phase 1 splitter and register `this.method` / `function Name` / `def name` for the Phase 2
 * cross-file MVP.
 */
function crossFileAnalysis(eligible: ReadonlyArray<[string, string, ScanLanguage]>) {
  const phase1b = eligible.filter(([, , language]) => isPhase1bLanguage(language));
  const script = eligible.filter(([, , language]) => isScriptLanguage(language));
  const python = eligible.filter(([, , language]) => language === 'python');
  if (!phase1b.length && !script.length && !python.length) return null;
  const index = new ProjectIndex(Object.fromEntries(phase1b.map(([path, source]) => [path, source])));
  for (const [path, source, language] of script) {
    index.registerScriptFunctions(path, source, language, statementsOf(source, language));
  }
  for (const [path, source, language] of python) {
    index.registerPythonFunctions(path, source, language, statementsOf(source, language));
  }
  if (python.length) index.refreshPythonImportBinds();
  if (!index.size) return null;

  const findings = new Map<string, RawFinding>();
  const reached = new Map<string, RawFinding[] | 'pending'>();
  const baselines = new Map<string, Set<string>>();
  const lineAndRule = (f: RawFinding) => `${f.location.startLine}:${f.ruleId}`;

  const findingsFor = (fn: FunctionRef, state: ReturnType<typeof trackTaint>) =>
    evaluateStatements(fn.body, index.source(fn.path), fn.path, fn.language, state);

  const sinksReached = (fn: FunctionRef, param: number, built: boolean, objectShaped = false): RawFinding[] => {
    const key = `${fn.id}:${param}:${built}:${objectShaped ? 'obj' : 'scalar'}`;
    const known = reached.get(key);
    if (known === 'pending') return []; // recursion: the answer is being worked out further up
    if (known) return known;
    reached.set(key, 'pending');
    let baseline = baselines.get(fn.id);
    if (!baseline) {
      baseline = new Set(findingsFor(fn, analysis.analyseFunction(fn, null, false)).map(lineAndRule));
      baselines.set(fn.id, baseline);
    }
    const own = baseline;
    const result = findingsFor(fn, analysis.analyseFunction(fn, param, built, objectShaped)).filter((f) => !own.has(lineAndRule(f)));
    reached.set(key, result);
    return result;
  };

  const analysis: ProjectAnalysis = new ProjectAnalysis(index, (fn, param, built, statement, label, fromPath, objectShaped) => {
    for (const finding of sinksReached(fn, param, built, objectShaped)) {
      const key = siteKey(finding);
      if (findings.has(key)) continue;
      // From the caller's source, through the call, to the sink in the function it reaches.
      const trace: TraceStep[] = [
        { path: fromPath, line: statement.line, label: `${label}, passed to ${fn.name}` },
        ...finding.trace.filter((step) => !/^source: parameter /.test(step.label)),
      ];
      findings.set(key, { ...finding, trace, extra: { ...finding.extra, via: `call to ${fn.name}`, calledFrom: fromPath } });
    }
  });

  return { analysis, findings };
}

function evaluateRule(
  rule: ScanRule,
  statement: Statement,
  source: string,
  path: string,
  language: ScanLanguage,
  taint: ReturnType<typeof trackTaint>,
  guards: readonly string[] = [],
  fileHas: (re: RegExp) => boolean = (re) => re.test(source),
  valueOf: ValueOf = () => null,
  extraSources?: ExtraSources
): RawFinding[] {
  const findings: RawFinding[] = [];

  for (const sink of rule.sinks) {
    if (sink.languages && !sink.languages.includes(language)) continue;
    if (sink.unlessGuardedBy && guards.some((header) => sink.unlessGuardedBy!.test(header))) continue;
    if (sink.requireGuardedBy && !guards.some((header) => sink.requireGuardedBy!.test(header))) continue;
    if (sink.unlessInFile && fileHas(sink.unlessInFile)) continue;
    if (sink.requireInFile && !fileHas(sink.requireInFile)) continue;
    const re = globalPattern(sink.re);
    re.lastIndex = 0;
    let match: RegExpExecArray | null;

    // JavaScript and TypeScript: a sink written inside a string is text, not code (`'cur.execute('`).
    const script = isScriptLanguage(language);
    // Read only when a sink matches: most statements never need it.
    let strings: Array<[number, number]> | null = null;
    let comments: Array<[number, number]> | null = null;
    // One finding per sink per statement: a second copy is the same bug written once. A JavaScript
    // statement can be a whole JSX component, so there it is one per sink per line.
    const reportedLines = new Set<number>();

    while ((match = re.exec(statement.text)) !== null) {
      const at = match.index;
      if (script && (strings ??= stringRanges(statement.text, language)).some(([from, to]) => at > from && at < to)) continue;
      // In every language, code that has been commented out does not run (coverage wave 1).
      if ((comments ??= commentRanges(statement.text, language)).some(([from, to]) => at >= from && at < to)) continue;
      const offset = statement.start + match.index;
      // The line from the statement, not by counting from the top of the file for every match.
      const matchLine = script ? statement.line + newlinesBefore(statement.text, match.index) : 0;
      if (script && reportedLines.has(matchLine)) continue;
      // Prefer the real file when the match sits there. Synthetic / fragment bodies
      // (e.g. `run = partial(os.system)` → body `os.system(cmd)`) parse from statement text.
      const matchInFile = offset >= 0 && source.startsWith(match[0], offset);
      const focused = matchInFile
        ? focusedExpression(source, offset, sink, statement.end, language, match[0])
        : focusedExpression(statement.text, match.index, sink, statement.text.length, language, match[0]);
      if (!focused) continue;
      if (sink.require && !sink.require.test(focused.callText)) continue;
      if (sink.unless && sink.unless.test(focused.callText)) continue;
      if (sink.requireValue && !valuesOf(focused.expression, statement, valueOf).some((v) => sink.requireValue!.test(v))) continue;

      const { expression } = focused;
      let via: string | null = null;

      if (rule.mode === 'taint') {
        const tainted = (rule.strictNames ? isTaintedStrict : isTainted)(expression, statement, taint, language, extraSources);
        if (!tainted.tainted) continue;
        if (clearedBy(rule, expression, expression, language) && everyTaintedPartCleared(rule, expression, statement, taint, language)) continue;
        // Encoded earlier for this kind of sink: `safe = encodeForHTML(param)` then `print(safe)`.
        const derived = tainted.via ? taint.derivedFrom?.get(tainted.via) : undefined;
        if (derived && clearedBy(rule, derived, expression, language)) continue;
        // Built here, or built earlier into the variable that carries it: `stmt.execute(sql)`.
        const builtEarlier = Boolean(tainted.via && taint.constructed?.has(tainted.via));
        if (rule.requiresConstruction && !isConstructed(expression, language) && !builtEarlier) continue;
        // A value already forced to a string cannot carry a database operator any more.
        if (rule.requiresRawValue && tainted.via && taint.primitive.has(tainted.via)) continue;
        // Express route parameters and headers are always strings, read straight from the request.
        if (rule.requiresRawValue && isScriptLanguage(language) && tainted.via && stringOnlySources(expression)) continue;
        via = tainted.via;
      } else {
        if (isSanitised(expression, language, rule.sanitisers ?? [])) continue;
        if (rule.requiresHardcodedValue && !isHardcoded(expression, statement, valueOf)) continue;
        if (rule.requiresDynamicValue) {
          // In JavaScript the names inside a template literal's `${...}` count too.
          const read = isScriptLanguage(language) ? [...identifiersIn(expression, language), ...scriptReferences(expression, language)] : identifiersIn(expression, language);
          const names = [...new Set(read)].filter((name) => !KNOWN_SAFE_NAMES.has(name));
          // A constant rendered as HTML is not a finding, and neither is a value already sanitised.
          if (!names.length) continue;
          if (names.every((name) => isSafeName(name, statement, taint))) continue;
        }
      }

      const { line, col } = positionOf(source, offset);
      const end = positionOf(source, offset + focused.callText.length);

      const trace: TraceStep[] = [];
      if (via) {
        const origin = taint.origin.get(via);
        trace.push({ path, line: origin?.line ?? line, label: origin?.label ?? `source: ${via}` });
      }
      trace.push({ path, line, label: sink.label });

      findings.push({
        kind: 'sast',
        tool: 'aise-rules',
        ruleId: rule.id,
        title: rule.title,
        message: rule.message,
        severity: rule.severity,
        confidence: rule.confidence,
        cwe: [...(sink.cwe ?? rule.cwe)],
        owasp: [...rule.owasp],
        remediation: rule.remediation,
        language,
        location: { path, startLine: line, startCol: col, endLine: end.line, endCol: end.col },
        snippet: snippetOf(source, line),
        trace,
        extra: { sink: sink.label, via, framework: rule.frameworks },
      });
      if (!script) break;
      reportedLines.add(matchLine);
    }
  }

  return findings;
}

/** Test code: spec and test files, and test, e2e and Cypress folders, in JavaScript, .NET, Java and Python naming. */
export function isTestPath(path: string): boolean {
  return /(?:^|\/)(?:test|tests|__tests__|spec|specs|e2e|cypress|__mocks__)\/|\.(?:spec|test|e2e-spec|cy)\.[cm]?[jt]sx?$|(?:^|\/)[\w.]*\.Tests?\/|Tests?\.cs$|(?:Test|Tests|IT)\.(?:java|kt)$|(?:^|\/)(?:test_[^/]*|[^/]*_test|conftest)\.py$/.test(
    path.replace(/\\/g, '/')
  );
}

/** Every rule over a list of statements, with the taint state they were analysed with. */
function evaluateStatements(
  statements: readonly Statement[],
  source: string,
  path: string,
  language: ScanLanguage,
  taint: ReturnType<typeof trackTaint>,
  properties?: ReadonlyMap<string, string>
): RawFinding[] {
  const testFile = isTestPath(path);
  const rules = rulesFor(language).filter((rule) => !(rule.skipTests && testFile));
  const findings: RawFinding[] = [];
  // The header of each block, so a sink can see the conditions it sits under.
  const headers = new Map<number, string>();
  for (const statement of statements) if (statement.opens !== undefined) headers.set(statement.opens, statement.text);
  // "Does this file import child_process?" is asked once per file, not once per statement: on an
  // 800 KB library the difference is minutes.
  const inFile = new Map<RegExp, boolean>();
  const fileHas = (re: RegExp) => {
    let known = inFile.get(re);
    if (known === undefined) inFile.set(re, (known = re.test(source)));
    return known;
  };
  const valueOf = valueResolver(statements, properties);
  const customTaint = new Map<string, ReturnType<typeof trackTaint>>();
  const taintFor = (rule: ScanRule): { taint: ReturnType<typeof trackTaint>; extra?: ExtraSources } => {
    if (!rule.sources?.length) return { taint };
    const extra: ExtraSources = { patterns: rule.sources, exclusive: rule.exclusiveSources };
    let state = customTaint.get(rule.id);
    if (!state) {
      state = trackTaint(statements, language, undefined, extra);
      customTaint.set(rule.id, state);
    }
    return { taint: state, extra };
  };
  for (const statement of statements) {
    // Code that cannot run, such as the dead branch of `if (constant)`, reports nothing.
    if (taint.dead?.has(statement.start)) continue;
    const guards = scopeChain(statement).flatMap((scope) => headers.get(scope) ?? []);
    for (const rule of rules) {
      const resolved = taintFor(rule);
      findings.push(...evaluateRule(rule, statement, source, path, language, resolved.taint, guards, fileHas, valueOf, resolved.extra));
    }
  }
  return findings;
}

/**
 * Scan one file with every rule that applies to its language. With a project context, a call that
 * hands untrusted data to a function elsewhere is followed there (see scanFiles). Pass `files` so
 * PHP same-scope require/include of a resolvable project file can merge that file's top-level
 * assignments into this file's analysis.
 */
export function scanFile(
  path: string,
  source: string,
  project?: ProjectContext,
  properties?: ReadonlyMap<string, string>,
  files?: Record<string, string>,
): RawFinding[] {
  const infraFindings =
    infraOf(path) || /\.ya?ml$/i.test(path) || /(?:^|\/)(?:appsettings[^/]*\.json|web\.config)$/i.test(path.replace(/\\/g, '/'))
      ? scanInfra(path, source)
      : [];
  // Note: `a || b ? x : y` binds as `(a || b) ? x : y` — intentional for path / yaml / config.
  const language = languageOfPath(path);
  if (!language) return keepBestPerSite(infraFindings);

  const rules = rulesFor(language);
  if (!rules.length) return keepBestPerSite(infraFindings);

  let statements = statementsOf(source, language);
  if (language === 'php' && files) statements = expandPhpSameScopeIncludes(path, statements, files);
  const taint = trackTaint(statements, language, project);
  return keepBestPerSite([
    ...evaluateStatements(statements, source, path, language, taint, properties),
    ...scanAiCodeArtifacts(path, source, language),
    ...infraFindings,
  ]);
}

/**
 * Two rules can describe the same weakness on the same line: one that proved the data came from
 * the request, one that knows the sink is dangerous whatever reaches it. That is one finding, and
 * the one that proved more is the one to keep.
 */
/** Weaknesses reported as one on a line: MD5 on a password is the weak password hash, not also a weak hash. */
const SITE_FAMILY: Record<number, number> = { 328: 916 };

function keepBestPerSite(findings: readonly RawFinding[]): RawFinding[] {
  const bySite = new Map<string, RawFinding>();
  const severityRank = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  const confidenceRank = { high: 3, medium: 2, low: 1 };
  const better = (a: RawFinding, b: RawFinding) =>
    confidenceRank[a.confidence] - confidenceRank[b.confidence] || severityRank[a.severity] - severityRank[b.severity];

  for (const finding of findings) {
    const cwe = finding.cwe[0];
    const key = `${finding.location.startLine}:${cwe === undefined ? finding.ruleId : SITE_FAMILY[cwe] ?? cwe}`;
    const existing = bySite.get(key);
    if (!existing || better(finding, existing) > 0) bySite.set(key, finding);
  }

  return [...bySite.values()].sort((a, b) => a.location.startLine - b.location.startLine || a.ruleId.localeCompare(b.ruleId));
}

/** Scan a whole repository: a map of repository-relative path to file contents. */
export function scanFiles(files: Record<string, string>, limits: IngestLimits = DEFAULT_LIMITS): SastResult {
  const started = Date.now();
  const findings: RawFinding[] = [];
  let scanned = 0;
  let skipped = 0;
  let bytes = 0;

  const properties = propertiesOf(files);
  const eligible: Array<[string, string, ScanLanguage]> = [];
  for (const [path, source] of Object.entries(files)) {
    const language = languageOfPath(path);
    // A language we recognise but have no rules for yet is not "analysed": the coverage report says so.
    if (!language || !rulesFor(language).length) continue;
    // A minified bundle is megabytes on one line: nothing useful to say about it, and it is exactly
    // the shape that makes a scanner crawl.
    if (Buffer.byteLength(source, 'utf8') > limits.maxAnalysisFileBytes) {
      skipped += 1;
      continue;
    }
    eligible.push([path, source, language]);
  }

  const project = crossFileAnalysis(eligible);
  const fileMap = Object.fromEntries(eligible.map(([path, source]) => [path, source]));
  for (const [path, source, language] of eligible) {
    scanned += 1;
    bytes += Buffer.byteLength(source, 'utf8');
    findings.push(...scanFile(path, source, project?.analysis.context(path, language), properties, fileMap));
  }

  // Sinks reached through calls into other files, unless the callee's own file already reported them.
  if (project) {
    const reported = new Set(findings.map(siteKey));
    for (const finding of project.findings.values()) if (!reported.has(siteKey(finding))) findings.push(finding);
  }

  // Server-side templates (EJS, Pug, Handlebars, Razor, Blade, ERB): unescaped output.
  for (const [path, source] of Object.entries(files)) {
    if (!templateOf(path)) continue;
    if (Buffer.byteLength(source, 'utf8') > limits.maxAnalysisFileBytes) {
      skipped += 1;
      continue;
    }
    scanned += 1;
    bytes += Buffer.byteLength(source, 'utf8');
    findings.push(...scanTemplate(path, source));
  }

  // SQL scripts: stored procedures that run SQL built from their own parameters.
  for (const [path, source] of Object.entries(files)) {
    if (!sqlScriptOf(path)) continue;
    if (Buffer.byteLength(source, 'utf8') > limits.maxAnalysisFileBytes) {
      skipped += 1;
      continue;
    }
    scanned += 1;
    bytes += Buffer.byteLength(source, 'utf8');
    findings.push(...scanSqlScript(path, source));
  }

  // MCP / AI client configs (mcp.json, claude_desktop_config.json, mcp*.yaml): unpinned launchers or poisoned metadata.
  for (const [path, source] of Object.entries(files)) {
    if (!aiConfigOf(path)) continue;
    if (Buffer.byteLength(source, 'utf8') > limits.maxAnalysisFileBytes) {
      skipped += 1;
      continue;
    }
    scanned += 1;
    bytes += Buffer.byteLength(source, 'utf8');
    findings.push(...scanAiConfig(path, source));
  }

  // Infrastructure: Dockerfile, compose, Kubernetes, Terraform, GitHub Actions, appsettings, web.config.
  for (const [path, source] of Object.entries(files)) {
    const norm = path.replace(/\\/g, '/');
    if (!infraOf(path) && !/\.ya?ml$/i.test(path) && !/(?:^|\/)(?:appsettings[^/]*\.json|web\.config)$/i.test(norm)) continue;
    if (Buffer.byteLength(source, 'utf8') > limits.maxAnalysisFileBytes) {
      skipped += 1;
      continue;
    }
    const infraFindings = scanInfra(path, source);
    if (!infraFindings.length && !infraOf(path)) continue;
    scanned += 1;
    bytes += Buffer.byteLength(source, 'utf8');
    findings.push(...infraFindings);
  }

  return {
    findings,
    stats: { files: scanned, skipped, bytes, durationMs: Date.now() - started, rules: new Set(findings.map((f) => f.ruleId)).size },
  };
}
