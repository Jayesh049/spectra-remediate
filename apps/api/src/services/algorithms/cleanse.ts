/**
 * The cleanse pass (01 CLEANSE-INFER, P2, 22 October 2026): which taint findings pass only through
 * a confirmed sanitizer.
 *
 * A finding does not say which functions its value passed through, and the scanner's own files are
 * frozen, so the pass asks the engine the only way it can be asked: scan again, in memory, with the
 * confirmed functions of one sink class treated as the engine treats its own sanitizers, and look
 * at which findings of that class are no longer there. The real scan's findings stay as they are;
 * this pass only decides, and never removes or reorders anything (fingerprints are paired with the
 * findings by position).
 *
 * The second scan is one synchronous block: the regexes go into the engine's sanitizer list, the
 * scan runs, the list is restored in `finally`, with no await in between. Nothing else in the
 * process can see the list while it is changed.
 *
 * Two guards keep the answer honest:
 *   - a finding is attributed to the confirmed functions whose names are called in the sink's own
 *     scope, between the trace's first line and the sink; a finding that disappeared for a reason
 *     the pass cannot name is left alone;
 *   - for JavaScript and Python, whose engine clears a whole expression when a sanitizer appears
 *     anywhere in it, the sink expression is checked again with the sanitizer calls cut out: if what
 *     remains is still tainted (`esc(a) + b`), the finding is left alone.
 */
import type { FingerprintedRawFinding } from '../../analyzers/types';
import { ALL_RULES } from '../scan/rules/catalog';
import { SQL_RULE } from '../scan/sqlScripts';
import { offsetOf } from '../scan/fingerprint';
import { DEFAULT_LIMITS, type IngestLimits } from '../scan/limits';
import { scanFiles } from '../scan/sast';
import { SANITISERS, isTainted, statementsOf, trackTaint, type Statement } from '../scan/taint';
import { familyOf, isPhase1Language, languageOfPath, type LanguageFamily, type ScanLanguage } from '../scan/tokenize';
import type { ConfirmedSanitizer } from './ledger';

export interface CleansedFinding {
  /** Position in rawSast (and so in the normalised findings). */
  index: number;
  sinkClass: string;
  /** The confirmed functions on the way to the sink, the strongest first. */
  functions: ConfirmedSanitizer[];
}

export interface CleanseStats {
  classes: string[];
  rescans: number;
  considered: number;
  disappeared: number;
  unattributed: number;
  residual: number;
  cleansed: number;
  ms: number;
}

const TAINT_RULES = new Set([...ALL_RULES.filter((r) => r.mode === 'taint').map((r) => r.id), SQL_RULE.id]);

/** aise.<language>.<class>.<name> */
export function sinkClassOf(ruleId: string): string {
  return ruleId.split('.')[2] ?? '';
}

const key = (f: { ruleId: string; location: { path: string; startLine: number; startCol: number } }) =>
  `${f.ruleId}\u001f${f.location.path}\u001f${f.location.startLine}\u001f${f.location.startCol}`;

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The scan with the names treated as sanitizers, in one synchronous block, the list restored whatever happens. */
function rescanWith(files: Record<string, string>, limits: IngestLimits, names: readonly string[], families: readonly LanguageFamily[]): Set<string> {
  const pushed: Array<{ list: RegExp[]; count: number }> = [];
  try {
    for (const family of families) {
      const list = SANITISERS[family] as RegExp[];
      const added = names.map((n) => new RegExp(`(?<![\\w$])${escape(n)}\\s*\\(`));
      list.push(...added);
      pushed.push({ list, count: added.length });
    }
    return new Set(scanFiles(files, limits).findings.map(key));
  } finally {
    for (const { list, count } of pushed) list.splice(list.length - count, count);
  }
}

/** The statement that holds a source offset, and the statements of its scope. */
function statementAt(statements: readonly Statement[], offset: number): Statement | undefined {
  return statements.find((s) => s.start <= offset && offset < s.end) ?? statements.find((s) => s.start > offset);
}

function sameScope(statements: readonly Statement[], sink: Statement): Statement[] {
  return statements.filter((s) => (sink.home !== undefined ? s.home === sink.home : s.scope === sink.scope));
}

/** `text` with every `name(...)` call cut out, parentheses balanced, and names bound from such calls emptied. */
export function withoutCalls(text: string, names: readonly string[], bound: readonly string[]): string {
  let out = text;
  for (const name of names) {
    const re = new RegExp(`(?<![\\w$])${escape(name)}\\s*\\(`, 'g');
    let m: RegExpExecArray | null;
    while ((m = re.exec(out))) {
      let depth = 0;
      let end = m.index + m[0].length - 1;
      for (; end < out.length; end += 1) {
        const ch = out[end];
        if (ch === '(') depth += 1;
        else if (ch === ')') {
          depth -= 1;
          if (depth === 0) break;
        }
      }
      out = `${out.slice(0, m.index)}''${out.slice(end + 1)}`;
      re.lastIndex = m.index + 2;
    }
  }
  for (const name of bound) out = out.replace(new RegExp(`(?<![\\w$.])${escape(name)}(?![\\w$])`, 'g'), "''");
  return out;
}

/**
 * The confirmed functions called on the way to the sink, or none. For JavaScript and Python the
 * sink expression is also checked without those calls, against the real scan's taint state.
 */
function attribute(
  finding: FingerprintedRawFinding,
  source: string,
  language: ScanLanguage,
  entries: readonly ConfirmedSanitizer[],
  stateCache: Map<string, { statements: Statement[]; state: ReturnType<typeof trackTaint> }>
): { functions: ConfirmedSanitizer[]; residual: boolean } {
  let cached = stateCache.get(finding.location.path);
  if (!cached) {
    const statements = statementsOf(source, language);
    cached = { statements, state: trackTaint(statements, language) };
    stateCache.set(finding.location.path, cached);
  }
  const sinkOffset = offsetOf(source, finding.location.startLine, finding.location.startCol);
  const sink = statementAt(cached.statements, sinkOffset);
  if (!sink) return { functions: [], residual: false };
  const firstLine = Math.min(sink.line, ...finding.trace.filter((t) => t.path === finding.location.path).map((t) => t.line));
  const window = sameScope(cached.statements, sink).filter((s) => s.line >= firstLine && s.line <= sink.line);
  const text = window.map((s) => s.text).join('\n');
  const functions = entries.filter((e) => new RegExp(`(?<![\\w$])${escape(e.name)}\\s*\\(`).test(text));
  if (!functions.length) return { functions: [], residual: false };

  if (isPhase1Language(language)) {
    const names = functions.map((f) => f.name);
    const bound = [...new Set(window.flatMap((s) => names.flatMap((n) => [...s.text.matchAll(new RegExp(`([\\w$]+)\\s*=\\s*(?:await\\s+)?${escape(n)}\\s*\\(`, 'g'))].map((m) => m[1]))))];
    const remaining = withoutCalls(sink.text, names, bound);
    if (isTainted(remaining, sink, cached.state, language).tainted) return { functions, residual: true };
  }
  return { functions, residual: false };
}

/**
 * Which findings pass only through confirmed sanitizers of their sink class. Pure: nothing is written.
 * The real scan's findings are the input; the result names positions in it.
 */
export function cleanseFindings(input: {
  rawSast: readonly FingerprintedRawFinding[];
  files: Record<string, string>;
  confirmed: readonly ConfirmedSanitizer[];
  limits?: IngestLimits;
}): { cleansed: CleansedFinding[]; stats: CleanseStats } {
  const started = Date.now();
  const limits = input.limits ?? DEFAULT_LIMITS;
  const byClass = new Map<string, ConfirmedSanitizer[]>();
  for (const entry of input.confirmed) {
    for (const cls of Object.keys(entry.classes)) {
      const list = byClass.get(cls) ?? [];
      list.push(entry);
      byClass.set(cls, list);
    }
  }
  const stats: CleanseStats = { classes: [...byClass.keys()].sort(), rescans: 0, considered: 0, disappeared: 0, unattributed: 0, residual: 0, cleansed: 0, ms: 0 };
  const cleansed: CleansedFinding[] = [];
  if (!byClass.size) {
    stats.ms = Date.now() - started;
    return { cleansed, stats };
  }

  const families = [...new Set(Object.keys(input.files).map(languageOfPath).filter((l): l is ScanLanguage => l !== null).map(familyOf))];
  const stateCache = new Map<string, { statements: Statement[]; state: ReturnType<typeof trackTaint> }>();

  for (const [cls, entries] of byClass) {
    const candidates = input.rawSast.map((f, index) => ({ f, index })).filter(({ f }) => f.kind === 'sast' && TAINT_RULES.has(f.ruleId) && sinkClassOf(f.ruleId) === cls);
    if (!candidates.length) continue;
    stats.considered += candidates.length;
    const names = [...new Set(entries.map((e) => e.name))];
    const after = rescanWith(input.files, limits, names, families);
    stats.rescans += 1;
    for (const { f, index } of candidates) {
      if (after.has(key(f))) continue;
      stats.disappeared += 1;
      const source = input.files[f.location.path];
      const language = f.language ?? languageOfPath(f.location.path);
      if (!source || !language) {
        stats.unattributed += 1;
        continue;
      }
      const { functions, residual } = attribute(f, source, language, entries, stateCache);
      if (!functions.length) {
        stats.unattributed += 1;
        continue;
      }
      if (residual) {
        stats.residual += 1;
        continue;
      }
      cleansed.push({ index, sinkClass: cls, functions: functions.sort((a, b) => (b.classes[cls] ?? 0) - (a.classes[cls] ?? 0)) });
    }
  }
  stats.cleansed = cleansed.length;
  stats.ms = Date.now() - started;
  return { cleansed, stats };
}
