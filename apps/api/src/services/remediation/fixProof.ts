/**
 * Static proof that a fix closes the weakness it was made for and opens nothing else (Remediate
 * search, 4 Oct 2026). The first checks every fix chosen through search must pass; building, testing
 * and attacking the running application come after (verification/).
 *
 * Everything runs in memory on the project's files with the one fixed file swapped in:
 *   - the file is still well-formed (XML for configuration; JS/TS syntax and C# brackets are checked
 *     by the fix engine's guards, whose verdict is recorded here),
 *   - the finding is gone: the remediation detector, SPECTRA's rule scan of the whole project, and the
 *     configuration analyzer for a configuration file, each where it applies,
 *   - nothing new: no rule reports more in any file than before, no other detector class grows in the
 *     fixed file, no other configuration setting appears.
 * A check that cannot apply is recorded as not run, with the reason, never as passed.
 */
import { SaxesParser } from 'saxes';
import type { GuardVerdict, VulnClass } from '@aisecurity/fix-adapters';
import { AnalyzerRegistry } from '../../analyzers/registry';
import { DotNetConfigAnalyzer } from '../../analyzers/dotnetConfig';
import { scanFiles } from '../scan/sast';
import { detectVulnerabilities } from './detector';

export type CheckStatus = 'passed' | 'failed' | 'not_run';

export interface ProofCheck {
  check: 'guards' | 'well-formed' | 'detector' | 'rule-scan' | 'config-analyzer' | 'nothing-new';
  status: CheckStatus;
  detail: string;
  evidence?: Record<string, unknown>;
}

export interface StaticProof {
  passed: boolean;
  checks: ProofCheck[];
}

interface RuleFinding {
  ruleId: string;
  path: string;
  startLine: number;
  cwe: number[];
}

/** SPECTRA's rule findings for the project before any fix: computed once, compared with every attempt. */
export interface ProofBaseline {
  rules: RuleFinding[];
}

export type ProofTarget =
  | { kind: 'code'; vulnClass: VulnClass; cwe: number[]; startLine: number; endLine: number }
  | { kind: 'config'; key: string; cwe: number[] };

function ruleFindings(files: Readonly<Record<string, string>>): RuleFinding[] {
  return scanFiles(files as Record<string, string>).findings.map((f) => ({ ruleId: f.ruleId, path: f.location.path, startLine: f.location.startLine, cwe: f.cwe }));
}

export function proofBaseline(files: Readonly<Record<string, string>>): ProofBaseline {
  return { rules: ruleFindings(files) };
}

const countBy = <T>(items: readonly T[], key: (item: T) => string) => {
  const map = new Map<string, number>();
  for (const item of items) map.set(key(item), (map.get(key(item)) ?? 0) + 1);
  return map;
};

function wellFormedXml(xml: string): string | null {
  const parser = new SaxesParser({ xmlns: false });
  try {
    parser.write(xml).close();
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

/**
 * Every configuration finding in the project, as "key@file". The whole project is read, not only the
 * fixed file: a missing protection is judged against the application it belongs to (its root
 * web.config beside Global.asax), and some are fixed in another file than the one they point at.
 */
async function configKeys(files: Readonly<Record<string, string>>): Promise<string[]> {
  const run = await new AnalyzerRegistry().register(new DotNetConfigAnalyzer()).run({ tenantId: 'proof', projectId: 'proof', files, rawFindings: [] });
  return run.detections.map((d) => `${d.ruleId.replace(/^aise\.dotnet\.config\./, '')}@${d.where.file ?? ''}`).sort();
}

const keyOf = (entry: string) => entry.slice(0, entry.lastIndexOf('@'));

/**
 * Findings that are the same issue seen more fully, not something a fix introduced: once customErrors
 * is no longer Off, the missing error page it was hiding is reported. It is still open, and it has a
 * fix of its own.
 */
const SAME_ISSUE: Readonly<Record<string, readonly string[]>> = {
  'customErrors.mode': ['customErrors.page'],
};

export async function proveStatically(input: {
  files: Readonly<Record<string, string>>;
  baseline: ProofBaseline;
  file: string;
  fixed: string;
  target: ProofTarget;
  guards: GuardVerdict;
  /** Every file the fix changes or adds, when it is more than `file` (an error page beside web.config). */
  changes?: Readonly<Record<string, string>>;
}): Promise<StaticProof> {
  const checks: ProofCheck[] = [];
  const original = input.files[input.file];
  const after = { ...input.files, [input.file]: input.fixed, ...(input.changes ?? {}) };

  checks.push(
    input.guards.ok
      ? { check: 'guards', status: 'passed', detail: 'The change stays inside the flagged code, the syntax is no worse and nothing it exports changed.' }
      : { check: 'guards', status: 'failed', detail: `The fix engine's ${input.guards.guard} check refused the change: ${input.guards.reason ?? 'no reason given'}.` }
  );

  // Well-formed: configuration files are parsed as XML before and after. A configuration finding can
  // be fixed in C# (Global.asax.cs), whose brackets the engine's guards check instead.
  if (input.target.kind === 'config' && /\.config$/i.test(input.file)) {
    const before = wellFormedXml(original);
    const now = wellFormedXml(input.fixed);
    checks.push(
      before
        ? { check: 'well-formed', status: 'not_run', detail: `The original file is not well-formed XML (${before}), so there is nothing to compare against.` }
        : now
          ? { check: 'well-formed', status: 'failed', detail: `The fixed file is not well-formed XML: ${now}` }
          : { check: 'well-formed', status: 'passed', detail: 'The fixed file is still well-formed XML.' }
    );
  }

  // The finding is gone.
  if (input.target.kind === 'code') {
    const t = input.target;
    const beforeHits = detectVulnerabilities({ [input.file]: original });
    const afterHits = detectVulnerabilities({ [input.file]: input.fixed });
    const sameClass = (hits: typeof beforeHits) => hits.filter((h) => h.vulnClass === t.vulnClass).length;
    const removed = sameClass(beforeHits) - sameClass(afterHits);
    checks.push(
      removed >= 1
        ? { check: 'detector', status: 'passed', detail: `The remediation detector no longer reports this ${t.vulnClass} finding (${sameClass(beforeHits)} before, ${sameClass(afterHits)} after in this file).` }
        : { check: 'detector', status: 'failed', detail: `The remediation detector still reports ${sameClass(afterHits)} ${t.vulnClass} finding(s) in this file, as many as before.` }
    );
  } else {
    const key = input.target.key;
    const count = (entries: readonly string[]) => entries.filter((e) => keyOf(e) === key).length;
    const before = count(await configKeys(input.files));
    const now = count(await configKeys(after));
    checks.push(
      now < before
        ? { check: 'config-analyzer', status: 'passed', detail: `The configuration analyzer no longer reports ${key} (${before} before, ${now} after).` }
        : { check: 'config-analyzer', status: 'failed', detail: `The configuration analyzer still reports ${key} (${before} before, ${now} after).` }
    );
  }

  // SPECTRA's rule scan of the whole project, with the fixed file in place.
  const afterRules = ruleFindings(after);
  const targetCwe = new Set(input.target.cwe);
  const inFile = (list: readonly RuleFinding[]) => list.filter((f) => f.path === input.file && f.cwe.some((c) => targetCwe.has(c)));
  if (input.target.kind === 'code') {
    const { startLine, endLine } = input.target;
    // The scan findings this fix answers for: those inside the flagged lines. Only when the scanner
    // put it a line or two off is the nearest one within a small window taken instead, and only one,
    // so a second finding further down the file is never counted against this fix.
    const sameKindBefore = inFile(input.baseline.rules);
    const inside = sameKindBefore.filter((f) => f.startLine >= startLine && f.startLine <= endLine);
    const nearby = sameKindBefore
      .filter((f) => f.startLine >= startLine - 2 && f.startLine <= endLine + 4)
      .sort((a, b) => Math.abs(a.startLine - startLine) - Math.abs(b.startLine - startLine));
    const beforeNear = inside.length ? inside : nearby.slice(0, 1);
    const afterSameKind = inFile(afterRules).length;
    const beforeSameKind = inFile(input.baseline.rules).length;
    if (!beforeNear.length) {
      checks.push({
        check: 'rule-scan',
        status: 'not_run',
        detail: 'SPECTRA\'s rule scan had not reported this finding itself, so only the remediation detector speaks for it.',
      });
    } else if (beforeSameKind - afterSameKind >= beforeNear.length) {
      checks.push({
        check: 'rule-scan',
        status: 'passed',
        detail: `The rule scan of the whole project no longer reports it (${beforeSameKind} finding(s) of this kind in the file before, ${afterSameKind} after).`,
        evidence: { removed: beforeNear.map((f) => `${f.ruleId} at line ${f.startLine}`) },
      });
    } else {
      checks.push({
        check: 'rule-scan',
        status: 'failed',
        detail: `The rule scan still reports this kind of weakness in ${input.file} (${beforeSameKind} before, ${afterSameKind} after).`,
        evidence: { remaining: inFile(afterRules).map((f) => `${f.ruleId} at line ${f.startLine}`) },
      });
    }
  }

  // Nothing new: per rule and file, never more than before; the same for detector classes and settings.
  const beforeCounts = countBy(input.baseline.rules, (f) => `${f.ruleId}|${f.path}`);
  const introduced = [...countBy(afterRules, (f) => `${f.ruleId}|${f.path}`)]
    .filter(([key, n]) => n > (beforeCounts.get(key) ?? 0))
    .map(([key, n]) => {
      const [ruleId, path] = key.split('|');
      return `${ruleId} in ${path} (${beforeCounts.get(key) ?? 0} before, ${n} after)`;
    });
  if (input.target.kind === 'code') {
    const t = input.target;
    const byClass = (content: string) => countBy(detectVulnerabilities({ [input.file]: content }).filter((h) => h.vulnClass !== t.vulnClass), (h) => h.vulnClass);
    const was = byClass(original);
    for (const [vulnClass, n] of byClass(input.fixed)) if (n > (was.get(vulnClass) ?? 0)) introduced.push(`detector ${vulnClass} in ${input.file}`);
  } else {
    const was = countBy(await configKeys(input.files), (e) => e);
    const sameIssue = new Set(SAME_ISSUE[input.target.key] ?? []);
    for (const [entry, n] of countBy(await configKeys(after), (e) => e)) {
      if (n <= (was.get(entry) ?? 0) || sameIssue.has(keyOf(entry))) continue;
      introduced.push(`setting ${keyOf(entry)} in ${entry.slice(entry.lastIndexOf('@') + 1)}`);
    }
  }
  checks.push(
    introduced.length
      ? { check: 'nothing-new', status: 'failed', detail: `The fix introduced ${introduced.length} new finding(s): ${introduced.slice(0, 5).join('; ')}.`, evidence: { introduced } }
      : { check: 'nothing-new', status: 'passed', detail: `Nothing new: the rule scan of all ${Object.keys(input.files).length} files reports nothing it did not report before.` }
  );

  // Passed: nothing failed, and at least one check positively showed the finding itself is gone.
  const goneShown = checks.some((c) => (c.check === 'detector' || c.check === 'config-analyzer' || c.check === 'rule-scan') && c.status === 'passed');
  return { passed: goneShown && checks.every((c) => c.status !== 'failed'), checks };
}
