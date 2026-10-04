import {
  LineIndex,
  ScopeLocator,
  languageOf,
  mergeOverlapping,
  type CodeScope,
  type Language,
  type Span,
  type VulnClass,
} from '@aisecurity/fix-adapters';
import type { FindingType, Severity } from '@aisecurity/finding-schema';
import { VULNERABILITY_RULES, type DetectionSpec, type VulnerabilityRule } from '../rules/vulnerabilityRules';

export interface DetectedFinding {
  file: string;
  language: Language;
  /** The statement a fix may edit. */
  scope: CodeScope;
  /** Where the primary rule matched, inside `scope`. */
  match: Span;
  ruleIds: string[];
  vulnClass: VulnClass;
  findingType: FindingType;
  severity: Severity;
  cweId: string;
  name: string;
  attackType: string;
  explanation: string;
  /** Line where the vulnerable value is rendered, when that differs from the flagged statement. */
  sinkLine: number | null;
}

interface Detector {
  rule: VulnerabilityRule;
  spec: DetectionSpec;
  re: RegExp;
}

interface Hit extends Span {
  rule: VulnerabilityRule;
  spec: DetectionSpec;
  scope: CodeScope;
  match: Span;
  ruleIds: string[];
}

const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };

const DETECTORS: readonly Detector[] = VULNERABILITY_RULES.flatMap((rule) =>
  rule.detect
    ? [{ rule, spec: rule.detect, re: new RegExp(rule.detect.re.source, `${rule.detect.re.flags.replace('g', '')}g`) }]
    : []
);

/**
 * Finds every vulnerable statement in a project.
 *
 * Unlike the legacy scanner it reports every occurrence (not just the first per
 * rule), ignores matches inside comments and strings, and returns the enclosing
 * statement as the finding's scope. Hits whose statements overlap are merged,
 * which is what guarantees later fixes never produce overlapping edits.
 */
export function detectVulnerabilities(files: Readonly<Record<string, string>>): DetectedFinding[] {
  const findings: DetectedFinding[] = [];

  for (const file of Object.keys(files).sort()) {
    const content = files[file];
    const language = languageOf(file);
    const detectors = DETECTORS.filter((d) => d.spec.languages.includes(language));
    if (!detectors.length) continue;

    let locator: ScopeLocator | null = null;
    const hits: Hit[] = [];

    for (const d of detectors) {
      d.re.lastIndex = 0;
      for (let m = d.re.exec(content); m; m = d.re.exec(content)) {
        if (m[0].length === 0) {
          d.re.lastIndex += 1;
          continue;
        }
        locator ??= new ScopeLocator(content, language);
        const match = { start: m.index, end: m.index + m[0].length };
        if (locator.isInComment(match.start) || locator.isInString(match.start)) continue;

        const scope = locator.locate(match);
        const refined =
          !d.spec.refine ||
          d.spec.refine({
            content,
            scopeText: content.slice(scope.start, scope.end),
            afterMatch: content.slice(match.end, scope.end),
          });
        if (!refined) continue;

        hits.push({ start: scope.start, end: scope.end, rule: d.rule, spec: d.spec, scope, match, ruleIds: [d.rule.id] });
      }
    }
    if (!locator || !hits.length) continue;

    const lines = locator.lines;
    const merged = mergeOverlapping(hits, (a, b) => combine(a, b, lines));

    for (const h of merged) {
      findings.push({
        file,
        language,
        scope: h.scope,
        match: h.match,
        ruleIds: h.ruleIds,
        vulnClass: h.spec.vulnClass,
        findingType: h.spec.findingType,
        severity: h.spec.severity,
        cweId: h.spec.cweId,
        name: h.spec.name,
        attackType: h.spec.attackType,
        explanation: h.spec.explanation,
        sinkLine: h.spec.vulnClass === 'angular-trust-bypass' ? angularSinkLine(content, h.scope, lines) : null,
      });
    }
  }

  return findings;
}

/** Fold two overlapping hits: the more severe rule leads, the scope widens to cover both. */
function combine(a: Hit, b: Hit, lines: LineIndex): Hit {
  const primary = SEVERITY_RANK[b.spec.severity] > SEVERITY_RANK[a.spec.severity] ? b : a;
  const start = Math.min(a.start, b.start);
  const end = Math.max(a.end, b.end);
  return {
    ...primary,
    start,
    end,
    scope: { start, end, startLine: lines.lineOf(start), endLine: lines.lineOf(Math.max(start, end - 1)) },
    ruleIds: [...new Set([...a.ruleIds, ...b.ruleIds])],
  };
}

/** For `this.x = sanitizer.bypassSecurityTrustHtml(...)`, the line of the `[innerHTML]="x"` binding. */
function angularSinkLine(content: string, scope: CodeScope, lines: LineIndex): number | null {
  const assigned = /^(?:this\.)?([\w$]+)\s*=(?!=)/.exec(content.slice(scope.start, scope.end).trim());
  if (!assigned) return null;
  const member = assigned[1].replace(/\$/g, '\\$');
  const binding = new RegExp(`\\[innerHTML\\]\\s*=\\s*(["'])\\s*(?:this\\.)?${member}\\s*\\1`).exec(content);
  return binding ? lines.lineOf(binding.index) : null;
}
