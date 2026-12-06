/**
 * The catalogue of checks (coverage wave 1, 28 Sep 2026): every rule, secret detector, dependency
 * file and Remediate fix class, and how they measure up against OWASP Top 10:2025 and the CWE Top
 * 25. Built from the rules themselves on each request, so the answer to "how many vulnerabilities do
 * you check for?" is never a number someone typed and forgot to update.
 *
 * Served by GET /security/rules and shown on the Security page as "What we check".
 */
import { ALL_RULES } from './rules/catalog';
import { TEMPLATE_RULES } from './templates';
import { SQL_RULE } from './sqlScripts';
import { INFRA_RULES } from './infra';
import { SECRET_DETECTORS } from './secrets';
import { DEPENDENCY_FILES, ECOSYSTEMS } from './dependencies';
import { CURRENT_WAVE, GAPS_WAVE, TARGETS, TECHNOLOGY_WAVE, type Target } from './rules/targets';
import type { ScanRule } from './rules/types';
import type { ScanLanguage } from './tokenize';
import { VULNERABILITY_RULES } from '../rules/vulnerabilityRules';

const TECHNOLOGY: Record<ScanLanguage, string> = {
  js: 'JavaScript / TypeScript',
  jsx: 'JavaScript / TypeScript',
  ts: 'JavaScript / TypeScript',
  tsx: 'JavaScript / TypeScript',
  python: 'Python',
  java: 'Java / Kotlin',
  kotlin: 'Java / Kotlin',
  csharp: 'C# / .NET',
  go: 'Go',
  php: 'PHP',
  ruby: 'Ruby',
};

/** The code technologies every target is measured across (SQL only matters for injection). */
const CODE_TECHNOLOGIES = ['JavaScript / TypeScript', 'C# / .NET', 'Java / Kotlin', 'Python', 'PHP', 'Go', 'Ruby'];

/** Weaknesses that exist only in a browser or only in JavaScript objects: no gap in other languages. */
const SCRIPT_ONLY_CWES = new Set([201, 346, 540, 922, 1321]);

/**
 * Covered by Configuration and infrastructure rules (or infra-adjacent exposure), not a
 * per-language application-code gap.
 */
const INFRA_ONLY_CWES = new Set([200, 548]);

/** LLM / agent / MCP packs ship for JS and Python first; other stacks are not a wave-5 code gap. */
const AI_STACK_CWES = new Set([732, 1427, 494, 829]);
const AI_TECHNOLOGIES = new Set(['JavaScript / TypeScript', 'Python']);

/**
 * Weaknesses a language does not have: Java, C# and Go have no `eval` of their own source, so their
 * code injection is CWE-94 (scripting engines, expression languages), never CWE-95.
 */
const NOT_IN_LANGUAGE: Record<number, readonly string[]> = {
  95: ['Java / Kotlin', 'C# / .NET', 'Go'],
  // Go has no gadget deserialiser and its encoding/xml does not resolve external entities.
  502: ['Go'],
  611: ['Go'],
};

/** Found for every technology by the secrets and dependency scanners rather than by code rules. */
const SCANNER_CWES = new Map<number, string>([
  [798, 'secrets'],
  [506, 'dependencies'],
  [1104, 'dependencies'],
  [1395, 'dependencies'],
]);

export interface CatalogueRule {
  id: string;
  title: string;
  kind: 'code' | 'template' | 'sql' | 'infra';
  mode: ScanRule['mode'];
  technologies: string[];
  cwe: number[];
  owasp: string[];
  severity: ScanRule['severity'];
  confidence: ScanRule['confidence'];
}

export type TargetState = 'covered' | 'partial' | 'planned' | 'elsewhere' | 'not_applicable';

export interface TargetCoverage {
  list: Target['list'];
  code: string;
  name: string;
  state: TargetState;
  /** CWEs of this target at least one check reports. */
  coveredCwes: number[];
  rules: string[];
  /** Other scanners that count: secrets, dependencies. */
  scanners: string[];
  technologies: string[];
  /** Technologies still missing checks this target has elsewhere, and the wave they arrive in. */
  planned: Array<{ technology: string; wave: number; cwes: number[] }>;
  elsewhere?: Target['elsewhere'];
  notApplicable?: string;
}

export interface Catalogue {
  /** The coverage wave built so far: technologies up to it have all their checks. */
  currentWave: number;
  totals: {
    codeRules: number;
    weaknessClasses: number;
    secretDetectors: number;
    dependencyFiles: number;
    ecosystems: number;
    remediationFixClasses: number;
  };
  technologies: Array<{ name: string; wave: number; rules: number; weaknessClasses: number }>;
  rules: CatalogueRule[];
  targets: TargetCoverage[];
  secrets: ReadonlyArray<{ id: string; title: string }>;
  dependencies: { files: readonly string[]; ecosystems: readonly string[] };
  remediation: Array<{ id: string; cwe: string; name: string }>;
}

function technologiesOf(rule: ScanRule, kind: CatalogueRule['kind']): string[] {
  if (kind === 'sql') return ['SQL'];
  if (kind === 'infra') return ['Configuration and infrastructure'];
  return [...new Set(rule.languages.map((language) => TECHNOLOGY[language]))];
}

let cached: Catalogue | null = null;

export function buildCatalogue(): Catalogue {
  if (cached) return cached;

  const rules: CatalogueRule[] = [
    ...ALL_RULES.map((rule) => ({ rule, kind: 'code' as const })),
    ...TEMPLATE_RULES.map((rule) => ({ rule, kind: 'template' as const })),
    { rule: SQL_RULE, kind: 'sql' as const },
    ...INFRA_RULES.map((rule) => ({ rule, kind: 'infra' as const })),
  ].map(({ rule, kind }) => ({
    id: rule.id,
    title: rule.title,
    kind,
    mode: rule.mode,
    technologies: technologiesOf(rule, kind),
    cwe: [...new Set([...rule.cwe, ...rule.sinks.flatMap((sink) => sink.cwe ?? [])])],
    owasp: [...rule.owasp],
    severity: rule.severity,
    confidence: rule.confidence,
  }));

  const targets = TARGETS.map((target): TargetCoverage => {
    const base = { list: target.list, code: target.code, name: target.name, elsewhere: target.elsewhere, notApplicable: target.notApplicable };
    if (target.notApplicable) {
      return { ...base, state: 'not_applicable', coveredCwes: [], rules: [], scanners: [], technologies: [], planned: [] };
    }
    const matching = rules.filter((rule) => rule.cwe.some((cwe) => target.cwes.includes(cwe)));
    const scanners = [...new Set(target.cwes.filter((cwe) => SCANNER_CWES.has(cwe)).map((cwe) => SCANNER_CWES.get(cwe)!))];
    const coveredCwes = [...new Set([...matching.flatMap((rule) => rule.cwe.filter((cwe) => target.cwes.includes(cwe))), ...target.cwes.filter((cwe) => SCANNER_CWES.has(cwe))])].sort((a, b) => a - b);

    const byTechnology = new Map<string, Set<number>>();
    for (const rule of matching) {
      for (const technology of rule.technologies) {
        const set = byTechnology.get(technology) ?? new Set<number>();
        rule.cwe.filter((cwe) => target.cwes.includes(cwe)).forEach((cwe) => set.add(cwe));
        byTechnology.set(technology, set);
      }
    }
    // The secrets and dependency scanners read every project, whatever its language.
    if (scanners.length) for (const technology of CODE_TECHNOLOGIES) if (!byTechnology.has(technology)) byTechnology.set(technology, new Set());

    // Elsewhere CWEs are covered by runtime/design review, not by adding a code rule per language.
    const elsewhereCwes = new Set(target.elsewhere?.cwes ?? []);
    const ruleCwes = coveredCwes.filter((cwe) => !SCANNER_CWES.has(cwe) && !elsewhereCwes.has(cwe));
    const planned = CODE_TECHNOLOGIES.flatMap((technology) => {
      const has = byTechnology.get(technology) ?? new Set<number>();
      const missing = ruleCwes.filter((cwe) => {
        if (has.has(cwe)) return false;
        if (SCRIPT_ONLY_CWES.has(cwe) && technology !== 'JavaScript / TypeScript') return false;
        if (INFRA_ONLY_CWES.has(cwe)) return false;
        if (AI_STACK_CWES.has(cwe) && !AI_TECHNOLOGIES.has(technology)) return false;
        if (NOT_IN_LANGUAGE[cwe]?.includes(technology)) return false;
        return true;
      });
      const wave = (TECHNOLOGY_WAVE[technology] ?? GAPS_WAVE) > CURRENT_WAVE ? TECHNOLOGY_WAVE[technology] : GAPS_WAVE;
      return missing.length ? [{ technology, wave, cwes: missing }] : [];
    });

    const decidable = target.cwes.filter((cwe) => !target.elsewhere?.cwes.includes(cwe));
    let state: TargetState;
    if (!coveredCwes.length) state = decidable.length ? 'planned' : 'elsewhere';
    else state = planned.length || target.elsewhere ? 'partial' : 'covered';

    return {
      ...base,
      state,
      coveredCwes,
      rules: matching.map((rule) => rule.id),
      scanners,
      technologies: [...byTechnology.keys()].sort(),
      planned,
    };
  });

  const technologies = [...Object.keys(TECHNOLOGY_WAVE)].map((name) => {
    const own = rules.filter((rule) => rule.technologies.includes(name));
    return { name, wave: TECHNOLOGY_WAVE[name], rules: own.length, weaknessClasses: new Set(own.map((rule) => rule.cwe[0])).size };
  });

  const remediation = VULNERABILITY_RULES.filter((rule) => rule.detect).map((rule) => {
    const detect = rule.detect as Exclude<(typeof rule)['detect'], false>;
    return { id: rule.id, cwe: detect.cweId, name: detect.name };
  });

  cached = {
    currentWave: CURRENT_WAVE,
    totals: {
      codeRules: rules.length,
      // A class is a rule's first CWE: `weak-password-hash` (916, 328) is one class, not two.
      weaknessClasses: new Set([...rules.map((rule) => rule.cwe[0]), 798, 1395]).size,
      secretDetectors: SECRET_DETECTORS.length,
      dependencyFiles: DEPENDENCY_FILES.length,
      ecosystems: ECOSYSTEMS.length,
      remediationFixClasses: new Set(remediation.map((r) => r.name)).size,
    },
    technologies,
    rules,
    targets,
    secrets: SECRET_DETECTORS,
    dependencies: { files: DEPENDENCY_FILES, ecosystems: ECOSYSTEMS },
    remediation,
  };
  return cached;
}
