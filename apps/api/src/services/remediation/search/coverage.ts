/**
 * Which kinds of weakness SPECTRA looks for, and where (Remediate search, 4 Oct 2026).
 *
 * Lets a catalogue result say plainly whether this product checks for that kind at all, and in which
 * technologies, so "no findings" can be read correctly: none found, or never looked for.
 */
import { buildDefaultRegistry } from '../../../analyzers';
import { buildCatalogue } from '../../scan/catalogue';

export interface CweCoverage {
  rules: number;
  technologies: string[];
  analyzers: string[];
  /** The other scanners that report this CWE: secrets, libraries. */
  scanners: string[];
}

let cached: Map<number, CweCoverage> | null = null;

function coverageMap(): Map<number, CweCoverage> {
  if (cached) return cached;
  const map = new Map<number, { rules: number; technologies: Set<string>; analyzers: Set<string>; scanners: Set<string> }>();
  const at = (cwe: number) => {
    let entry = map.get(cwe);
    if (!entry) map.set(cwe, (entry = { rules: 0, technologies: new Set(), analyzers: new Set(), scanners: new Set() }));
    return entry;
  };
  for (const rule of buildCatalogue().rules) {
    for (const cwe of rule.cwe) {
      const entry = at(cwe);
      entry.rules += 1;
      for (const t of rule.technologies) entry.technologies.add(t);
    }
  }
  for (const analyzer of buildDefaultRegistry().list()) for (const cwe of analyzer.cwe) at(cwe).analyzers.add(analyzer.name);
  at(798).scanners.add('Secret detection');
  at(1395).scanners.add('Library advisories');
  cached = new Map(
    [...map].map(([cwe, e]) => [cwe, { rules: e.rules, technologies: [...e.technologies].sort(), analyzers: [...e.analyzers].sort(), scanners: [...e.scanners].sort() }])
  );
  return cached;
}

/** What checks any of these CWEs (an entry together with its descendants). */
export function coverageOf(cwes: readonly number[]): CweCoverage & { checked: boolean } {
  const rules = new Set<number>();
  const technologies = new Set<string>();
  const analyzers = new Set<string>();
  const scanners = new Set<string>();
  let ruleCount = 0;
  for (const cwe of cwes) {
    const c = coverageMap().get(cwe);
    if (!c) continue;
    rules.add(cwe);
    ruleCount += c.rules;
    for (const t of c.technologies) technologies.add(t);
    for (const a of c.analyzers) analyzers.add(a);
    for (const s of c.scanners) scanners.add(s);
  }
  return {
    checked: rules.size > 0,
    rules: ruleCount,
    technologies: [...technologies].sort(),
    analyzers: [...analyzers].sort(),
    scanners: [...scanners].sort(),
  };
}
