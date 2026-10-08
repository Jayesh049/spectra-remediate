/**
 * Which findings answer a search, best first, and why (Remediate search, 4 Oct 2026).
 *
 * Pure and deterministic. A finding is only ever a result because something in the query matched
 * something the scanner recorded about it; each match adds to its score and says so in `reasons`.
 */
import type { ParsedQuery, Severity } from './query';

export type CandidateSource = 'fixable' | 'code' | 'secret' | 'config' | 'library' | 'hygiene' | 'runtime';

export interface SearchCandidate {
  ref: { kind: 'remediation' | 'scan'; id: string };
  source: CandidateSource;
  title: string;
  /** Lower-cased words of the title, message, explanation and attack type, for word matching. */
  text: string;
  cwe: number[];
  severity: Severity;
  ruleIds: string[];
  file: string | null;
  line: number | null;
  endLine: number | null;
  package?: { name: string; version: string | null; fixedVersion: string | null; advisoryId: string | null; aliases: string[] };
}

export interface QueryMeaning {
  parsed: ParsedQuery;
  /** CWE ids typed in the query. */
  asked: ReadonlySet<number>;
  /** Their descendants in the research tree (a child of what was asked for is still that kind). */
  askedTree: ReadonlySet<number>;
  /** Catalogue entries the words named, with the entry name for the reason. */
  named: ReadonlyMap<number, string>;
  /** Descendants of the named entries, mapped to the name of the entry they descend from. */
  namedTree: ReadonlyMap<number, string>;
}

export interface RankedCandidate extends SearchCandidate {
  score: number;
  reasons: string[];
  /** It is the kind of vulnerability asked for (by CWE id or by name), not only a word or place match. */
  kindMatch: boolean;
  /** It is the kind the words named ("Server Banner Grabbing"), which is narrower than a CWE list. */
  namedMatch: boolean;
}

const SEVERITY_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const endsWithPath = (file: string, path: string) => {
  const f = file.toLowerCase();
  return f === path || f.endsWith(`/${path}`);
};

export function rankCandidates(candidates: readonly SearchCandidate[], meaning: QueryMeaning): RankedCandidate[] {
  const { parsed } = meaning;
  const ranked: RankedCandidate[] = [];

  for (const c of candidates) {
    if (parsed.severities.length && !parsed.severities.includes(c.severity)) continue;
    let score = 0;
    const reasons: string[] = [];

    // The kind of vulnerability.
    // An audit tracker often lists several ids for one issue ("CWE: 16, 200"); a finding that carries
    // more of them is the closer match.
    const askedHits = c.cwe.filter((id) => meaning.asked.has(id));
    const askedTreeHit = askedHits.length ? undefined : c.cwe.find((id) => meaning.askedTree.has(id));
    if (askedHits.length) {
      score += 60 + 10 * (askedHits.length - 1);
      reasons.push(`${askedHits.map((id) => `CWE-${id}`).join(' and ')} as asked`);
    } else if (askedTreeHit !== undefined) {
      score += 45;
      reasons.push(`CWE-${askedTreeHit}, a kind of what was asked for`);
    }
    const namedHit = c.cwe.find((id) => meaning.named.has(id));
    const namedTreeHit = namedHit === undefined ? c.cwe.find((id) => meaning.namedTree.has(id)) : undefined;
    if (namedHit !== undefined) {
      score += 50;
      reasons.push(`CWE-${namedHit}: ${meaning.named.get(namedHit)}`);
    } else if (namedTreeHit !== undefined) {
      score += 35;
      reasons.push(`CWE-${namedTreeHit}, a kind of ${meaning.namedTree.get(namedTreeHit)}`);
    }

    // Where it is.
    if (c.file) {
      for (const at of parsed.fileLines) {
        if (!endsWithPath(c.file, at.path)) continue;
        const start = c.line ?? 0;
        const end = c.endLine ?? start;
        if (start > 0 && at.line <= end && at.endLine >= start) {
          score += 100;
          reasons.push(`at ${c.file}:${start === end ? start : `${start}-${end}`}`);
        } else {
          score += 40;
          reasons.push(`in ${c.file}`);
        }
        break;
      }
      if (!parsed.fileLines.some((at) => endsWithPath(c.file!, at.path))) {
        const pathHit = parsed.paths.find((p) => c.file!.toLowerCase().includes(p));
        if (pathHit) {
          score += 40;
          reasons.push(`in ${c.file}`);
        }
      }
    }

    // Library advisories and packages.
    if (c.package) {
      const ids = [c.package.advisoryId, ...c.package.aliases].filter(Boolean).map((id) => id!.toUpperCase());
      const advisory = parsed.advisoryIds.find((id) => ids.includes(id));
      if (advisory) {
        score += 80;
        reasons.push(`advisory ${advisory}`);
      }
      const name = c.package.name.toLowerCase();
      if (parsed.terms.includes(name) || parsed.paths.includes(name)) {
        score += 60;
        reasons.push(`package ${c.package.name}`);
      }
    }

    // The rule that found it.
    const rule = parsed.ruleIds.find((r) => c.ruleIds.some((id) => id.toLowerCase() === r || id.toLowerCase().startsWith(`${r}.`)));
    if (rule) {
      score += 40;
      reasons.push(`rule ${rule}`);
    }

    // Words in its title and description. They strengthen a finding something else matched; on their
    // own they count only when every word typed is there, so "ldap injection" never returns a NoSQL
    // injection just because both say "injection".
    const words = parsed.terms.filter((t) => c.text.includes(t));
    const everyWord = parsed.terms.length > 0 && words.length === parsed.terms.length;
    if (words.length && (score > 0 || everyWord)) {
      score += 8 * words.length;
      reasons.push(`mentions ${words.map((w) => `"${w}"`).join(', ')}`);
    }

    const namedMatch = namedHit !== undefined || namedTreeHit !== undefined;
    const kindMatch = namedMatch || askedHits.length > 0 || askedTreeHit !== undefined;
    if (score > 0) ranked.push({ ...c, score, reasons, kindMatch, namedMatch });
  }

  return ranked.sort(
    (a, b) =>
      b.score - a.score ||
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      (a.file ?? '').localeCompare(b.file ?? '') ||
      (a.line ?? 0) - (b.line ?? 0) ||
      a.ref.id.localeCompare(b.ref.id)
  );
}
