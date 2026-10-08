/**
 * Search for a vulnerability in one analysed project (Remediate search, 4 Oct 2026).
 *
 * The answer has two parts: what was found in this project, best match first, each checked against
 * the file as it is now; and what the vulnerability is (the catalogue), with how many of it this
 * project has and whether SPECTRA checks for it at all.
 */
import { VULNERABILITY_RULES } from '../../rules/vulnerabilityRules';
import { catalogueVersion, getEntries, searchCatalogue, withDescendants, type CatalogueEntryRow } from '../../catalogue/store';
import type { RemediationRepository, SessionRecord } from '../repository';
import { ProjectWorkspace } from '../workspace';
import { fixableCandidates, scanCandidates, withoutCovered, type FixableCandidate, type ScanCandidate } from './candidates';
import { coverageOf, type CweCoverage } from './coverage';
import { fixabilityOfFixable, fixabilityOfScan, type Fixability } from './fixability';
import { locateFixable, locateScanFinding, type LocationCheck } from './locate';
import { parseQuery, type ParsedQuery } from './query';
import { rankCandidates, type RankedCandidate } from './rank';

export interface ProjectResult {
  ref: { kind: 'remediation' | 'scan'; id: string };
  source: RankedCandidate['source'];
  title: string;
  cwe: number[];
  severity: RankedCandidate['severity'];
  ruleIds: string[];
  file: string | null;
  line: number | null;
  endLine: number | null;
  package: RankedCandidate['package'] | null;
  score: number;
  reasons: string[];
  /** The kind of vulnerability asked for, by CWE id or by name. */
  kindMatch: boolean;
  /** The kind the words named, which is narrower than a CWE list. */
  namedMatch: boolean;
  location: LocationCheck;
  fix: Fixability;
  /** The scanner's own advice for this finding, when it gave one. */
  remediation: string | null;
}

export interface CatalogueResult {
  id: string;
  cweId: number;
  kind: CatalogueEntryRow['kind'];
  name: string;
  status: string;
  usage: string | null;
  summary: string;
  aliases: string[];
  /** Findings in this project of this kind or a kind under it. */
  inProject: number;
  checkedBy: CweCoverage & { checked: boolean };
  mitigations: number;
}

export interface SearchResponse {
  query: { text: string; understood: string[] };
  catalogueVersion: string | null;
  project: { total: number; results: ProjectResult[] };
  catalogue: CatalogueResult[];
}

const KNOWN_RULE_IDS = new Set(VULNERABILITY_RULES.map((r) => r.id.toLowerCase()));
const EXACT = 10; // searchCatalogue gives an exact alias or name match this much

export async function searchSession(
  repo: RemediationRepository,
  session: SessionRecord,
  text: string,
  options: { limit?: number } = {}
): Promise<SearchResponse> {
  const limit = Math.min(Math.max(options.limit ?? 25, 1), 100);
  const parsed = parseQuery(text, KNOWN_RULE_IDS);
  const version = (await catalogueVersion())?.version ?? null;

  // What the words name in the catalogue: exact matches when there are any, else the best three.
  const matches = parsed.words ? await searchCatalogue(parsed.words, 10, parsed.phrase) : [];
  const exact = matches.filter((m) => m.rank >= EXACT);
  const namedEntries = (exact.length ? exact : matches.slice(0, 3)).map((m) => m.entry);
  const askedEntries = await getEntries(parsed.cweIds);

  const named = new Map(namedEntries.map((e) => [e.cweId, shortName(e.name)]));
  const namedTree = new Map<number, string>();
  for (const e of namedEntries) for (const id of await withDescendants([e.cweId])) if (!namedTree.has(id)) namedTree.set(id, shortName(e.name));
  const asked = new Set(parsed.cweIds);
  const askedTree = new Set(await withDescendants(parsed.cweIds));

  const fixable = fixableCandidates(await repo.listFindings(session.id));
  const scan = withoutCovered(await scanCandidates(session.tenantId, session.projectId), fixable);
  const ranked = rankCandidates([...fixable, ...scan], { parsed, asked, askedTree, named, namedTree });

  const ws = new ProjectWorkspace(session.tenantId, session.projectId);
  const files = new Map<string, string | null>();
  const reader = { readSource: (rel: string) => (files.has(rel) ? files.get(rel)! : (files.set(rel, ws.readSource(rel)), files.get(rel)!)) };

  const results: ProjectResult[] = ranked.slice(0, limit).map((r) => {
    const fixableHit = r.ref.kind === 'remediation' ? (r as RankedCandidate & FixableCandidate) : null;
    const scanHit = r.ref.kind === 'scan' ? (r as RankedCandidate & ScanCandidate) : null;
    return {
      ref: r.ref,
      source: r.source,
      title: r.title,
      cwe: r.cwe,
      severity: r.severity,
      ruleIds: r.ruleIds,
      file: r.file,
      line: r.line,
      endLine: r.endLine,
      package: r.package ?? null,
      score: r.score,
      reasons: r.reasons,
      kindMatch: r.kindMatch,
      namedMatch: r.namedMatch,
      location: fixableHit ? locateFixable(reader, fixableHit.record) : locateScanFinding(reader, scanHit!.evidence),
      fix: fixableHit ? fixabilityOfFixable(fixableHit.record.vulnClass) : fixabilityOfScan({ kind: scanHit!.evidence.kind, ruleId: scanHit!.evidence.ruleId, package: r.package ?? null }),
      remediation: scanHit?.remediation || null,
    };
  });

  // The catalogue part: entries asked for by id first, then what the words named, then other matches.
  const entries = uniqueEntries([...askedEntries, ...namedEntries, ...matches.map((m) => m.entry)]).slice(0, 8);
  const all = [...fixable, ...scan];
  const catalogue: CatalogueResult[] = [];
  for (const e of entries) {
    const tree = await withDescendants([e.cweId]);
    const kinds = new Set(e.kind === 'category' ? [...e.members, ...tree] : tree);
    catalogue.push({
      id: e.id,
      cweId: e.cweId,
      kind: e.kind,
      name: e.name,
      status: e.status,
      usage: e.usage,
      summary: e.description.split('\n\n')[0],
      aliases: e.aliases.slice(0, 8),
      inProject: all.filter((c) => c.cwe.some((id) => kinds.has(id))).length,
      checkedBy: coverageOf([...kinds]),
      mitigations: e.mitigations.length,
    });
  }

  return {
    query: { text: parsed.text, understood: understood(parsed, askedEntries, namedEntries) },
    catalogueVersion: version,
    project: { total: ranked.length, results },
    catalogue,
  };
}

/** The query as SPECTRA read it, in words, so a surprising result can be explained. */
function understood(parsed: ParsedQuery, asked: readonly CatalogueEntryRow[], named: readonly CatalogueEntryRow[]): string[] {
  const out: string[] = [];
  if (parsed.checklist) out.push('an OWASP testing checklist category, read as the weaknesses it tests for');
  for (const id of parsed.cweIds) out.push(`CWE-${id}${asked.find((e) => e.cweId === id) ? `: ${shortName(asked.find((e) => e.cweId === id)!.name)}` : ''}`);
  for (const e of named) out.push(`"${parsed.phrase || parsed.words}" means CWE-${e.cweId}: ${shortName(e.name)}`);
  for (const id of parsed.advisoryIds) out.push(`advisory ${id}`);
  for (const at of parsed.fileLines) out.push(`${at.path} line ${at.line === at.endLine ? at.line : `${at.line}-${at.endLine}`}`);
  for (const p of parsed.paths) out.push(`file or folder "${p}"`);
  for (const r of parsed.ruleIds) out.push(`rule ${r}`);
  if (parsed.severities.length) out.push(`only ${parsed.severities.join(', ')} severity`);
  if (parsed.words && !named.length) out.push(`words: ${parsed.words}`);
  return out;
}

/** MITRE names put the common name in brackets: "Improper Neutralization ... ('SQL Injection')". */
function shortName(name: string): string {
  return /\('([^']+)'\)\s*$/.exec(name)?.[1] ?? name;
}

function uniqueEntries(entries: readonly CatalogueEntryRow[]): CatalogueEntryRow[] {
  const seen = new Set<number>();
  return entries.filter((e) => (seen.has(e.cweId) ? false : (seen.add(e.cweId), true)));
}
