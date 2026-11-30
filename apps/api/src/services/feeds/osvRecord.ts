/**
 * One OSV record, turned into what the advisory store keeps (Phase 2, WP-2.1).
 *
 * The rules that decide what the scanner matches on (which ranges, which version lists, the summary
 * line, the fixed version) are the ones scripts/osv-refresh.mjs has always used, line for line, so a
 * snapshot exported from the store matches exactly what the scanner matched before. What the refresh
 * threw away is now kept: when the record was last modified, whether it was withdrawn, its CWE ids,
 * the functions it names, and the record itself.
 */
import crypto from 'node:crypto';
import type { Ecosystem } from '../scan/dependencies';
import type { Advisory, AdvisoryRange } from '../scan/osv';
import { cvss3BaseScore, LABEL_SCORE } from './osvZip';

export const OSV_ECOSYSTEMS: readonly Ecosystem[] = ['npm', 'PyPI', 'Maven', 'NuGet', 'Go', 'crates.io', 'Packagist', 'RubyGems'];

export interface AdvisoryRow {
  id: string;
  aliases: string[];
  summary: string;
  /** As OSV wrote it; compared as a timestamp in the database. */
  modified: string;
  /** As OSV wrote it, kept as text so the exported snapshot is byte-for-byte what it was. */
  published: string | null;
  withdrawn: string | null;
  cvssVector: string | null;
  cvssScore: number | null;
  cvssSource: 'vector' | 'label' | null;
  isMalicious: boolean;
  cweIds: number[];
  rawSha256: string;
  raw: unknown;
}

export interface AffectedRow {
  advisoryId: string;
  ecosystem: Ecosystem;
  package: string;
  /** Position in the record's affected list: some records name the same package twice. */
  entryIndex: number;
  ranges: AdvisoryRange[];
  versions: string[];
}

export interface SymbolRow {
  advisoryId: string;
  ecosystem: Ecosystem;
  package: string;
  symbol: string;
  source: 'curated' | 'fix_diff' | 'metadata';
  confidence: 'high' | 'medium' | 'low';
  evidenceUrl: string | null;
  reviewedBy: string | null;
  note: string | null;
}

export interface ParsedRecord {
  advisory: AdvisoryRow;
  affected: AffectedRow[];
  symbols: SymbolRow[];
}

/* eslint-disable @typescript-eslint/no-explicit-any */
type OsvRange = { type?: string; events?: Array<Record<string, string | undefined>> };

/** Ranges as the scanner reads them: SEMVER and ECOSYSTEM only, each window introduced to fixed or last affected. */
export function rangesOf(affected: { ranges?: OsvRange[] }): AdvisoryRange[] {
  const ranges: AdvisoryRange[] = [];
  for (const range of affected.ranges ?? []) {
    if (range.type !== 'SEMVER' && range.type !== 'ECOSYSTEM') continue;
    let current: AdvisoryRange | null = null;
    for (const event of range.events ?? []) {
      if (event.introduced !== undefined) {
        if (current) ranges.push(current);
        current = { introduced: event.introduced };
      } else if (event.fixed !== undefined || event.last_affected !== undefined) {
        const end: AdvisoryRange = event.fixed !== undefined ? { fixed: event.fixed } : { lastAffected: event.last_affected };
        ranges.push({ ...(current ?? { introduced: '0' }), ...end });
        current = null;
      }
    }
    if (current) ranges.push(current);
  }
  return ranges;
}

function cweIdsOf(record: any): number[] {
  const ids = record?.database_specific?.cwe_ids;
  if (!Array.isArray(ids)) return [];
  const out = new Set<number>();
  for (const id of ids) {
    const m = /^CWE-(\d+)$/.exec(String(id));
    if (m) out.add(Number(m[1]));
  }
  return [...out].sort((a, b) => a - b);
}

/** Functions an ecosystem's own database names: Go lists imports and symbols, RustSec lists functions. */
function metadataSymbols(affected: any, ecosystem: Ecosystem): string[] {
  const specific = affected?.ecosystem_specific;
  if (!specific) return [];
  const out: string[] = [];
  // PyPI records (pypa/advisory-database) name import paths the same way Go records do.
  if ((ecosystem === 'Go' || ecosystem === 'PyPI') && Array.isArray(specific.imports)) {
    for (const entry of specific.imports) {
      if (typeof entry?.path !== 'string') continue;
      const symbols = Array.isArray(entry.symbols) ? entry.symbols.filter((s: unknown) => typeof s === 'string') : [];
      // No symbols listed means the whole package is affected; the package path stands for all of it.
      if (!symbols.length) out.push(entry.path);
      for (const symbol of symbols) out.push(`${entry.path}.${symbol}`);
    }
  }
  if (ecosystem === 'crates.io' && Array.isArray(specific.affects?.functions)) {
    for (const fn of specific.affects.functions) if (typeof fn === 'string') out.push(fn);
  }
  return [...new Set(out)];
}

/**
 * Parse one record for one ecosystem's export. The same GHSA record appears in several zips when it
 * affects packages in several ecosystems; each import keeps only that ecosystem's affected entries.
 */
export function parseOsvRecord(record: any, ecosystem: Ecosystem, bytes?: Buffer): ParsedRecord {
  if (!record || typeof record.id !== 'string') throw new Error('record has no id');
  if (typeof record.modified !== 'string') throw new Error(`${record.id}: record has no modified time`);

  const vector: string | undefined = (record.severity ?? []).find((s: any) => /^CVSS_V3/.test(String(s?.type)))?.score;
  const label = LABEL_SCORE[String(record.database_specific?.severity ?? '').toUpperCase()];
  // Same rule as the refresh: a vector wins, even when it cannot be read; the label is only a fallback.
  const cvssScore = vector ? cvss3BaseScore(vector) : label ?? null;
  const cvssSource: AdvisoryRow['cvssSource'] = vector ? (cvssScore === null ? null : 'vector') : label !== undefined ? 'label' : null;
  const isMalicious = record.id.startsWith('MAL-');

  const text = bytes ?? Buffer.from(JSON.stringify(record));
  const advisory: AdvisoryRow = {
    id: record.id,
    aliases: Array.isArray(record.aliases) ? record.aliases.filter((a: unknown) => typeof a === 'string') : [],
    summary: (record.summary || record.details || record.id).split('\n')[0].slice(0, 300),
    modified: record.modified,
    published: typeof record.published === 'string' && record.published ? record.published : null,
    withdrawn: typeof record.withdrawn === 'string' && record.withdrawn ? record.withdrawn : null,
    cvssVector: vector ?? null,
    cvssScore,
    cvssSource,
    isMalicious,
    cweIds: cweIdsOf(record),
    rawSha256: crypto.createHash('sha256').update(text).digest('hex'),
    raw: record,
  };

  const affectedRows: AffectedRow[] = [];
  const symbols: SymbolRow[] = [];
  (record.affected ?? []).forEach((affected: any, entryIndex: number) => {
    if (affected?.package?.ecosystem !== ecosystem) return;
    const name: string = affected.package.name;
    for (const symbol of metadataSymbols(affected, ecosystem)) {
      symbols.push({
        advisoryId: record.id,
        ecosystem,
        package: name,
        symbol,
        source: 'metadata',
        confidence: 'high',
        evidenceUrl: typeof affected.database_specific?.source === 'string' ? affected.database_specific.source : null,
        reviewedBy: null,
        note: null,
      });
    }
    const ranges = rangesOf(affected);
    const versions: string[] = affected.versions ?? [];
    // Long version lists repeat what the ranges say; malicious packages list the exact bad versions.
    const keepVersions = isMalicious || !ranges.length ? versions : versions.length <= 20 ? versions : [];
    if (!ranges.length && !keepVersions.length) return;
    affectedRows.push({ advisoryId: record.id, ecosystem, package: name, entryIndex, ranges, versions: keepVersions });
  });

  // De-duplicate symbols the same package lists twice.
  const seen = new Set<string>();
  const uniqueSymbols = symbols.filter((s) => {
    const key = `${s.package}\u0000${s.symbol}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  return { advisory, affected: affectedRows, symbols: uniqueSymbols };
}

/** The scanner's advisory for one affected entry: the same shape and fields osv-refresh has always written. */
export function snapshotAdvisoryOf(
  advisory: Pick<AdvisoryRow, 'id' | 'aliases' | 'summary' | 'cvssScore' | 'published'>,
  affected: Pick<AffectedRow, 'ecosystem' | 'package' | 'ranges' | 'versions'>
): Advisory {
  const fixed = affected.ranges.map((r) => r.fixed).filter((v): v is string => Boolean(v));
  return {
    id: advisory.id,
    ...(advisory.aliases.length ? { aliases: advisory.aliases } : {}),
    ecosystem: affected.ecosystem,
    package: affected.package,
    summary: advisory.summary,
    ...(advisory.cvssScore !== null ? { cvss: advisory.cvssScore } : {}),
    ...(affected.ranges.length ? { ranges: affected.ranges } : {}),
    ...(affected.versions.length ? { versions: affected.versions } : {}),
    ...(fixed.length ? { fixedVersion: fixed[fixed.length - 1] } : {}),
    ...(advisory.published ? { published: advisory.published } : {}),
  };
}

/** What the scanner would see from this record: what osv-refresh produced, minus withdrawn records. */
export function snapshotAdvisoriesOf(parsed: ParsedRecord): Advisory[] {
  if (parsed.advisory.withdrawn) return [];
  return parsed.affected.map((a) => snapshotAdvisoryOf(parsed.advisory, a));
}
