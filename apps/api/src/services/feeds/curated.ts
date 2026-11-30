/**
 * Curated vulnerable-symbol files (Phase 2, WP-2.1): which functions of a package an advisory is
 * about, written and reviewed by a person, one YAML file per package under
 * data/advisories/symbols/<Ecosystem>/<package>.yaml. The `cve` field takes any advisory id SPECTRA
 * knows: a CVE, a GHSA (GitHub) or a PYSEC (PyPI) id.
 *
 *   - cve: CVE-2020-14343
 *     package: pyyaml
 *     import_names: [yaml]
 *     affected: "< 5.4"
 *     symbols: [yaml.full_load, yaml.load]
 *     note: load is vulnerable with FullLoader, its default in the affected versions
 *     confidence: high
 *     evidence: https://nvd.nist.gov/vuln/detail/CVE-2020-14343
 *
 * Reachability decides "not reachable" from these, so a wrong entry is a security bug. The loader is
 * strict: an unknown field, a duplicate key or a malformed symbol stops the whole import, and the
 * error names the file, the entry and the line. Every file is checked before anything is written.
 */
import fs from 'node:fs';
import path from 'node:path';
import YAML, { isMap, isSeq, type Document, type Node } from 'yaml';
import { z } from 'zod';
import type { Ecosystem } from '../scan/dependencies';
import { OSV_ECOSYSTEMS } from './osvRecord';

const SYMBOL = /^[A-Za-z_$][\w$]*(?:(?:\.|\/|::)[\w$]+)*$/;
/** An advisory id: a CVE, a GitHub advisory (GHSA-xxxx-xxxx-xxxx) or a PyPI advisory (PYSEC-2020-1). */
const ADVISORY_ID = /^(?:CVE-\d{4}-\d{4,}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}|PYSEC-\d{4}-\d+)$/;

const EntrySchema = z
  .object({
    cve: z.string().regex(ADVISORY_ID, 'must look like CVE-2020-14343, GHSA-6rw7-m34x-6h7x or PYSEC-2020-14'),
    package: z.string().min(1),
    import_names: z.array(z.string().min(1)).min(1, 'needs at least one import name'),
    affected: z.string().min(1),
    symbols: z.array(z.string().regex(SYMBOL, 'must be a dotted name such as yaml.full_load')).min(1, 'needs at least one symbol'),
    note: z.string().optional(),
    confidence: z.enum(['high', 'medium', 'low']),
    evidence: z.string().url('must be a link to the evidence'),
    reviewed_by: z.string().min(1).optional(),
  })
  .strict();

export interface CuratedEntry {
  file: string;
  ecosystem: Ecosystem;
  cve: string;
  package: string;
  importNames: string[];
  affected: string;
  symbols: string[];
  note: string | null;
  confidence: 'high' | 'medium' | 'low';
  evidence: string;
  reviewedBy: string | null;
}

export class CuratedSymbolError extends Error {
  constructor(readonly problems: string[]) {
    super(`curated symbol files have ${problems.length} problem${problems.length === 1 ? '' : 's'}:\n${problems.join('\n')}`);
    this.name = 'CuratedSymbolError';
  }
}

/** The repository's data/advisories folder, found from this module, not the working directory. */
export function advisoriesDataDir(): string {
  return path.resolve(__dirname, '../../../../../data/advisories');
}

/** How a package name becomes its file name: lower case, a scoped npm name's slash written as two underscores. */
export function curatedFileName(ecosystem: Ecosystem, pkg: string): string {
  const name = ecosystem === 'PyPI' ? pkg.toLowerCase().replace(/[_.]+/g, '-') : pkg.toLowerCase();
  return `${name.replace(/\//g, '__')}.yaml`;
}

function lineOf(text: string, offset: number | undefined): number | null {
  if (offset === undefined) return null;
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) if (text.charCodeAt(i) === 10) line += 1;
  return line;
}

function nodeAt(doc: Document, entry: number, fieldPath: readonly PropertyKey[]): Node | null {
  let node: unknown = doc.contents;
  for (const key of [entry, ...fieldPath]) {
    if (isSeq(node) && typeof key === 'number') node = node.items[key];
    else if (isMap(node)) node = node.items.find((pair) => (pair.key as { value?: unknown } | null)?.value === key)?.value ?? node;
    else break;
  }
  return (node as Node) ?? null;
}

/** Check one file and return its entries, or the problems found in it. */
export function parseCuratedFile(file: string, text: string, ecosystem: Ecosystem): { entries: CuratedEntry[]; problems: string[] } {
  const problems: string[] = [];
  const doc = YAML.parseDocument(text, { uniqueKeys: true, prettyErrors: true });
  for (const error of doc.errors) {
    const line = error.linePos?.[0]?.line;
    problems.push(`${file}${line ? `:${line}` : ''}: ${error.message.split('\n')[0]}`);
  }
  if (problems.length) return { entries: [], problems };

  const value = doc.toJS();
  if (!Array.isArray(value)) return { entries: [], problems: [`${file}: must be a list of entries`] };

  const expectedName = path.basename(file);
  const entries: CuratedEntry[] = [];
  value.forEach((item: unknown, index: number) => {
    const label = `entry ${index + 1}${item && typeof item === 'object' && typeof (item as { cve?: unknown }).cve === 'string' ? ` (${(item as { cve: string }).cve})` : ''}`;
    const result = EntrySchema.safeParse(item);
    if (!result.success) {
      for (const issue of result.error.issues) {
        const where = issue.path.length ? issue.path.map((p) => (typeof p === 'number' ? `[${p}]` : p)).join('.').replace(/\.\[/g, '[') : '(entry)';
        const line = lineOf(text, nodeAt(doc, index, issue.path)?.range?.[0]);
        const unknown = issue.code === 'unrecognized_keys' ? `unknown field ${issue.keys.join(', ')}` : issue.message;
        problems.push(`${file}${line ? `:${line}` : ''}: ${label}: ${where}: ${unknown}`);
      }
      return;
    }
    const e = result.data;
    if (curatedFileName(ecosystem, e.package) !== expectedName) {
      const line = lineOf(text, nodeAt(doc, index, ['package'])?.range?.[0]);
      problems.push(`${file}${line ? `:${line}` : ''}: ${label}: package ${e.package} belongs in ${curatedFileName(ecosystem, e.package)}`);
      return;
    }
    entries.push({
      file,
      ecosystem,
      cve: e.cve,
      package: e.package,
      importNames: e.import_names,
      affected: e.affected,
      symbols: [...new Set(e.symbols)],
      note: e.note ?? null,
      confidence: e.confidence,
      evidence: e.evidence,
      reviewedBy: e.reviewed_by ?? null,
    });
  });
  return { entries, problems };
}

/**
 * Every curated file under <dir>/symbols, checked as a whole. Throws CuratedSymbolError listing every
 * problem when any file is wrong, so a partly valid set is never written.
 */
export function loadCuratedSymbols(dir = advisoriesDataDir()): CuratedEntry[] {
  const root = path.join(dir, 'symbols');
  if (!fs.existsSync(root)) return [];
  const entries: CuratedEntry[] = [];
  const problems: string[] = [];
  for (const folder of fs.readdirSync(root).sort()) {
    const full = path.join(root, folder);
    if (!fs.statSync(full).isDirectory()) continue;
    if (!OSV_ECOSYSTEMS.includes(folder as Ecosystem)) {
      problems.push(`${path.join('symbols', folder)}: not an ecosystem SPECTRA scans (${OSV_ECOSYSTEMS.join(', ')})`);
      continue;
    }
    for (const name of fs.readdirSync(full).sort()) {
      if (!/\.ya?ml$/.test(name)) continue;
      const file = path.join('symbols', folder, name);
      const parsed = parseCuratedFile(file, fs.readFileSync(path.join(full, name), 'utf8'), folder as Ecosystem);
      entries.push(...parsed.entries);
      problems.push(...parsed.problems);
    }
  }
  if (problems.length) throw new CuratedSymbolError(problems);
  return entries;
}
