/**
 * Package names and the names code imports them by (Phase 2, WP-2.1).
 *
 * Reachability looks for imports in the code, and code does not always import a package by the name
 * it was installed under: `pip install pyyaml` is `import yaml`, `beautifulsoup4` is `bs4`. Where the
 * rule is mechanical (npm, Go, crates.io) it is computed; where it is not, a reviewed list in
 * data/advisories/import-names.yaml says it, together with the import names in the curated symbol
 * files. Only the reviewed names are stored; the mechanical ones are worked out when needed.
 */
import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import { z } from 'zod';
import type { Ecosystem } from '../scan/dependencies';
import { advisoriesDataDir, type CuratedEntry } from './curated';
import { OSV_ECOSYSTEMS } from './osvRecord';

export type ImportNameMap = Map<string, string[]>;

const FileSchema = z.record(z.string(), z.record(z.string(), z.array(z.string().min(1)).min(1)));

function key(ecosystem: Ecosystem, pkg: string): string {
  return `${ecosystem}|${normalisePackage(ecosystem, pkg)}`;
}

/** Names as each registry compares them, the same folding the scanner's matcher uses. */
export function normalisePackage(ecosystem: Ecosystem, pkg: string): string {
  switch (ecosystem) {
    case 'PyPI':
      return pkg.toLowerCase().replace(/[_.]+/g, '-');
    case 'NuGet':
    case 'Packagist':
    case 'crates.io':
      return pkg.toLowerCase();
    default:
      return pkg;
  }
}

export function defaultImportNamesFile(): string {
  return path.join(advisoriesDataDir(), 'import-names.yaml');
}

/** The reviewed list, plus the import names the curated symbol files declare. */
export function loadImportNameMap(file = defaultImportNamesFile(), curated: readonly CuratedEntry[] = []): ImportNameMap {
  const map: ImportNameMap = new Map();
  const add = (ecosystem: Ecosystem, pkg: string, names: readonly string[]) => {
    const k = key(ecosystem, pkg);
    map.set(k, [...new Set([...(map.get(k) ?? []), ...names])]);
  };
  if (fs.existsSync(file)) {
    const parsed = FileSchema.safeParse(YAML.parse(fs.readFileSync(file, 'utf8'), { uniqueKeys: true }) ?? {});
    if (!parsed.success) throw new Error(`${file}: ${parsed.error.issues[0].path.join('.')}: ${parsed.error.issues[0].message}`);
    for (const [ecosystem, packages] of Object.entries(parsed.data)) {
      if (!OSV_ECOSYSTEMS.includes(ecosystem as Ecosystem)) throw new Error(`${file}: ${ecosystem} is not an ecosystem SPECTRA scans`);
      for (const [pkg, names] of Object.entries(packages)) add(ecosystem as Ecosystem, pkg, names);
    }
  }
  for (const entry of curated) add(entry.ecosystem, entry.package, entry.importNames);
  return map;
}

/** The reviewed names, as rows for the package_import_name table. */
export function importNameRows(map: ImportNameMap): Array<{ ecosystem: Ecosystem; package: string; importName: string }> {
  const rows: Array<{ ecosystem: Ecosystem; package: string; importName: string }> = [];
  for (const [k, names] of map) {
    const at = k.indexOf('|');
    const ecosystem = k.slice(0, at) as Ecosystem;
    const pkg = k.slice(at + 1);
    for (const importName of names) rows.push({ ecosystem, package: pkg, importName });
  }
  return rows.sort((a, b) => a.ecosystem.localeCompare(b.ecosystem) || a.package.localeCompare(b.package) || a.importName.localeCompare(b.importName));
}

/** The names code uses to import a package. Empty when the ecosystem gives no reliable rule. */
export function importNamesFor(ecosystem: Ecosystem, pkg: string, map: ImportNameMap): string[] {
  const reviewed = map.get(key(ecosystem, pkg));
  switch (ecosystem) {
    case 'npm':
    case 'Go':
    case 'NuGet':
    case 'RubyGems':
      return [...new Set([pkg, ...(reviewed ?? [])])];
    case 'PyPI':
      return reviewed?.length ? reviewed : [normalisePackage('PyPI', pkg).replace(/-/g, '_')];
    case 'crates.io':
      return reviewed?.length ? reviewed : [pkg.replace(/-/g, '_')];
    default:
      // Maven coordinates and Composer names say nothing about the classes or namespaces inside.
      return reviewed ?? [];
  }
}

/** Whether an import specifier in code refers to this package: `lodash/template` belongs to lodash, `yaml.loader` to pyyaml. */
export function importBelongsTo(ecosystem: Ecosystem, pkg: string, specifier: string, map: ImportNameMap): boolean {
  const separator = ecosystem === 'npm' || ecosystem === 'Go' ? '/' : ecosystem === 'crates.io' ? '::' : '.';
  return importNamesFor(ecosystem, pkg, map).some((name) => specifier === name || specifier.startsWith(name + separator));
}
