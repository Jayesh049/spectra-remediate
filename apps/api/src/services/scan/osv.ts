/**
 * Matching what the application is made of against what is known to be vulnerable
 * (Phase 1, WP-1.4).
 *
 * The advisory data is a local snapshot, refreshed by a job on a trusted host: the analysis step has
 * no network, and a scan that reaches the internet is neither reproducible nor safe. Every scan
 * records which snapshot it used.
 *
 * Malicious packages (advisories whose id starts `MAL-`) are treated as critical whatever their
 * score says: a package built to steal credentials is not a severity discussion.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { dependencyFingerprint } from './fingerprint';
import type { Dependency, Ecosystem } from './dependencies';

export interface AdvisoryRange {
  introduced?: string;
  fixed?: string;
  lastAffected?: string;
}

export interface Advisory {
  id: string;
  aliases?: string[];
  ecosystem: Ecosystem;
  package: string;
  summary: string;
  details?: string;
  /** CVSS base score, when the advisory carries one. */
  cvss?: number;
  ranges?: AdvisoryRange[];
  /** Exact affected versions, when the advisory lists them instead of ranges. */
  versions?: string[];
  fixedVersion?: string;
  references?: string[];
  published?: string;
}

export interface AdvisorySnapshot {
  /** When the snapshot was taken, so a finding can say how fresh the data was. */
  generatedAt: string;
  source: string;
  advisories: Advisory[];
}

export interface DependencyFinding {
  fingerprint: string;
  ruleId: string;
  advisoryId: string;
  aliases: string[];
  ecosystem: Ecosystem;
  package: string;
  version: string;
  manifest: string;
  direct: boolean;
  title: string;
  message: string;
  remediation: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  confidence: 'high';
  malicious: boolean;
  fixedVersion: string | null;
  cvss: number | null;
  snapshot: string;
}

/** Split a version into comparable parts, ignoring anything after a pre-release marker. */
function parts(version: string): number[] {
  const core = version.split(/[-+]/)[0];
  return core.split('.').map((piece) => {
    const n = Number.parseInt(piece.replace(/[^0-9].*$/, ''), 10);
    return Number.isFinite(n) ? n : 0;
  });
}

/**
 * Compare pre-release labels the way semver does: dot or dash separated identifiers, numbers by
 * value, words alphabetically. A Go pseudo-version's timestamp (0.0.0-20220314234659-1baeb1ce4c0b)
 * orders correctly this way.
 */
function comparePreRelease(a: string, b: string): number {
  const left = a.split(/[.-]/);
  const right = b.split(/[.-]/);
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    const l = left[i];
    const r = right[i];
    if (l === undefined) return -1;
    if (r === undefined) return 1;
    if (l === r) continue;
    const ln = /^\d+$/.test(l) ? Number(l) : NaN;
    const rn = /^\d+$/.test(r) ? Number(r) : NaN;
    if (!Number.isNaN(ln) && !Number.isNaN(rn)) return ln < rn ? -1 : 1;
    if (!Number.isNaN(ln)) return -1; // numbers sort before words
    if (!Number.isNaN(rn)) return 1;
    return l < r ? -1 : 1;
  }
  return 0;
}

/** -1, 0 or 1, for the release versions lockfiles hold in every ecosystem we read. */
export function compareVersions(a: string, b: string): number {
  const left = parts(a);
  const right = parts(b);
  const length = Math.max(left.length, right.length);
  for (let i = 0; i < length; i++) {
    const l = left[i] ?? 0;
    const r = right[i] ?? 0;
    if (l !== r) return l < r ? -1 : 1;
  }
  // A pre-release sorts before the release it leads to: 1.0.0-rc1 < 1.0.0.
  const preA = /-(.+?)(?:\+.*)?$/.exec(a.replace(/^[^-]*?(?=-)/, ''))?.[1];
  const preB = /-(.+?)(?:\+.*)?$/.exec(b.replace(/^[^-]*?(?=-)/, ''))?.[1];
  if (Boolean(preA) !== Boolean(preB)) return preA ? -1 : 1;
  if (preA && preB) return comparePreRelease(preA, preB);
  return 0;
}

export function isAffected(version: string, advisory: Advisory): boolean {
  if (advisory.versions?.length) {
    if (advisory.versions.includes(version)) return true;
    if (!advisory.ranges?.length) return false;
  }

  for (const range of advisory.ranges ?? []) {
    const afterIntroduced = !range.introduced || range.introduced === '0' || compareVersions(version, range.introduced) >= 0;
    const beforeFixed = !range.fixed || compareVersions(version, range.fixed) < 0;
    const withinLastAffected = !range.lastAffected || compareVersions(version, range.lastAffected) <= 0;
    if (afterIntroduced && beforeFixed && withinLastAffected) return true;
  }
  return false;
}

export function severityOf(advisory: Advisory): DependencyFinding['severity'] {
  if (advisory.id.startsWith('MAL-')) return 'critical';
  const score = advisory.cvss ?? 0;
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

/** The last snapshot read, kept while its file is unchanged: a refreshed snapshot runs to tens of megabytes. */
let loaded: { file: string; mtimeMs: number; snapshot: AdvisorySnapshot } | null = null;

/**
 * Where `npm run osv:refresh` keeps its downloads and the snapshot it builds: local application
 * data, outside any synced folder, unless AISE_OSV_DIR says otherwise. Same rule as the script.
 */
export function osvDataDir(): string {
  if (process.env.AISE_OSV_DIR) return process.env.AISE_OSV_DIR;
  if (process.env.LOCALAPPDATA) return path.join(process.env.LOCALAPPDATA, 'spectra', 'osv');
  return path.join(os.homedir(), '.cache', 'spectra', 'osv');
}

/**
 * Load the snapshot from disk. Missing or unreadable data is reported, never guessed around. In
 * order: a path given by the caller, AISE_OSV_SNAPSHOT, the snapshot `npm run osv:refresh` built, and
 * the small seed in the repository.
 */
export function loadSnapshot(snapshotPath?: string): AdvisorySnapshot | null {
  const refreshed = path.join(osvDataDir(), 'osv-snapshot.json');
  const seed = path.resolve(process.cwd(), '../../data/osv/snapshot.json');
  const file = snapshotPath ?? process.env.AISE_OSV_SNAPSHOT ?? (fs.existsSync(refreshed) ? refreshed : seed);
  try {
    const { mtimeMs } = fs.statSync(file);
    if (loaded && loaded.file === file && loaded.mtimeMs === mtimeMs) return loaded.snapshot;
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as AdvisorySnapshot;
    if (!Array.isArray(parsed.advisories)) return null;
    loaded = { file, mtimeMs, snapshot: parsed };
    return parsed;
  } catch {
    return null;
  }
}

/** Names as each registry compares them: PyPI folds case and separators, NuGet and Packagist fold case. */
function normaliseName(ecosystem: Ecosystem, name: string): string {
  switch (ecosystem) {
    case 'PyPI':
      return name.toLowerCase().replace(/[_.]+/g, '-');
    case 'NuGet':
    case 'Packagist':
    case 'crates.io':
      return name.toLowerCase();
    default:
      return name;
  }
}

/** Advisories by ecosystem and package, built once per snapshot: a refreshed one has 300,000 of them. */
const indexes = new WeakMap<AdvisorySnapshot, Map<string, Advisory[]>>();

function indexOf(snapshot: AdvisorySnapshot): Map<string, Advisory[]> {
  const cached = indexes.get(snapshot);
  if (cached) return cached;
  const byPackage = new Map<string, Advisory[]>();
  for (const advisory of snapshot.advisories) {
    const key = `${advisory.ecosystem}|${normaliseName(advisory.ecosystem, advisory.package)}`;
    const list = byPackage.get(key) ?? [];
    list.push(advisory);
    byPackage.set(key, list);
  }
  indexes.set(snapshot, byPackage);
  return byPackage;
}

/** One finding per vulnerable package version, with the advisory and the version that fixes it. */
export function matchAdvisories(
  dependencies: readonly Dependency[],
  snapshot: AdvisorySnapshot | null
): { findings: DependencyFinding[]; snapshotAge: string | null } {
  if (!snapshot) return { findings: [], snapshotAge: null };

  const byPackage = indexOf(snapshot);
  const findings: DependencyFinding[] = [];
  const seen = new Set<string>();

  for (const dependency of dependencies) {
    const key = `${dependency.ecosystem}|${normaliseName(dependency.ecosystem, dependency.name)}`;
    // One vulnerability is often published twice (a GHSA and a RUSTSEC or GO entry for the same CVE):
    // an advisory whose id or alias was already reported for this package is the same finding.
    const reported = new Set<string>();
    for (const advisory of byPackage.get(key) ?? []) {
      if (!isAffected(dependency.version, advisory)) continue;
      const names = [advisory.id, ...(advisory.aliases ?? [])];
      if (names.some((name) => reported.has(name))) continue;
      for (const name of names) reported.add(name);

      const fingerprint = dependencyFingerprint(advisory.id, dependency.ecosystem, dependency.name, dependency.manifest);
      if (seen.has(fingerprint)) continue;
      seen.add(fingerprint);

      const malicious = advisory.id.startsWith('MAL-');
      const fixedVersion = advisory.fixedVersion ?? advisory.ranges?.find((r) => r.fixed)?.fixed ?? null;

      findings.push({
        fingerprint,
        ruleId: malicious ? 'aise.dependency.malicious-package' : 'aise.dependency.known-vulnerability',
        advisoryId: advisory.id,
        aliases: advisory.aliases ?? [],
        ecosystem: dependency.ecosystem,
        package: dependency.name,
        version: dependency.version,
        manifest: dependency.manifest,
        direct: dependency.direct,
        title: malicious
          ? `${dependency.name} ${dependency.version} is a malicious package`
          : `${dependency.name} ${dependency.version} has a known vulnerability`,
        message: malicious
          ? `${advisory.summary} This version was published to steal or damage something; treat every machine that installed it as affected.`
          : advisory.summary,
        remediation: malicious
          ? 'Remove the package now, rotate any credential that machine could reach, and pin a version from before the compromise.'
          : fixedVersion
            ? `Upgrade ${dependency.name} to ${fixedVersion} or later.`
            : `No fixed version is published yet. Check whether the vulnerable code path is used, and watch ${advisory.id}.`,
        severity: severityOf(advisory),
        confidence: 'high',
        malicious,
        fixedVersion,
        cvss: advisory.cvss ?? null,
        snapshot: snapshot.generatedAt,
      });
    }
  }

  return {
    findings: findings.sort(
      (a, b) => Number(b.malicious) - Number(a.malicious) || a.package.localeCompare(b.package) || a.advisoryId.localeCompare(b.advisoryId)
    ),
    snapshotAge: snapshot.generatedAt,
  };
}
