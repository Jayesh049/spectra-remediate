/**
 * What is in the repository, and what the scan did with each file (Phase 1b, step 1).
 *
 * Before this, the scan read only the code it could analyse and a handful of manifests, and said
 * nothing about the rest. A Java project scanned as "no findings", and a password in
 * application.properties was never looked at. Now every file is sorted into one of a few kinds, every
 * text file is read, and the coverage report says plainly what was analysed, what was only searched
 * for secrets, and what was skipped and why. A project we cannot analyse can no longer look clean.
 */
import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_LIMITS, type IngestLimits } from './limits';
import { rulesFor } from './rules/catalog';
import { templateOf } from './templates';
import { sqlScriptOf } from './sqlScripts';
import { languageOfPath, type ScanLanguage } from './tokenize';

export type FileKind = 'code' | 'lockfile' | 'manifest' | 'config' | 'text';
export type SkipReason = 'vendored' | 'binary' | 'too_large' | 'over_budget' | 'unreadable';

export interface InventoryEntry {
  path: string;
  bytes: number;
  kind: FileKind | 'skipped';
  /** The language of a code file, whether or not the rules engine reads it. */
  language: string | null;
  /** True when the rules engine analyses this file. */
  analysed: boolean;
  skipReason?: SkipReason;
}

export interface Coverage {
  totalFiles: number;
  /** Files whose contents were read: searched for secrets, and analysed or parsed where possible. */
  readFiles: number;
  /** Code files the rules engine analysed, per language. */
  analysedCode: Record<string, number>;
  /** Code files in languages the rules engine does not analyse yet, per language. */
  notAnalysedCode: Record<string, number>;
  /**
   * Code files in an analysed language that were read (so searched for secrets) but are larger than the
   * rules engine analyses. Files too large to read at all are counted under skipped.too_large instead.
   */
  tooLargeToAnalyse: number;
  secretsSearched: number;
  lockfiles: string[];
  skipped: Record<SkipReason, number>;
  /** Up to five example paths per reason, so a person can see what was left out. */
  examples: Partial<Record<SkipReason | 'notAnalysed' | 'tooLargeToAnalyse', string[]>>;
  /** True only when every code file was analysed and nothing was skipped for size or budget. */
  complete: boolean;
}

/** Display names for the languages the tokeniser reads. */
const LANGUAGE_NAMES: Record<ScanLanguage, string> = {
  js: 'JavaScript',
  jsx: 'JavaScript',
  ts: 'TypeScript',
  tsx: 'TypeScript',
  python: 'Python',
  java: 'Java',
  kotlin: 'Kotlin',
  csharp: 'C#',
  go: 'Go',
  php: 'PHP',
  ruby: 'Ruby',
};

/**
 * Every programming language we can recognise by extension. A language here that the rules engine
 * does not read is reported as "not analysed", never silently dropped.
 */
const KNOWN_LANGUAGES: Record<string, string> = {
  '.java': 'Java',
  '.kt': 'Kotlin',
  '.kts': 'Kotlin',
  '.cs': 'C#',
  '.cshtml': 'C# (Razor)',
  '.razor': 'C# (Razor)',
  '.vb': 'Visual Basic',
  '.fs': 'F#',
  '.php': 'PHP',
  '.phtml': 'PHP',
  '.go': 'Go',
  '.rb': 'Ruby',
  '.erb': 'Ruby (ERB)',
  '.swift': 'Swift',
  '.m': 'Objective-C',
  '.mm': 'Objective-C',
  '.scala': 'Scala',
  '.groovy': 'Groovy',
  '.c': 'C',
  '.h': 'C or C++',
  '.cpp': 'C++',
  '.cc': 'C++',
  '.cxx': 'C++',
  '.hpp': 'C++',
  '.rs': 'Rust',
  '.dart': 'Dart',
  '.lua': 'Lua',
  '.pl': 'Perl',
  '.pm': 'Perl',
  '.r': 'R',
  '.ex': 'Elixir',
  '.exs': 'Elixir',
  '.erl': 'Erlang',
  '.clj': 'Clojure',
  '.hs': 'Haskell',
  '.vue': 'Vue',
  '.svelte': 'Svelte',
};

/** Folders that hold other people's code or build output, not the project's own source. */
const VENDORED_SEGMENTS = new Set([
  'node_modules',
  'bower_components',
  'jspm_packages',
  'vendor',
  '.git',
  '.hg',
  '.svn',
  'target',
  'obj',
  'dist',
  'build',
  'out',
  '.next',
  '.nuxt',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  'site-packages',
  '.gradle',
  '.terraform',
  'Pods',
]);

/** A folder NuGet restores a package into, under packages/: `<Id>.<version>`, such as `Newtonsoft.Json.12.0.2`. */
const NUGET_PACKAGE = /^[A-Za-z_][\w.-]*?\.\d+\.\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?$/;

/** Extensions that are never text, so they are skipped without being opened. */
const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.webp', '.svgz', '.pdf',
  '.zip', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar', '.tar', '.jar', '.war', '.ear',
  '.class', '.dll', '.exe', '.so', '.dylib', '.a', '.o', '.obj', '.lib', '.pdb', '.bin',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.mp3', '.mp4', '.mov', '.avi', '.webm', '.wav', '.ogg',
  '.db', '.sqlite', '.sqlite3', '.pyc', '.pyo', '.wasm', '.keystore', '.p12', '.pfx',
]);

/** Lockfiles and manifests: read with their own, larger size ceiling. */
const LOCKFILE_NAMES = [
  /(^|\/)package-lock\.json$/,
  /(^|\/)npm-shrinkwrap\.json$/,
  /(^|\/)yarn\.lock$/,
  /(^|\/)pnpm-lock\.yaml$/,
  /(^|\/)requirements(?:[-.][\w.-]+)?\.txt$/,
  /(^|\/)poetry\.lock$/,
  /(^|\/)Pipfile\.lock$/,
  /(^|\/)uv\.lock$/,
  /(^|\/)gradle\.lockfile$/,
  /(^|\/)packages\.lock\.json$/,
  /(^|\/)go\.sum$/,
  /(^|\/)Cargo\.lock$/,
  /(^|\/)composer\.lock$/,
  /(^|\/)Gemfile\.lock$/,
];

const MANIFEST_NAMES = [
  /(^|\/)package\.json$/,
  /(^|\/)pyproject\.toml$/,
  /(^|\/)Pipfile$/,
  /(^|\/)pom\.xml$/,
  /(^|\/)build\.gradle(\.kts)?$/,
  /\.(?:cs|fs|vb)proj$/,
  /(^|\/)packages\.config$/,
  /(^|\/)Directory\.Packages\.props$/,
  /(^|\/)go\.mod$/,
  /(^|\/)Cargo\.toml$/,
  /(^|\/)composer\.json$/,
  /(^|\/)Gemfile$/,
];

/** Files that hold configuration, which is where credentials usually sit outside the code. */
const CONFIG_PATTERN =
  /(\.(properties|ya?ml|json|toml|ini|cfg|conf|config|xml|tf|tfvars|hcl|sh|bash|zsh|ps1|bat|cmd|env)$)|((^|\/)(\.env[\w.-]*|Dockerfile[\w.-]*|docker-compose[\w.-]*|Makefile|\.npmrc|\.pypirc|\.netrc|\.htaccess|web\.config)$)/i;

function extensionOf(filePath: string): string {
  return /\.[^./\\]+$/.exec(filePath.toLowerCase())?.[0] ?? '';
}

/** Is this path inside a folder of vendored code or build output? */
export function isVendored(relPath: string): boolean {
  const segments = relPath.replace(/\\/g, '/').split('/');
  const name = segments[segments.length - 1];
  if (/\.min\.(js|css)$/i.test(name) || /\.(js|css)\.map$/i.test(name)) return true;
  for (let i = 0; i < segments.length - 1; i++) {
    if (VENDORED_SEGMENTS.has(segments[i])) {
      // A NuGet package's build/ is not build output: it holds the .props and .targets files the
      // project file imports, and MSBuild refuses to build the project without them.
      if (segments[i] === 'build' && i >= 2 && segments[i - 2].toLowerCase() === 'packages' && NUGET_PACKAGE.test(segments[i - 1])) continue;
      return true;
    }
    // .NET build output sits in bin/Debug and bin/Release; a Rails bin/ holds source scripts.
    if (segments[i] === 'bin' && /^(debug|release)$/i.test(segments[i + 1] ?? '')) return true;
  }
  return false;
}

/** What a file is, from its path alone. */
export function classifyPath(relPath: string): { kind: FileKind; language: string | null; analysed: boolean } {
  // Analysed means the rules engine has rules for the language, not merely that it can read it.
  const readable = languageOfPath(relPath);
  if (readable && rulesFor(readable).length) return { kind: 'code', language: LANGUAGE_NAMES[readable], analysed: true };
  // EJS, Pug, Handlebars, Razor: read for the places they write a value out unescaped.
  const template = templateOf(relPath);
  if (template) return { kind: 'code', language: template.name, analysed: true };
  // SQL scripts: read for stored procedures that run SQL built from their parameters.
  const sqlScript = sqlScriptOf(relPath);
  if (sqlScript) return { kind: 'code', language: sqlScript.name, analysed: true };

  if (LOCKFILE_NAMES.some((re) => re.test(relPath))) return { kind: 'lockfile', language: null, analysed: false };
  if (MANIFEST_NAMES.some((re) => re.test(relPath))) return { kind: 'manifest', language: null, analysed: false };

  const known = KNOWN_LANGUAGES[extensionOf(relPath)];
  if (known) return { kind: 'code', language: known, analysed: false };

  if (CONFIG_PATTERN.test(relPath)) return { kind: 'config', language: null, analysed: false };
  return { kind: 'text', language: null, analysed: false };
}

function sizeLimitFor(kind: FileKind, limits: IngestLimits): number {
  if (kind === 'lockfile' || kind === 'manifest') return limits.maxLockfileBytes;
  if (kind === 'code') return Math.max(limits.maxAnalysisFileBytes, limits.maxTextFileBytes);
  return limits.maxTextFileBytes;
}

function looksBinary(sample: Buffer | string): boolean {
  if (typeof sample === 'string') return sample.slice(0, 8000).includes('\u0000');
  const end = Math.min(sample.length, 8000);
  for (let i = 0; i < end; i++) if (sample[i] === 0) return true;
  return false;
}

export interface RepositoryRead {
  files: Record<string, string>;
  /** Every file seen, read or skipped. */
  inventory: InventoryEntry[];
}

/**
 * Read a repository from disk: every text file, within the limits, and a record of everything left
 * out. Links are never followed, so a link in an uploaded project cannot pull in a file from the host.
 */
export function readRepository(root: string, limits: IngestLimits = DEFAULT_LIMITS): RepositoryRead {
  const files: Record<string, string> = {};
  const inventory: InventoryEntry[] = [];
  if (!fs.existsSync(root)) return { files, inventory };

  let budget = limits.maxRepositoryReadBytes;

  const skip = (rel: string, bytes: number, reason: SkipReason, language: string | null = null) =>
    inventory.push({ path: rel, bytes, kind: 'skipped', language, analysed: false, skipReason: reason });

  const walk = (dir: string, prefix: string) => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const abs = path.join(dir, entry.name);
      const rel = prefix ? `${prefix}/${entry.name}` : entry.name;

      if (entry.isDirectory()) {
        if (VENDORED_SEGMENTS.has(entry.name)) {
          // One record for the whole folder: counting ten thousand files inside node_modules one by one
          // would cost more than the scan.
          skip(`${rel}/`, 0, 'vendored');
          continue;
        }
        walk(abs, rel);
        continue;
      }
      if (!entry.isFile()) continue;

      let bytes = 0;
      try {
        bytes = fs.statSync(abs).size;
      } catch {
        skip(rel, 0, 'unreadable');
        continue;
      }

      const { kind, language, analysed } = classifyPath(rel);
      if (isVendored(rel)) {
        skip(rel, bytes, 'vendored', language);
        continue;
      }
      if (BINARY_EXTENSIONS.has(extensionOf(rel))) {
        skip(rel, bytes, 'binary');
        continue;
      }
      if (bytes > sizeLimitFor(kind, limits)) {
        skip(rel, bytes, 'too_large', language);
        continue;
      }
      if (bytes > budget) {
        skip(rel, bytes, 'over_budget', language);
        continue;
      }

      let content: Buffer;
      try {
        content = fs.readFileSync(abs);
      } catch {
        skip(rel, bytes, 'unreadable', language);
        continue;
      }
      if (looksBinary(content)) {
        skip(rel, bytes, 'binary');
        continue;
      }

      budget -= bytes;
      files[rel] = content.toString('utf8');
      inventory.push({ path: rel, bytes, kind, language, analysed });
    }
  };

  walk(root, '');
  return { files, inventory };
}

/**
 * The inventory of files a caller already holds in memory, plus anything skipped before they got
 * there. Used when the files did not come from `readRepository` (a test, a preview, a history read).
 */
export function inventoryOf(files: Record<string, string>, alreadySkipped: readonly InventoryEntry[] = []): InventoryEntry[] {
  const entries: InventoryEntry[] = alreadySkipped.filter((e) => e.kind === 'skipped');
  for (const [rel, content] of Object.entries(files)) {
    const bytes = Buffer.byteLength(content, 'utf8');
    if (isVendored(rel)) {
      entries.push({ path: rel, bytes, kind: 'skipped', language: null, analysed: false, skipReason: 'vendored' });
      continue;
    }
    if (looksBinary(content)) {
      entries.push({ path: rel, bytes, kind: 'skipped', language: null, analysed: false, skipReason: 'binary' });
      continue;
    }
    const { kind, language, analysed } = classifyPath(rel);
    entries.push({ path: rel, bytes, kind, language, analysed });
  }
  return entries;
}

function bump(record: Record<string, number>, key: string) {
  record[key] = (record[key] ?? 0) + 1;
}

function example(examples: Coverage['examples'], key: keyof Coverage['examples'], value: string) {
  const list = (examples[key] ??= []);
  if (list.length < 5) list.push(value);
}

/** Turn the inventory into the report a person reads. */
export function coverageOf(entries: readonly InventoryEntry[], limits: IngestLimits = DEFAULT_LIMITS): Coverage {
  const coverage: Coverage = {
    totalFiles: entries.length,
    readFiles: 0,
    analysedCode: {},
    notAnalysedCode: {},
    tooLargeToAnalyse: 0,
    secretsSearched: 0,
    lockfiles: [],
    skipped: { vendored: 0, binary: 0, too_large: 0, over_budget: 0, unreadable: 0 },
    examples: {},
    complete: true,
  };

  for (const entry of entries) {
    if (entry.kind === 'skipped') {
      const reason = entry.skipReason ?? 'unreadable';
      coverage.skipped[reason] += 1;
      example(coverage.examples, reason, entry.path);
      if (entry.language && reason !== 'vendored') {
        // Code the project owns that went unread is a gap in the scan, and says which kind of gap:
        // a language we read but a file too big to read, or a language we do not read at all.
        // (A supported-language file skipped for size is already counted under skipped.too_large.)
        if (!classifyPath(entry.path).analysed) {
          bump(coverage.notAnalysedCode, entry.language);
          example(coverage.examples, 'notAnalysed', entry.path);
        }
      }
      if (reason === 'too_large' || reason === 'over_budget' || (entry.language && reason !== 'vendored')) {
        coverage.complete = false;
      }
      continue;
    }

    coverage.readFiles += 1;
    coverage.secretsSearched += 1;

    if (entry.kind === 'lockfile' || entry.kind === 'manifest') coverage.lockfiles.push(entry.path);

    if (entry.kind === 'code' && entry.language) {
      if (!entry.analysed) {
        bump(coverage.notAnalysedCode, entry.language);
        example(coverage.examples, 'notAnalysed', entry.path);
        coverage.complete = false;
      } else if (entry.bytes > limits.maxAnalysisFileBytes) {
        coverage.tooLargeToAnalyse += 1;
        example(coverage.examples, 'tooLargeToAnalyse', entry.path);
        coverage.complete = false;
      } else {
        bump(coverage.analysedCode, entry.language);
      }
    }
  }

  coverage.lockfiles.sort();
  return coverage;
}

/** One plain sentence for a summary line, a pull request check or a log. */
export function describeCoverage(coverage: Coverage): string {
  const analysed = Object.entries(coverage.analysedCode)
    .sort((a, b) => b[1] - a[1])
    .map(([language, count]) => `${count} ${language}`)
    .join(', ');
  const missing = Object.entries(coverage.notAnalysedCode)
    .sort((a, b) => b[1] - a[1])
    .map(([language, count]) => `${count} ${language}`)
    .join(', ');

  const parts = [
    analysed ? `Analysed ${analysed} file${Object.values(coverage.analysedCode).reduce((a, b) => a + b, 0) === 1 ? '' : 's'}.` : 'No code in a language we analyse.',
    `Searched ${coverage.secretsSearched} file${coverage.secretsSearched === 1 ? '' : 's'} for secrets.`,
  ];
  if (missing) parts.push(`Not analysed yet: ${missing}.`);
  if (coverage.skipped.vendored) parts.push(`Skipped ${coverage.skipped.vendored} vendored or build ${coverage.skipped.vendored === 1 ? 'path' : 'paths'}.`);
  if (coverage.skipped.too_large + coverage.tooLargeToAnalyse) {
    parts.push(`${coverage.skipped.too_large + coverage.tooLargeToAnalyse} too large to analyse.`);
  }
  return parts.join(' ');
}
