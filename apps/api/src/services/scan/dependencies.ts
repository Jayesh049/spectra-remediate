/**
 * What the application is actually made of (Phase 1, WP-1.4).
 *
 * Most of an application is other people's code. This reads the lockfiles, which name exact
 * versions including the ones pulled in indirectly, and produces both a bill of materials and the
 * list that gets matched against known vulnerabilities.
 *
 * A manifest without a lockfile gives version ranges rather than versions, so matching becomes
 * guesswork. That is reported as its own hygiene finding rather than guessed at.
 */
import { hygieneFingerprint } from './fingerprint';

/** OSV's names for the ecosystems, so a dependency and an advisory meet on the same word. */
export type Ecosystem = 'npm' | 'PyPI' | 'Maven' | 'NuGet' | 'Go' | 'crates.io' | 'Packagist' | 'RubyGems';

export interface Dependency {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** Named in the manifest rather than pulled in by something else. */
  direct: boolean;
  /** The lockfile it came from. */
  manifest: string;
  /** pkg:npm/lodash@4.17.20 */
  purl: string;
  licence?: string;
}

export interface DependencyScanResult {
  dependencies: Dependency[];
  lockfiles: string[];
  manifestsWithoutLockfile: string[];
}

const PURL_TYPE: Record<Ecosystem, string> = {
  npm: 'npm',
  PyPI: 'pypi',
  Maven: 'maven',
  NuGet: 'nuget',
  Go: 'golang',
  'crates.io': 'cargo',
  Packagist: 'composer',
  RubyGems: 'gem',
};

/** A package URL: pkg:npm/lodash@4.17.20, pkg:maven/org.yaml/snakeyaml@1.33 (group and artifact as a path). */
function purlOf(ecosystem: Ecosystem, name: string, version: string): string {
  const path = ecosystem === 'Maven' ? name.replace(':', '/') : name;
  return `pkg:${PURL_TYPE[ecosystem]}/${path}@${version}`;
}

function dependency(ecosystem: Ecosystem, name: string, version: string, direct: boolean, manifest: string): Dependency {
  return { ecosystem, name, version, direct, manifest, purl: purlOf(ecosystem, name, version) };
}

/** A version we can match: exact, with no range, variable or wildcard in it. */
function isExactVersion(version: string): boolean {
  return /^v?\d[\w.+-]*$/.test(version) && !/[*$\[\](),]|\.\+$|^latest$/i.test(version);
}

// ---------------------------------------------------------------------------------------------
// Phase 1b: Maven, Gradle, NuGet, Go, Cargo, Composer, RubyGems and pnpm.
// ---------------------------------------------------------------------------------------------

/**
 * pom.xml. Maven has no lockfile, but a pom names exact versions, directly or through a property
 * (`${jackson.version}`). A version the parent pom manages is not in this file and is not guessed.
 */
export function parsePom(path: string, content: string): Dependency[] {
  const withoutComments = content.replace(/<!--[\s\S]*?-->/g, '');
  const properties = new Map<string, string>();
  const propertiesBlock = /<properties>([\s\S]*?)<\/properties>/.exec(withoutComments)?.[1] ?? '';
  for (const m of propertiesBlock.matchAll(/<([\w.-]+)>\s*([^<\s]+)\s*<\/\1>/g)) properties.set(m[1], m[2]);
  const projectVersion = /<project[\s\S]*?<version>\s*([^<\s]+)\s*<\/version>/.exec(withoutComments.replace(/<parent>[\s\S]*?<\/parent>/, ''))?.[1];
  if (projectVersion) properties.set('project.version', projectVersion);

  const resolve = (value: string) => value.replace(/\$\{([\w.-]+)\}/g, (whole, key: string) => properties.get(key) ?? whole);
  const out: Dependency[] = [];
  for (const block of withoutComments.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const field = (tag: string) => new RegExp(`<${tag}>\\s*([^<]+?)\\s*</${tag}>`).exec(block[1])?.[1];
    const group = field('groupId');
    const artifact = field('artifactId');
    const raw = field('version');
    if (!group || !artifact || !raw) continue;
    const version = resolve(raw);
    if (!isExactVersion(version)) continue;
    const scope = field('scope');
    out.push(dependency('Maven', `${resolve(group)}:${resolve(artifact)}`, version, scope !== 'test', path));
  }
  return dedupe(out);
}

/** build.gradle and build.gradle.kts: `implementation 'group:artifact:1.2.3'` and the Kotlin form. */
export function parseGradleBuild(path: string, content: string): Dependency[] {
  const out: Dependency[] = [];
  const configurations = 'implementation|api|compile|compileOnly|runtimeOnly|runtime|testImplementation|testCompile|testRuntimeOnly|annotationProcessor|kapt|ksp|classpath';
  const re = new RegExp(`\\b(${configurations})\\s*\\(?\\s*(?:platform\\s*\\(\\s*)?['"]([\\w.-]+):([\\w.-]+):([^'"@:]+)['"]`, 'g');
  for (const m of content.matchAll(re)) {
    const [, configuration, group, artifact, version] = m;
    if (!isExactVersion(version)) continue;
    out.push(dependency('Maven', `${group}:${artifact}`, version, !/^test/.test(configuration), path));
  }
  return dedupe(out);
}

/** gradle.lockfile: `group:artifact:1.2.3=compileClasspath,runtimeClasspath`. */
export function parseGradleLock(path: string, content: string): Dependency[] {
  const out: Dependency[] = [];
  for (const line of content.split('\n')) {
    const m = /^([\w.-]+):([\w.-]+):([^=\s]+)=(.*)$/.exec(line.trim());
    if (!m) continue;
    out.push(dependency('Maven', `${m[1]}:${m[2]}`, m[3], !/^(?:test\w*)(?:,test\w*)*$/.test(m[4].trim()), path));
  }
  return dedupe(out);
}

/** packages.lock.json (NuGet): every resolved package, with Direct or Transitive marked. */
export function parseNugetLock(path: string, content: string): Dependency[] {
  const data = parseJson<{ dependencies?: Record<string, Record<string, { type?: string; resolved?: string }>> }>(content);
  if (!data?.dependencies) return [];
  const out: Dependency[] = [];
  for (const packages of Object.values(data.dependencies)) {
    for (const [name, entry] of Object.entries(packages ?? {})) {
      if (!entry?.resolved || entry.type === 'Project') continue;
      out.push(dependency('NuGet', name, entry.resolved, entry.type === 'Direct', path));
    }
  }
  return dedupe(out);
}

/** .csproj and packages.config: `<PackageReference Include="X" Version="1.2.3" />`, `<package id="X" version="1.2.3" />`. */
export function parseNugetProject(path: string, content: string): Dependency[] {
  const out: Dependency[] = [];
  for (const m of content.matchAll(/<PackageReference\s+Include\s*=\s*"([^"]+)"\s+Version\s*=\s*"([^"]+)"/gi)) {
    if (isExactVersion(m[2])) out.push(dependency('NuGet', m[1], m[2], true, path));
  }
  for (const m of content.matchAll(/<PackageReference\s+Include\s*=\s*"([^"]+)"\s*>\s*<Version>\s*([^<\s]+)\s*<\/Version>/gi)) {
    if (isExactVersion(m[2])) out.push(dependency('NuGet', m[1], m[2], true, path));
  }
  for (const m of content.matchAll(/<package\s+id\s*=\s*"([^"]+)"\s+version\s*=\s*"([^"]+)"/gi)) {
    if (isExactVersion(m[2])) out.push(dependency('NuGet', m[1], m[2], true, path));
  }
  return dedupe(out);
}

/** go.sum: every module version the build can use. OSV writes Go versions without the leading v. */
export function parseGoSum(path: string, content: string): Dependency[] {
  const out: Dependency[] = [];
  for (const line of content.split('\n')) {
    const m = /^(\S+)\s+v(\S+?)(\/go\.mod)?\s+h1:/.exec(line.trim());
    if (!m || m[3]) continue; // the /go.mod lines repeat a module that is also listed on its own
    out.push(dependency('Go', m[1], m[2], false, path));
  }
  return dedupe(out);
}

/** go.mod `require` lines: which modules are direct, and a fallback when there is no go.sum. */
export function parseGoMod(path: string, content: string): Dependency[] {
  const out: Dependency[] = [];
  const requires = content.replace(/require\s*\(([\s\S]*?)\)/g, (_, block: string) => block.split('\n').map((l) => `require ${l}`).join('\n'));
  for (const line of requires.split('\n')) {
    const m = /^\s*require\s+(\S+)\s+v(\S+)(\s*\/\/\s*indirect)?/.exec(line);
    if (m) out.push(dependency('Go', m[1], m[2], !m[3], path));
  }
  return dedupe(out);
}

/** Cargo.lock and other TOML lockfiles with `[[package]]` tables of name and version. */
function parseTomlPackages(ecosystem: Ecosystem, path: string, content: string): Dependency[] {
  const out: Dependency[] = [];
  let name: string | null = null;
  let version: string | null = null;
  let local = false;
  const flush = () => {
    // A package with no source is the workspace's own crate, not a dependency.
    if (name && version && !local) out.push(dependency(ecosystem, name, version, false, path));
    name = null;
    version = null;
    local = false;
  };
  for (const raw of content.split('\n')) {
    const line = raw.trim();
    if (line === '[[package]]') {
      flush();
      local = true;
      continue;
    }
    // Cargo writes `source = "registry+..."`; uv writes `source = { registry = "..." }` or `{ editable = "." }`.
    const m = /^(name|version|source)\s*=\s*(?:"([^"]+)"|\{(.*)\})/.exec(line);
    if (!m) continue;
    if (m[1] === 'name') name = m[2] ?? null;
    if (m[1] === 'version') version = m[2] ?? null;
    if (m[1] === 'source') local = /\b(?:editable|virtual|path|directory)\s*=/.test(m[3] ?? '');
  }
  flush();
  return dedupe(out);
}

export function parseCargoLock(path: string, content: string): Dependency[] {
  return parseTomlPackages('crates.io', path, content);
}

/** composer.lock: `packages` and `packages-dev`, versions written with or without a leading v. */
export function parseComposerLock(path: string, content: string): Dependency[] {
  const data = parseJson<{ packages?: Array<{ name?: string; version?: string }>; 'packages-dev'?: Array<{ name?: string; version?: string }> }>(content);
  if (!data) return [];
  const out: Dependency[] = [];
  for (const [section, direct] of [['packages', true], ['packages-dev', false]] as const) {
    for (const entry of data[section] ?? []) {
      const version = entry.version?.replace(/^v/, '');
      if (!entry.name || !version || !isExactVersion(version)) continue;
      out.push(dependency('Packagist', entry.name, version, direct, path));
    }
  }
  return dedupe(out);
}

/** Gemfile.lock: the specs under each GEM section, and the DEPENDENCIES list for what is direct. */
export function parseGemfileLock(path: string, content: string): Dependency[] {
  const lines = content.split('\n');
  const direct = new Set<string>();
  let section = '';
  for (const line of lines) {
    if (/^[A-Z]/.test(line)) section = line.trim();
    else if (section === 'DEPENDENCIES') {
      const m = /^\s{2}([\w.-]+)/.exec(line);
      if (m) direct.add(m[1]);
    }
  }
  const out: Dependency[] = [];
  section = '';
  for (const line of lines) {
    if (/^[A-Z]/.test(line)) {
      section = line.trim();
      continue;
    }
    if (section !== 'GEM') continue;
    // Four spaces: a gem and its version. Six: one of its own requirements, which is a range.
    const m = /^ {4}([\w.-]+) \(([^)]+)\)\s*$/.exec(line);
    if (!m) continue;
    const version = m[2].replace(/-(?:x86|x64|arm|aarch64|java|universal|mingw|mswin|darwin|linux|musl)[\w-]*$/, '');
    out.push(dependency('RubyGems', m[1], version, direct.has(m[1]), path));
  }
  return dedupe(out);
}

/** pnpm-lock.yaml, versions 5 to 9: package keys `/name@1.2.3`, `/name/1.2.3`, `name@1.2.3(peer@x)`. */
export function parsePnpmLock(path: string, content: string): Dependency[] {
  const lines = content.split('\n');
  const direct = new Set<string>();
  const out: Dependency[] = [];
  let section = '';
  let inDependencyList = false;
  for (const line of lines) {
    if (/^\S/.test(line)) {
      section = line.replace(/:.*$/, '').trim();
      inDependencyList = section === 'dependencies' || section === 'devDependencies';
      continue;
    }
    if (section === 'importers') {
      if (/^ {4}(?:dependencies|devDependencies|optionalDependencies):/.test(line)) inDependencyList = true;
      else if (/^ {4}\S/.test(line)) inDependencyList = false;
      const name = inDependencyList ? /^ {6}['"]?((?:@[^/\s'"]+\/)?[^:\s'"]+)['"]?:/.exec(line)?.[1] : undefined;
      if (name) direct.add(name);
      continue;
    }
    if (inDependencyList && section !== 'packages') {
      const name = /^ {2}['"]?((?:@[^/\s'"]+\/)?[^:\s'"]+)['"]?:/.exec(line)?.[1];
      if (name) direct.add(name);
      continue;
    }
    if (section !== 'packages') continue;
    const m = /^ {2}['"]?\/?((?:@[^/@\s'"]+\/)?[^/@\s:'"]+)[@/](\d[^(\s:'"_]*)/.exec(line);
    if (m) out.push(dependency('npm', m[1], m[2], false, path));
  }
  return dedupe(out.map((d) => ({ ...d, direct: direct.has(d.name) })));
}

function dirOf(path: string): string {
  const at = path.lastIndexOf('/');
  return at < 0 ? '' : path.slice(0, at);
}

function parseJson<T>(text: string): T | null {
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

/** package-lock.json, versions 1, 2 and 3. */
export function parsePackageLock(path: string, content: string): Dependency[] {
  const data = parseJson<{
    packages?: Record<string, { version?: string; dev?: boolean; license?: string; link?: boolean }>;
    dependencies?: Record<string, { version?: string; dev?: boolean; dependencies?: Record<string, unknown> }>;
  }>(content);
  if (!data) return [];

  const out: Dependency[] = [];

  if (data.packages) {
    for (const [key, entry] of Object.entries(data.packages)) {
      if (!key || key === '' || entry.link) continue; // the root project itself, or a local link
      const name = key.replace(/^node_modules\//, '').replace(/.*\/node_modules\//, '');
      if (!name || !entry.version) continue;
      out.push({
        ecosystem: 'npm',
        name,
        version: entry.version,
        // In a v2 or v3 lockfile, a direct dependency sits at the top level of node_modules.
        direct: key.startsWith('node_modules/') && !key.slice('node_modules/'.length).includes('node_modules/'),
        manifest: path,
        purl: purlOf('npm', name, entry.version),
        licence: entry.license,
      });
    }
    return dedupe(out);
  }

  const walk = (deps: Record<string, { version?: string; dependencies?: Record<string, unknown> }>, direct: boolean) => {
    for (const [name, entry] of Object.entries(deps ?? {})) {
      if (!entry?.version) continue;
      out.push({
        ecosystem: 'npm',
        name,
        version: entry.version,
        direct,
        manifest: path,
        purl: purlOf('npm', name, entry.version),
      });
      if (entry.dependencies) walk(entry.dependencies as Record<string, { version?: string }>, false);
    }
  };
  walk(data.dependencies ?? {}, true);
  return dedupe(out);
}

/** yarn.lock, the classic version 1 format. */
export function parseYarnLock(path: string, content: string): Dependency[] {
  const out: Dependency[] = [];
  const blocks = content.split(/\n(?=[^\s#])/);

  for (const block of blocks) {
    const header = block.split('\n')[0];
    if (!header || header.startsWith('#')) continue;
    const version = /\n\s+version\s+"?([^"\n]+)"?/.exec(block)?.[1];
    if (!version) continue;

    for (const spec of header.replace(/:$/, '').split(',')) {
      const cleaned = spec.trim().replace(/^"|"$/g, '');
      const at = cleaned.lastIndexOf('@');
      if (at <= 0) continue;
      const name = cleaned.slice(0, at);
      out.push({
        ecosystem: 'npm',
        name,
        version,
        direct: true,
        manifest: path,
        purl: purlOf('npm', name, version),
      });
      break; // one entry per block, however many specs resolve to it
    }
  }
  return dedupe(out);
}

/** requirements.txt: only the pinned lines can be matched honestly. */
export function parseRequirements(path: string, content: string): Dependency[] {
  const out: Dependency[] = [];
  for (const raw of content.split('\n')) {
    const line = raw.split('#')[0].trim();
    if (!line || line.startsWith('-')) continue;
    const match = /^([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+!-]+)/.exec(line);
    if (!match) continue;
    const [, name, version] = match;
    out.push({
      ecosystem: 'PyPI',
      name: name.toLowerCase().replace(/[_.]+/g, '-'),
      version,
      direct: true,
      manifest: path,
      purl: purlOf('PyPI', name.toLowerCase(), version),
    });
  }
  return dedupe(out);
}

/** poetry.lock: a TOML file, read line by line rather than with a TOML parser. */
export function parsePoetryLock(path: string, content: string): Dependency[] {
  const out: Dependency[] = [];
  let name: string | null = null;
  let version: string | null = null;
  let category: string | null = null;

  const flush = () => {
    if (name && version) {
      out.push({
        ecosystem: 'PyPI',
        name: name.toLowerCase().replace(/[_.]+/g, '-'),
        version,
        direct: category !== 'dev',
        manifest: path,
        purl: purlOf('PyPI', name.toLowerCase(), version),
      });
    }
    name = null;
    version = null;
    category = null;
  };

  for (const raw of content.split('\n')) {
    const line = raw.trim();
    if (line === '[[package]]') {
      flush();
      continue;
    }
    const match = /^(name|version|category)\s*=\s*"([^"]+)"/.exec(line);
    if (!match) continue;
    if (match[1] === 'name') name = match[2];
    if (match[1] === 'version') version = match[2];
    if (match[1] === 'category') category = match[2];
  }
  flush();
  return dedupe(out);
}

/** Pipfile.lock and other JSON lockfiles that map a name to `{"version": "==1.2.3"}`. */
export function parsePipfileLock(path: string, content: string): Dependency[] {
  const data = parseJson<Record<string, Record<string, { version?: string }>>>(content);
  if (!data) return [];
  const out: Dependency[] = [];

  for (const section of ['default', 'develop']) {
    for (const [name, entry] of Object.entries(data[section] ?? {})) {
      const version = entry?.version?.replace(/^==/, '');
      if (!version) continue;
      out.push({
        ecosystem: 'PyPI',
        name: name.toLowerCase().replace(/[_.]+/g, '-'),
        version,
        direct: section === 'default',
        manifest: path,
        purl: purlOf('PyPI', name.toLowerCase(), version),
      });
    }
  }
  return dedupe(out);
}

function dedupe(items: Dependency[]): Dependency[] {
  const seen = new Map<string, Dependency>();
  for (const item of items) {
    const key = `${item.manifest}|${item.purl}`;
    const existing = seen.get(key);
    if (!existing) seen.set(key, item);
    else if (item.direct && !existing.direct) seen.set(key, item);
  }
  return [...seen.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
}

const PARSERS: Array<{ match: RegExp; parse: (path: string, content: string) => Dependency[]; files: string }> = [
  { match: /(^|\/)package-lock\.json$/, parse: parsePackageLock, files: 'package-lock.json' },
  { match: /(^|\/)npm-shrinkwrap\.json$/, parse: parsePackageLock, files: 'npm-shrinkwrap.json' },
  { match: /(^|\/)yarn\.lock$/, parse: parseYarnLock, files: 'yarn.lock' },
  { match: /(^|\/)requirements(?:-[\w.]+)?\.txt$/, parse: parseRequirements, files: 'requirements*.txt' },
  { match: /(^|\/)poetry\.lock$/, parse: parsePoetryLock, files: 'poetry.lock' },
  { match: /(^|\/)Pipfile\.lock$/, parse: parsePipfileLock, files: 'Pipfile.lock' },
  { match: /(^|\/)uv\.lock$/, parse: (path, content) => parseTomlPackages('PyPI', path, content), files: 'uv.lock' },
  { match: /(^|\/)pnpm-lock\.yaml$/, parse: parsePnpmLock, files: 'pnpm-lock.yaml' },
  { match: /(^|\/)pom\.xml$/, parse: parsePom, files: 'pom.xml' },
  { match: /(^|\/)build\.gradle(?:\.kts)?$/, parse: parseGradleBuild, files: 'build.gradle, build.gradle.kts' },
  { match: /(^|\/)gradle\.lockfile$/, parse: parseGradleLock, files: 'gradle.lockfile' },
  { match: /(^|\/)packages\.lock\.json$/, parse: parseNugetLock, files: 'packages.lock.json' },
  { match: /\.(?:cs|fs|vb)proj$|(^|\/)packages\.config$|(^|\/)Directory\.Packages\.props$/, parse: parseNugetProject, files: '*.csproj, *.fsproj, *.vbproj, packages.config, Directory.Packages.props' },
  { match: /(^|\/)go\.sum$/, parse: parseGoSum, files: 'go.sum' },
  { match: /(^|\/)go\.mod$/, parse: parseGoMod, files: 'go.mod' },
  { match: /(^|\/)Cargo\.lock$/, parse: parseCargoLock, files: 'Cargo.lock' },
  { match: /(^|\/)composer\.lock$/, parse: parseComposerLock, files: 'composer.lock' },
  { match: /(^|\/)Gemfile\.lock$/, parse: parseGemfileLock, files: 'Gemfile.lock' },
];

/** The dependency files read, for the catalogue of checks (GET /security/rules). */
export const DEPENDENCY_FILES: readonly string[] = PARSERS.flatMap((p) => p.files.split(', '));

/** The ecosystems those files belong to. */
export const ECOSYSTEMS: readonly Ecosystem[] = ['npm', 'PyPI', 'Maven', 'NuGet', 'Go', 'crates.io', 'Packagist', 'RubyGems'];

/**
 * A manifest and the lockfiles that pin it. Maven and NuGet name exact versions in the manifest and
 * lockfiles are optional there, so they are not reported as missing one.
 */
const MANIFESTS: Array<{ match: RegExp; lockfiles: RegExp[] }> = [
  { match: /(^|\/)package\.json$/, lockfiles: [/package-lock\.json$/, /npm-shrinkwrap\.json$/, /yarn\.lock$/, /pnpm-lock\.yaml$/, /bun\.lockb$/] },
  { match: /(^|\/)pyproject\.toml$/, lockfiles: [/poetry\.lock$/, /uv\.lock$/, /pdm\.lock$/, /requirements(?:-[\w.]+)?\.txt$/] },
  { match: /(^|\/)Pipfile$/, lockfiles: [/Pipfile\.lock$/] },
  { match: /(^|\/)go\.mod$/, lockfiles: [/go\.sum$/] },
  { match: /(^|\/)Cargo\.toml$/, lockfiles: [/Cargo\.lock$/] },
  { match: /(^|\/)composer\.json$/, lockfiles: [/composer\.lock$/] },
  { match: /(^|\/)Gemfile$/, lockfiles: [/Gemfile\.lock$/] },
];

/**
 * Where two files describe the same packages, keep the more exact one: go.sum over go.mod (taking
 * go.mod's word on what is direct), gradle.lockfile over build.gradle, packages.lock.json over the project.
 */
function preferLockfiles(dependencies: Dependency[]): Dependency[] {
  const byFolder = (d: Dependency) => `${d.ecosystem}|${dirOf(d.manifest)}`;
  const lockfileFolders = new Set(
    dependencies.filter((d) => /(?:go\.sum|gradle\.lockfile|packages\.lock\.json)$/.test(d.manifest)).map(byFolder)
  );
  const directInManifest = new Set(
    dependencies.filter((d) => /(?:go\.mod|build\.gradle(?:\.kts)?|\.csproj)$/.test(d.manifest) && d.direct).map((d) => `${byFolder(d)}|${d.name}`)
  );
  return dependencies
    .filter((d) => !(lockfileFolders.has(byFolder(d)) && /(?:go\.mod|build\.gradle(?:\.kts)?|\.(?:cs|fs|vb)proj)$/.test(d.manifest)))
    .map((d) => (/go\.sum$/.test(d.manifest) && directInManifest.has(`${byFolder(d)}|${d.name}`) ? { ...d, direct: true } : d));
}

/** Read every lockfile in a repository, and notice manifests that have none. */
export function scanDependencies(files: Record<string, string>): DependencyScanResult {
  const dependencies: Dependency[] = [];
  const lockfiles: string[] = [];
  const paths = Object.keys(files);

  for (const [path, content] of Object.entries(files)) {
    const parser = PARSERS.find((p) => p.match.test(path));
    if (!parser) continue;
    lockfiles.push(path);
    dependencies.push(...parser.parse(path, content));
  }

  const manifestsWithoutLockfile: string[] = [];
  for (const path of paths) {
    const manifest = MANIFESTS.find((m) => m.match.test(path));
    if (!manifest) continue;
    const folder = dirOf(path);
    const hasLock = paths.some((candidate) => dirOf(candidate) === folder && manifest.lockfiles.some((re) => re.test(candidate)));
    if (!hasLock) manifestsWithoutLockfile.push(path);
  }

  return {
    dependencies: preferLockfiles(dependencies).sort((a, b) => a.name.localeCompare(b.name) || a.manifest.localeCompare(b.manifest)),
    lockfiles: lockfiles.sort(),
    manifestsWithoutLockfile: manifestsWithoutLockfile.sort(),
  };
}

/** The hygiene finding for a manifest with no lockfile: versions cannot be matched without one. */
export function noLockfileFindings(manifests: readonly string[]) {
  return manifests.map((target) => ({
    fingerprint: hygieneFingerprint('aise.hygiene.no-lockfile', target),
    ruleId: 'aise.hygiene.no-lockfile',
    title: 'Dependencies are not locked to exact versions',
    message:
      'Without a lockfile the manifest only gives version ranges, so two installs can differ and known-vulnerable versions cannot be matched reliably.',
    remediation: 'Commit the lockfile your package manager produces, and install from it in CI.',
    severity: 'low' as const,
    target,
  }));
}

export interface SbomVulnerabilityInput {
  id: string;
  sourceName?: string;
  aliases?: readonly string[];
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info' | 'none' | 'unknown';
  cvss?: number | null;
  cwes?: readonly number[];
  description?: string;
  recommendation?: string;
  advisoryUrls?: readonly string[];
  packageName?: string;
  packageVersion?: string;
  ecosystem?: string;
  manifest?: string;
  purl?: string;
  status?: 'open' | 'confirmed' | 'false_positive' | 'accepted_risk' | 'fixed';
}

export interface SbomOptions {
  projectName: string;
  projectVersion?: string;
  serialNumber?: string;
  timestamp?: string;
  vulnerabilities?: readonly SbomVulnerabilityInput[];
}

function analysisFromStatus(status: SbomVulnerabilityInput['status']): Record<string, unknown> | undefined {
  if (status === 'fixed') return { state: 'resolved' };
  if (status === 'false_positive') return { state: 'false_positive' };
  if (status === 'accepted_risk') return { state: 'not_affected', response: ['will_not_fix'] };
  return undefined;
}

/** A CycloneDX 1.5 bill of materials with optional linked `vulnerabilities`, which is the format most tools and customers accept. */
export function toCycloneDx(dependencies: readonly Dependency[], options: SbomOptions): Record<string, unknown> {
  const seenRefs = new Set<string>();
  const componentRecords = dependencies.map((d, index) => {
    let bomRef = d.purl || `pkg:${d.ecosystem.toLowerCase()}/${d.name}@${d.version}`;
    if (bomRef.startsWith('urn:cdx:')) bomRef = `pkg:${d.ecosystem.toLowerCase()}/${d.name}@${d.version}`;
    if (seenRefs.has(bomRef)) bomRef = `${bomRef}#${d.manifest}`;
    if (seenRefs.has(bomRef)) bomRef = `${bomRef}#${index}`;
    seenRefs.add(bomRef);
    return {
      dep: d,
      bomRef,
      component: {
        type: 'library',
        'bom-ref': bomRef,
        name: d.name,
        version: d.version,
        purl: d.purl,
        scope: d.direct ? 'required' : 'optional',
        ...(d.licence ? { licenses: [{ license: { id: d.licence } }] } : {}),
        properties: [{ name: 'aise:manifest', value: d.manifest }],
      },
    };
  });

  const bom: Record<string, unknown> = {
    $schema: 'http://cyclonedx.org/schema/bom-1.5.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: options.serialNumber ?? `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: options.timestamp ?? new Date().toISOString(),
      tools: {
        components: [{ type: 'application', name: 'spectra-scanner', version: '1.0.0', author: 'AI Security' }],
      },
      component: {
        type: 'application',
        name: options.projectName,
        version: options.projectVersion ?? '0.0.0',
      },
    },
    components: componentRecords.map((r) => r.component),
  };

  if (options.vulnerabilities !== undefined) {
    const dedup = new Set<string>();
    const vulnerabilities: Array<Record<string, unknown>> = [];

    for (const v of options.vulnerabilities) {
      const matched = componentRecords.filter(({ dep }) => {
        if (v.purl && dep.purl === v.purl) {
          return !v.manifest || dep.manifest === v.manifest;
        }
        if (v.packageName && v.packageVersion) {
          const samePkg = dep.name.toLowerCase() === v.packageName.toLowerCase() && dep.version === v.packageVersion;
          const sameEco = !v.ecosystem || dep.ecosystem.toLowerCase() === v.ecosystem.toLowerCase();
          const sameManifest = !v.manifest || dep.manifest === v.manifest;
          return samePkg && sameEco && sameManifest;
        }
        return false;
      });

      const affects = [...new Map(matched.map((m) => [m.bomRef, { ref: m.bomRef, versions: [{ version: m.dep.version, status: 'affected' }] }])).values()];
      const key = `${v.id}|${affects.map((a) => a.ref).sort().join(',')}`;
      if (dedup.has(key)) continue;
      dedup.add(key);

      const sourceName = v.sourceName ?? (v.id.startsWith('MAL-') ? 'OSV-Malicious' : 'OSV');
      const ratings: Array<Record<string, unknown>> = [];
      if (v.cvss != null || v.severity) {
        ratings.push({
          source: { name: sourceName },
          ...(v.cvss != null ? { score: Number(v.cvss), method: 'CVSSv31' } : {}),
          ...(v.severity ? { severity: v.severity } : {}),
        });
      }
      const cwes = (v.cwes ?? []).filter((n) => Number.isInteger(n) && n >= 1);
      const references = (v.aliases ?? [])
        .filter((a) => Boolean(a) && a !== v.id)
        .map((alias) => ({
          id: alias,
          source: { name: alias.startsWith('CVE-') ? 'NVD' : alias.startsWith('GHSA-') ? 'GitHub Advisories' : sourceName },
        }));
      const advisories = (v.advisoryUrls ?? []).filter(Boolean).map((url) => ({ url }));
      const analysis = analysisFromStatus(v.status);

      const entry: Record<string, unknown> = {
        id: v.id,
        source: { name: sourceName },
        ...(references.length ? { references } : {}),
        ...(ratings.length ? { ratings } : {}),
        ...(cwes.length ? { cwes } : {}),
        ...(v.description ? { description: v.description } : {}),
        ...(v.recommendation ? { recommendation: v.recommendation } : {}),
        ...(advisories.length ? { advisories } : {}),
        ...(analysis ? { analysis } : {}),
        ...(affects.length ? { affects } : {}),
      };
      vulnerabilities.push(entry);
    }

    bom.vulnerabilities = vulnerabilities;
  }

  return bom;
}
