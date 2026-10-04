/**
 * How to install, build, test and start a project in a container: a first guess from its files
 * (Remediate search, 4 Oct 2026). Nothing runs on this guess alone: a person confirms the profile once
 * per project (project_run_profile), and can correct any part of it.
 *
 * Commands are argument lists, never shell strings. Only the names of environment settings are
 * collected: their values are typed for each run and never stored.
 */

export type Stack = 'node' | 'dotnet' | 'python' | 'java-maven' | 'java-gradle' | 'php' | 'ruby' | 'go';

export interface ServiceSpec {
  name: string;
  image: string;
  port: number;
  /** Environment the app gets so it can reach the service, e.g. MONGO_URL. */
  connect: Record<string, string>;
}

export interface RunProfile {
  stack: Stack;
  image: string;
  /** Folder inside the project the commands run in. */
  workdir: string;
  install: string[];
  build: string[];
  test: string[];
  start: string[];
  port: number | null;
  healthPath: string;
  envNames: string[];
  services: ServiceSpec[];
  /** What the guess was based on, shown next to it so a person can judge it. */
  notes: string[];
}

/** Official images, pinned by major version. */
export const STACK_IMAGES: Readonly<Record<Stack, string>> = {
  node: 'docker.io/library/node:22-bookworm-slim',
  dotnet: 'mcr.microsoft.com/dotnet/sdk:10.0',
  python: 'docker.io/library/python:3.13-slim',
  'java-maven': 'docker.io/library/maven:3.9-eclipse-temurin-21',
  'java-gradle': 'docker.io/library/gradle:8-jdk21',
  php: 'docker.io/library/php:8.3-cli',
  ruby: 'docker.io/library/ruby:3.3-slim',
  go: 'docker.io/library/golang:1.23',
};

const MONGO: ServiceSpec = { name: 'mongo', image: 'docker.io/library/mongo:7', port: 27017, connect: { MONGO_URL: 'mongodb://mongo:27017/app', MONGODB_URI: 'mongodb://mongo:27017/app' } };
const POSTGRES: ServiceSpec = { name: 'postgres', image: 'docker.io/library/postgres:16-alpine', port: 5432, connect: { DATABASE_URL: 'postgres://postgres:postgres@postgres:5432/app' } };
const MYSQL: ServiceSpec = { name: 'mysql', image: 'docker.io/library/mysql:8.4', port: 3306, connect: { DATABASE_URL: 'mysql://root:root@mysql:3306/app' } };

const dirOf = (file: string) => (file.includes('/') ? file.slice(0, file.lastIndexOf('/')) : '.');
const shallowest = (paths: string[]) => [...paths].sort((a, b) => a.split('/').length - b.split('/').length || a.localeCompare(b))[0];

/** Names read from the environment in the project's code: process.env.X, Environment.GetEnvironmentVariable("X"), os.environ["X"]. */
function envNamesIn(files: Readonly<Record<string, string>>): string[] {
  const names = new Set<string>();
  const patterns = [/process\.env\.([A-Z][A-Z0-9_]+)/g, /process\.env\[['"]([A-Z][A-Z0-9_]+)['"]\]/g, /GetEnvironmentVariable\(\s*"([A-Z][A-Z0-9_]+)"/g, /os\.environ(?:\.get)?\(?\[?['"]([A-Z][A-Z0-9_]+)['"]/g, /\bENV\[['"]([A-Z][A-Z0-9_]+)['"]\]/g, /os\.Getenv\(\s*"([A-Z][A-Z0-9_]+)"/g];
  for (const content of Object.values(files)) for (const re of patterns) for (const m of content.matchAll(re)) names.add(m[1]);
  for (const ignored of ['NODE_ENV', 'PORT', 'ASPNETCORE_URLS', 'ASPNETCORE_ENVIRONMENT', 'HOME', 'PATH']) names.delete(ignored);
  return [...names].sort();
}

function nodeProfile(files: Readonly<Record<string, string>>, manifest: string): RunProfile {
  const dir = dirOf(manifest);
  const pkg = (() => {
    try {
      return JSON.parse(files[manifest]) as { scripts?: Record<string, string>; main?: string; dependencies?: Record<string, string>; devDependencies?: Record<string, string> };
    } catch {
      return {};
    }
  })();
  const scripts = pkg.scripts ?? {};
  const deps = { ...pkg.dependencies, ...pkg.devDependencies };
  const local = (name: string) => (dir === '.' ? name : `${dir}/${name}`);
  const notes: string[] = [`Node project from ${manifest}.`];
  const lock = files[local('package-lock.json')] !== undefined;
  const install = lock ? ['npm', 'ci', '--ignore-scripts', '--no-audit', '--no-fund'] : ['npm', 'install', '--ignore-scripts', '--no-audit', '--no-fund'];
  notes.push(lock ? 'package-lock.json: installed exactly as locked, install scripts off.' : 'No package-lock.json: installed from package.json, install scripts off.');
  const test = scripts.test && !/no test specified/.test(scripts.test) ? ['npm', 'test'] : [];
  if (!test.length) notes.push('No test script: the project\'s own tests cannot be run.');

  let start: string[] = [];
  if (scripts.start) start = ['npm', 'start'];
  else {
    const main = pkg.main ?? ['server.js', 'index.js', 'app.js'].find((f) => files[local(f)] !== undefined);
    if (main) start = ['node', main];
  }
  if (!start.length) notes.push('No start script or main file was found: confirm how the app starts.');

  // The port the app listens on: listen(5050), or PORT with a default.
  let port: number | null = null;
  for (const [file, content] of Object.entries(files)) {
    if (!file.startsWith(dir === '.' ? '' : `${dir}/`) || !/\.(js|ts|mjs|cjs)$/.test(file)) continue;
    const m = /\.listen\(\s*(\d{2,5})\b/.exec(content) ?? /process\.env\.PORT\s*(?:\|\||\?\?)\s*(\d{2,5})/.exec(content);
    if (m) {
      port = Number(m[1]);
      notes.push(`Listens on ${port} (${file}).`);
      break;
    }
  }

  const services: ServiceSpec[] = [];
  if (deps.mongoose || deps.mongodb) services.push(MONGO);
  if (deps.pg || deps['pg-promise']) services.push(POSTGRES);
  if (deps.mysql || deps.mysql2) services.push(MYSQL);
  for (const s of services) notes.push(`Needs ${s.name}: a ${s.image} container runs next to the app.`);

  return {
    stack: 'node',
    image: STACK_IMAGES.node,
    workdir: dir,
    install,
    build: scripts.build ? ['npm', 'run', 'build'] : [],
    test,
    start,
    port,
    healthPath: '/',
    envNames: envNamesIn(files),
    services,
    notes,
  };
}

function dotnetProfile(files: Readonly<Record<string, string>>, projects: string[]): RunProfile {
  const web = projects.filter((p) => /Sdk="Microsoft\.NET\.Sdk\.Web"/i.test(files[p]));
  const tests = projects.filter((p) => /<IsTestProject>\s*true\s*</i.test(files[p]) || /Microsoft\.NET\.Test\.Sdk/.test(files[p]));
  const solution = Object.keys(files).find((f) => /\.slnx?$/i.test(f) && f.split('/').length === 1);
  const app = shallowest(web.length ? web : projects);
  const notes = [`.NET project ${app}${web.length > 1 ? ` (one of ${web.length} web projects; choose another if needed)` : ''}.`];
  if (tests.length) notes.push(`Tests: ${tests.join(', ')}.`);
  else notes.push('No test project: the project\'s own tests cannot be run.');
  const target = solution ?? app;
  return {
    stack: 'dotnet',
    image: STACK_IMAGES.dotnet,
    workdir: '.',
    install: ['dotnet', 'restore', target],
    build: ['dotnet', 'build', target, '--no-restore'],
    test: tests.length ? ['dotnet', 'test', target, '--no-build'] : [],
    start: ['dotnet', 'run', '--no-build', '--project', app, '--urls', 'http://0.0.0.0:8080'],
    port: 8080,
    healthPath: '/',
    envNames: envNamesIn(files),
    services: [],
    notes,
  };
}

function simpleProfile(stack: Stack, manifest: string, files: Readonly<Record<string, string>>, parts: Omit<RunProfile, 'stack' | 'image' | 'workdir' | 'envNames' | 'healthPath'>): RunProfile {
  return { stack, image: STACK_IMAGES[stack], workdir: dirOf(manifest), envNames: envNamesIn(files), healthPath: '/', ...parts };
}

/** The best first guess, or null when the project's stack is not recognised. */
export function detectRunProfile(files: Readonly<Record<string, string>>): RunProfile | null {
  const paths = Object.keys(files).filter((p) => !/(^|\/)(node_modules|bin|obj|vendor|\.git)\//.test(p));
  const find = (re: RegExp) => paths.filter((p) => re.test(p));

  const csproj = find(/\.csproj$/i);
  if (csproj.length) return dotnetProfile(files, csproj);

  const pkg = find(/(^|\/)package\.json$/);
  if (pkg.length) return nodeProfile(files, shallowest(pkg));

  const pom = find(/(^|\/)pom\.xml$/);
  if (pom.length) {
    const m = shallowest(pom);
    return simpleProfile('java-maven', m, files, {
      install: ['mvn', '-q', '-DskipTests', 'dependency:go-offline'],
      build: ['mvn', '-q', '-DskipTests', 'package'],
      test: ['mvn', '-q', 'test'],
      start: [],
      port: 8080,
      services: [],
      notes: [`Maven project from ${m}. Confirm the start command (usually java -jar target/<name>.jar).`],
    });
  }
  const gradle = find(/(^|\/)build\.gradle(\.kts)?$/);
  if (gradle.length) {
    const m = shallowest(gradle);
    return simpleProfile('java-gradle', m, files, { install: [], build: ['gradle', '-q', 'assemble'], test: ['gradle', '-q', 'test'], start: [], port: 8080, services: [], notes: [`Gradle project from ${m}. Confirm the start command.`] });
  }
  const python = find(/(^|\/)(requirements\.txt|pyproject\.toml|Pipfile)$/);
  if (python.length) {
    const m = shallowest(python);
    const dir = dirOf(m);
    const managePy = paths.find((p) => p === (dir === '.' ? 'manage.py' : `${dir}/manage.py`));
    return simpleProfile('python', m, files, {
      install: m.endsWith('requirements.txt') ? ['pip', 'install', '--no-cache-dir', '-r', m.slice(dir === '.' ? 0 : dir.length + 1)] : ['pip', 'install', '--no-cache-dir', '.'],
      build: [],
      test: paths.some((p) => /(^|\/)tests?\//.test(p) || /test_.*\.py$/.test(p)) ? ['python', '-m', 'pytest', '-q'] : [],
      start: managePy ? ['python', 'manage.py', 'runserver', '0.0.0.0:8000'] : [],
      port: managePy ? 8000 : null,
      services: [],
      notes: [`Python project from ${m}.${managePy ? ' Django (manage.py).' : ' Confirm the start command.'}`],
    });
  }
  const composer = find(/(^|\/)composer\.json$/);
  const php = composer.length ? shallowest(composer) : find(/\.php$/).length ? shallowest(find(/\.php$/)) : null;
  if (php) {
    return simpleProfile('php', php, files, { install: composer.length ? ['composer', 'install', '--no-scripts', '--no-interaction'] : [], build: [], test: [], start: ['php', '-S', '0.0.0.0:8000', '-t', '.'], port: 8000, services: [], notes: [`PHP project from ${php}. The built-in server serves the folder; confirm the document root.`] });
  }
  const gemfile = find(/(^|\/)Gemfile$/);
  if (gemfile.length) {
    const m = shallowest(gemfile);
    const rails = paths.some((p) => /(^|\/)config\/application\.rb$/.test(p));
    return simpleProfile('ruby', m, files, { install: ['bundle', 'install'], build: [], test: rails ? ['bundle', 'exec', 'rails', 'test'] : [], start: rails ? ['bundle', 'exec', 'rails', 'server', '-b', '0.0.0.0', '-p', '3000'] : [], port: rails ? 3000 : null, services: [], notes: [`Ruby project from ${m}.${rails ? ' Rails.' : ' Confirm the start command.'}`] });
  }
  const gomod = find(/(^|\/)go\.mod$/);
  if (gomod.length) {
    const m = shallowest(gomod);
    return simpleProfile('go', m, files, { install: ['go', 'mod', 'download'], build: ['go', 'build', './...'], test: ['go', 'test', './...'], start: ['go', 'run', '.'], port: 8080, services: [], notes: [`Go module from ${m}. Confirm the port.`] });
  }
  return null;
}
