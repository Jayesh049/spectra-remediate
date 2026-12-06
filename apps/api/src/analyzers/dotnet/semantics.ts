/**
 * .NET semantics (Phase 3): what the code declares about routes, inputs, authorization, startup
 * wiring and dangerous sinks.
 *
 * Preferred path: the self-written Roslyn extractor in apps/dotnet-semantics, which reads the code
 * with the compiler's own type information. When `dotnet` or the built extractor is absent, the
 * TypeScript fallback below reads the same facts from the text alone. Both produce one shape, and
 * every document says which path produced it, so nothing downstream can mistake a guess for a
 * compiler fact.
 */
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Endpoint, HttpMethod, Parameter } from '../../security-core/models';
import type { SourceEndpoint } from '../../traffic/exposureMap';

export interface SemLocation {
  file: string;
  line: number;
  endLine: number;
}

export type ParameterLocationFact = 'query' | 'path' | 'header' | 'cookie' | 'body' | 'form' | 'file' | 'none';

export interface SemParameter {
  name: string;
  type: string;
  valueKind: 'string' | 'number' | 'boolean' | 'object' | 'array' | 'file' | 'unknown';
  bindingAttribute?: string | null;
  boundName: string;
  location: ParameterLocationFact;
}

export interface SemAuthorization {
  authorize: boolean;
  allowAnonymous: boolean;
  policies: string[];
  roles: string[];
  schemes: string[];
  effective: 'required' | 'anonymous' | 'unknown';
}

export interface SemAction {
  id: string;
  name: string;
  location: SemLocation;
  httpMethods: string[];
  routeTemplates: string[];
  authorization: SemAuthorization;
  parameters: SemParameter[];
  returnType?: string | null;
  sinks: string[];
  calls: string[];
}

export interface SemController {
  name: string;
  fullName: string;
  location: SemLocation;
  baseType?: string | null;
  isApiController: boolean;
  routePrefixes: string[];
  area?: string | null;
  authorization: SemAuthorization;
  actions: SemAction[];
  resolution: 'semantic' | 'syntactic';
}

export interface SemEndpoint {
  id: string;
  location: SemLocation;
  httpMethods: string[];
  routeTemplate: string;
  handlerKind: 'lambda' | 'method' | 'unknown';
  handlerName?: string | null;
  authorization: SemAuthorization;
  parameters: SemParameter[];
  sinks: string[];
  calls: string[];
}

export type SinkCategory = 'sql' | 'command' | 'path' | 'ssrf' | 'redirect' | 'deserialization' | 'xss' | 'ldap' | 'xpath' | 'crypto' | 'upload' | 'xxe' | 'eval' | 'ssti' | 'nosql' | 'trust';

export interface SemArgument {
  kind: string;
  text: string;
  parameters: string[];
  requestSources: string[];
  viaLocals: string[];
  transforms: string[];
  guards: string[];
  parameterized: boolean;
  injectable: boolean;
  reason?: string | null;
}

export interface SemSink {
  id: string;
  category: SinkCategory | string;
  api: string;
  resolvedType?: string | null;
  location: SemLocation;
  enclosingType: string;
  enclosingMethod: string;
  enclosingMethodId: string;
  argument: SemArgument;
  verdict: 'unsafe' | 'safe' | 'review';
  resolution: 'semantic' | 'syntactic';
}

export interface SemMethod {
  name: string;
  id: string;
  location: SemLocation;
  isPublic: boolean;
  isStatic: boolean;
  parameters: SemParameter[];
  returnType?: string | null;
}

export interface SemType {
  name: string;
  fullName: string;
  kind: string;
  location: SemLocation;
  baseTypes: string[];
  interfaces: string[];
  methods: SemMethod[];
  resolution: 'semantic' | 'syntactic';
}

export interface SemCall {
  from: string;
  to: string;
  location: SemLocation;
  resolution: 'semantic' | 'syntactic';
}

export interface SemStartup {
  authentication: Array<{ kind: string; api: string; scheme?: string | null; location: SemLocation }>;
  defaultAuthenticationScheme?: string | null;
  authorizationPolicies: Array<{ name: string; location: SemLocation; requirements: string[] }>;
  fallbackPolicyRequiresAuthentication: boolean;
  middleware: Array<{ api: string; order: number; location: SemLocation; argument?: string | null }>;
  services: Array<{ lifetime: string; service: string; implementation?: string | null; location: SemLocation; provider?: string | null }>;
  cors: Array<{ policyName?: string | null; allowAnyOrigin: boolean; allowCredentials: boolean; allowAnyHeader: boolean; allowAnyMethod: boolean; origins: string[]; location: SemLocation }>;
  settings: Array<{ api: string; path: string; value: string; location: SemLocation }>;
}

export interface SemanticsDocument {
  version: number;
  generator: string;
  root: string;
  generatedAt: string;
  files: number;
  diagnostics: { semanticResolution: 'full' | 'partial' | 'none'; referenceAssemblies: number; compilationErrors: number; notes: string[]; durationMs: number };
  types: SemType[];
  controllers: SemController[];
  minimalEndpoints: SemEndpoint[];
  sinks: SemSink[];
  calls: SemCall[];
  startup: SemStartup;
}

export type SemanticsSource = 'roslyn' | 'typescript-fallback';

export interface Semantics extends SemanticsDocument {
  /** Which extractor produced this. Downstream confidence must read it. */
  source: SemanticsSource;
  fallbackReason?: string;
}

export interface ExtractOptions {
  /** A directory to read. When absent, `files` are written to a temporary directory for the extractor. */
  root?: string;
  files?: Record<string, string>;
  /** Force the fallback (tests, environments without dotnet). */
  preferFallback?: boolean;
  timeoutMs?: number;
  /** Build the extractor once if the DLL is missing and dotnet is present. Default: true. */
  autoBuild?: boolean;
}

// ---------------------------------------------------------------------------------------------
// Locating and running the Roslyn extractor
// ---------------------------------------------------------------------------------------------

let dotnetAvailable: Promise<string | null> | undefined;
let buildAttempted: Promise<string | null> | undefined;

function repoRoot(): string {
  let dir = __dirname;
  for (let i = 0; i < 8; i++) {
    if (existsSync(path.join(dir, 'apps', 'dotnet-semantics'))) return dir;
    dir = path.dirname(dir);
  }
  return path.resolve(__dirname, '../../../../..');
}

/** `dotnet --version`, once per process. */
export function dotnetVersion(): Promise<string | null> {
  if (!dotnetAvailable) {
    dotnetAvailable = run('dotnet', ['--version'], 15_000)
      .then((r) => (r.code === 0 ? r.stdout.trim() : null))
      .catch(() => null);
  }
  return dotnetAvailable;
}

export function extractorDllPath(): string | null {
  const fromEnv = process.env.SPECTRA_SEMANTICS_DLL;
  if (fromEnv && existsSync(fromEnv)) return fromEnv;
  const base = path.join(repoRoot(), 'apps', 'dotnet-semantics', 'Spectra.Semantics', 'bin');
  for (const configuration of ['Release', 'Debug']) {
    const candidate = path.join(base, configuration, 'net10.0', 'spectra-semantics.dll');
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

async function ensureExtractor(autoBuild: boolean, timeoutMs: number): Promise<string | null> {
  const existing = extractorDllPath();
  if (existing) return existing;
  if (!autoBuild) return null;
  if (!buildAttempted) {
    const project = path.join(repoRoot(), 'apps', 'dotnet-semantics', 'Spectra.Semantics', 'Spectra.Semantics.csproj');
    buildAttempted = run('dotnet', ['build', project, '-c', 'Release', '--nologo', '-v', 'q'], Math.max(timeoutMs, 240_000))
      .then(() => extractorDllPath())
      .catch(() => null);
  }
  return buildAttempted;
}

function run(command: string, args: string[], timeoutMs: number): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`${command} ${args[0] ?? ''} timed out after ${timeoutMs} ms`));
    }, timeoutMs);
    child.stdout.on('data', (d) => (stdout += String(d)));
    child.stderr.on('data', (d) => (stderr += String(d)));
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
  });
}

const CS_FILE = /\.cs$/i;
const MAX_MATERIALISED_BYTES = 64 * 1024 * 1024;

/** Write the C# files of a scan to a temporary directory the extractor can read. */
async function materialise(files: Record<string, string>): Promise<{ dir: string; count: number }> {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'spectra-sem-'));
  let bytes = 0;
  let count = 0;
  for (const [rel, content] of Object.entries(files)) {
    if (!CS_FILE.test(rel)) continue;
    const safe = rel.replace(/\\/g, '/').replace(/^\/+/, '');
    if (safe.split('/').some((s) => s === '..')) continue;
    bytes += content.length;
    if (bytes > MAX_MATERIALISED_BYTES) break;
    const target = path.join(dir, safe);
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content, 'utf8');
    count += 1;
  }
  return { dir, count };
}

/**
 * Extract semantics for a code base. Never throws for an unavailable toolchain: the fallback answers,
 * labelled as such.
 */
export async function extractSemantics(options: ExtractOptions): Promise<Semantics> {
  const timeoutMs = options.timeoutMs ?? 180_000;
  const files = options.files ?? {};
  if (!options.root && !Object.keys(files).some((f) => CS_FILE.test(f))) {
    return withSource(fallbackSemantics(files), 'typescript-fallback', 'no C# files');
  }
  if (options.preferFallback) return withSource(fallbackSemantics(files), 'typescript-fallback', 'fallback requested');

  const version = await dotnetVersion();
  if (!version) return withSource(fallbackSemantics(files), 'typescript-fallback', 'dotnet not available');
  const dll = await ensureExtractor(options.autoBuild !== false, timeoutMs);
  if (!dll) return withSource(fallbackSemantics(files), 'typescript-fallback', 'extractor not built');

  let root = options.root;
  let temp: string | undefined;
  try {
    if (!root) {
      const m = await materialise(files);
      root = m.dir;
      temp = m.dir;
    }
    const out = path.join(temp ?? os.tmpdir(), `spectra-semantics-${process.pid}-${Date.now()}.json`);
    const result = await run('dotnet', [dll, root, '--out', out, '--compact'], timeoutMs);
    if (result.code !== 0) {
      return withSource(fallbackSemantics(files), 'typescript-fallback', `extractor exited ${result.code}: ${result.stderr.trim().slice(0, 300)}`);
    }
    const document = JSON.parse(await readFile(out, 'utf8')) as SemanticsDocument;
    if (!temp) await rm(out, { force: true });
    return { ...document, source: 'roslyn' };
  } catch (error) {
    return withSource(fallbackSemantics(files), 'typescript-fallback', error instanceof Error ? error.message : String(error));
  } finally {
    if (temp) await rm(temp, { recursive: true, force: true }).catch(() => undefined);
  }
}

function withSource(document: SemanticsDocument, source: SemanticsSource, reason?: string): Semantics {
  return { ...document, source, fallbackReason: reason };
}

// ---------------------------------------------------------------------------------------------
// TypeScript fallback: the same facts, read from the text
// ---------------------------------------------------------------------------------------------

const VERB_ATTR: Record<string, string> = { HttpGet: 'GET', HttpPost: 'POST', HttpPut: 'PUT', HttpDelete: 'DELETE', HttpPatch: 'PATCH', HttpHead: 'HEAD', HttpOptions: 'OPTIONS' };
const BINDING_ATTRS = new Set(['FromQuery', 'FromRoute', 'FromBody', 'FromForm', 'FromHeader', 'FromServices', 'FromKeyedServices', 'AsParameters']);
const SQL_APIS = ['FromSqlRaw', 'ExecuteSqlRaw', 'ExecuteSqlRawAsync', 'SqlQueryRaw', 'ExecuteSqlCommand', 'FromSql', 'FromSqlInterpolated', 'ExecuteSqlInterpolated', 'ExecuteSql', 'SqlQuery'];
const FORMATTABLE_APIS = new Set(['FromSql', 'FromSqlInterpolated', 'ExecuteSqlInterpolated', 'ExecuteSqlInterpolatedAsync', 'ExecuteSql', 'ExecuteSqlAsync', 'SqlQuery']);
const DAPPER_APIS = ['Query', 'QueryAsync', 'QueryFirst', 'QueryFirstAsync', 'QueryFirstOrDefault', 'QueryFirstOrDefaultAsync', 'QuerySingle', 'QuerySingleOrDefault', 'QueryMultiple', 'Execute', 'ExecuteAsync', 'ExecuteScalar', 'ExecuteScalarAsync'];
const COMMAND_TYPES = ['SqlCommand', 'SqliteCommand', 'NpgsqlCommand', 'MySqlCommand', 'OracleCommand', 'OleDbCommand', 'OdbcCommand'];
/**
 * Sinks the fallback recognises by text. `argument` picks what is analysed: `first`, `all` arguments,
 * or `none` (the construction itself is the weakness). `unsafeWhen`/`safeWhen` are text tests on the
 * argument that settle the verdict before flow analysis.
 */
interface TextSink {
  category: SinkCategory;
  api: string;
  pattern: RegExp;
  argument?: 'first' | 'all' | 'none' | 'second';
  unsafeWhen?: RegExp;
  safeWhen?: RegExp;
  /** For `.Filter =` style assignments, the right-hand side is the argument. */
  assignment?: boolean;
  /** For `argument: 'none'`: the verdict the setting or construction carries. Default unsafe. */
  verdict?: 'unsafe' | 'safe';
}

const OTHER_SINKS: TextSink[] = [
  { category: 'command', api: 'Process.Start', pattern: /\bProcess\.Start\s*\(/, argument: 'all' },
  { category: 'path', api: 'File', pattern: /\bFile\.(ReadAllText|ReadAllBytes|ReadAllLines|WriteAllText|WriteAllBytes|OpenRead|OpenWrite|Delete|Exists|Copy|Move)(Async)?\s*\(/, argument: 'all' },
  { category: 'ssrf', api: 'HttpClient', pattern: /\.(GetAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|PostAsync|PutAsync|DeleteAsync|SendAsync|DownloadString|DownloadData)\s*\(/ },
  { category: 'redirect', api: 'Redirect', pattern: /(?<![\w.])(?:Results\.)?Redirect(?:Permanent|PreserveMethod|PermanentPreserveMethod)?\s*\(/ },
  { category: 'redirect', api: 'LocalRedirect', pattern: /\bLocalRedirect(?:Permanent|PreserveMethod)?\s*\(/, safeWhen: /[\s\S]*/ },
  { category: 'xss', api: 'Html.Raw', pattern: /\bHtml\.Raw\s*\(/ },
  { category: 'xss', api: 'HtmlString', pattern: /new\s+HtmlString\s*\(/ },
  { category: 'xss', api: 'Content', pattern: /(?<![\w.])Content\s*\((?=[^;]*"text\/html")/ },
  { category: 'xss', api: 'Response.WriteAsync', pattern: /\bResponse\.WriteAsync\s*\(/ },
  { category: 'deserialization', api: 'BinaryFormatter', pattern: /new\s+(?:BinaryFormatter|LosFormatter|NetDataContractSerializer|SoapFormatter|ObjectStateFormatter)\s*\(/, argument: 'none' },
  { category: 'deserialization', api: 'XmlSerializer', pattern: /new\s+(?:XmlSerializer|DataContractSerializer)\s*\(/, unsafeWhen: /Type\.GetType\s*\(|GetType\s*\(\s*\w/, safeWhen: /^\s*typeof\s*\(/ },
  { category: 'deserialization', api: 'TypeNameHandling', pattern: /\bTypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Objects|Arrays|Auto)\b/, argument: 'none' },
  { category: 'xxe', api: 'DtdProcessing', pattern: /\bDtdProcessing\s*=\s*DtdProcessing\.Parse\b/, argument: 'none' },
  { category: 'xxe', api: 'DtdProcessing', pattern: /\bDtdProcessing\s*=\s*DtdProcessing\.(?:Prohibit|Ignore)\b/, argument: 'none', verdict: 'safe' },
  { category: 'deserialization', api: 'TypeNameHandling', pattern: /\bTypeNameHandling\s*=\s*TypeNameHandling\.None\b/, argument: 'none', verdict: 'safe' },
  { category: 'xxe', api: 'XmlResolver', pattern: /\bXmlResolver\s*=\s*new\s+XmlUrlResolver\b/, argument: 'none' },
  { category: 'xxe', api: 'ProhibitDtd', pattern: /\bProhibitDtd\s*=\s*false\b/, argument: 'none' },
  { category: 'ldap', api: 'DirectorySearcher', pattern: /new\s+DirectorySearcher\s*\(/ },
  { category: 'ldap', api: 'Filter', pattern: /\.Filter\s*=\s*(?!=)/, assignment: true },
  { category: 'xpath', api: 'SelectNodes', pattern: /\.(SelectNodes|SelectSingleNode|XPathSelectElements|XPathSelectElement|XPathEvaluate)\s*\(/ },
  { category: 'eval', api: 'CSharpScript', pattern: /\bCSharpScript\.(?:EvaluateAsync|RunAsync|Create)\s*(?:<[^>]*>)?\s*\(/ },
  { category: 'ssti', api: 'RunCompile', pattern: /\.(?:RunCompile|Compile)\s*\(/ },
  { category: 'nosql', api: 'Find', pattern: /\.(?:Find|FindAsync|FindOne|DeleteMany|DeleteOne|UpdateMany|UpdateOne|CountDocuments)\s*\((?=\s*(?:BsonDocument\.Parse|Builders<))/, unsafeWhen: /^\s*BsonDocument\.Parse\s*\(\s*\w/, safeWhen: /^\s*Builders</ },
  // Session trust: value arg (2nd) or RHS of Session[key] = …
  { category: 'trust', api: 'Session.SetString', pattern: /\b\w*[Ss]ession\.Set(?:String|Int32|Object)\s*\(/, argument: 'second' },
  { category: 'trust', api: 'Session[]', pattern: /\b\w*[Ss]ession\s*\[[^\]]+\]\s*=\s*(?!=)/, assignment: true },
];

const SANITIZERS: Record<string, RegExp> = {
  xss: /\b(?:HtmlEncode|Encode|JavaScriptStringEncode|UrlEncode|HtmlAttributeEncode)\s*\(/,
  path: /\bPath\.GetFileName(?:WithoutExtension)?\s*\(/,
  ldap: /\bEscape\w*\s*\(/,
  ssrf: /\bIsAllowed(?:Host|Url)\s*\(/,
};

const GUARDS: Record<string, RegExp> = {
  redirect: /\bIsLocalUrl\s*\(\s*(\w+)/,
  path: /\bPath\.GetFullPath\s*\(\s*(\w+)/,
  ssrf: /\b(?:Uri\.TryCreate|IsWellFormedUriString)\s*\(\s*(\w+)/,
};

/**
 * Blank the text of string literals so words inside them are not read as identifiers. Interpolation
 * holes (`{name}`) are kept: they are code. Length is preserved so indexes still line up.
 */
function blankStrings(text: string): string {
  const out = text.split('');
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '/' && text[i + 1] === '/') {
      const nl = text.indexOf('\n', i);
      i = nl < 0 ? text.length : nl;
      continue;
    }
    if (ch !== '"') {
      i += 1;
      continue;
    }
    const before = text.slice(Math.max(0, i - 2), i);
    const interpolated = before.includes('$');
    const verbatim = before.includes('@');
    i += 1;
    let depth = 0;
    while (i < text.length) {
      const c = text[i];
      if (depth === 0 && c === '"') {
        if (verbatim && text[i + 1] === '"') {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          continue;
        }
        i += 1;
        break;
      }
      if (interpolated && c === '{' && text[i + 1] !== '{') depth += 1;
      else if (interpolated && depth > 0 && c === '}') depth -= 1;
      else if (depth === 0) {
        if (!verbatim && c === '\\') {
          out[i] = ' ';
          if (i + 1 < text.length) out[i + 1] = ' ';
          i += 2;
          continue;
        }
        if (c !== '\n') out[i] = ' ';
      }
      i += 1;
    }
  }
  return out.join('');
}

/** Statements inside a method body that feed a local: declarations, assignments, member assignments, fills, foreach. */
function localFeeds(body: string, name: string): string[] {
  const feeds: string[] = [];
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const blanked = blankStrings(body);
  const take = (m: RegExpMatchArray) => {
    // Return the original text of the captured span, not the blanked one.
    const start = m.index! + m[0].indexOf(m[1], m[0].length - m[1].length - 2);
    feeds.push(body.slice(start, start + m[1].length));
  };
  for (const m of blanked.matchAll(new RegExp(`(?:^|[;{}\\s])(?:var|string|int|long|object|dynamic|[A-Z][\\w<>\\[\\],.?]*)\\s+${escaped}\\s*=\\s*([^;]+);`, 'g'))) take(m);
  for (const m of blanked.matchAll(new RegExp(`(?:^|[;{}\\s])${escaped}\\s*(?:\\+=|=(?!=))\\s*([^;]+);`, 'g'))) take(m);
  for (const m of blanked.matchAll(new RegExp(`(?:^|[;{}\\s])${escaped}\\.\\w+\\s*(?:\\+=|=(?!=))\\s*([^;]+);`, 'g'))) take(m);
  for (const m of blanked.matchAll(new RegExp(`\\b${escaped}\\.(?:Append|AppendLine|AppendFormat|Add|AddRange|Load|LoadXml|Parse|Write|Push|Enqueue)\\s*\\(([^;]*)\\)\\s*;`, 'g'))) take(m);
  for (const m of blanked.matchAll(new RegExp(`foreach\\s*\\([^)]*?\\b${escaped}\\s+in\\s+([^)]+)\\)`, 'g'))) take(m);
  return feeds;
}

const KEYWORDS = new Set(['new', 'var', 'string', 'int', 'true', 'false', 'null', 'await', 'async', 'return', 'typeof', 'nameof', 'is', 'as', 'out', 'ref', 'in']);

/** Receivers that are never code of this application. */
const NOT_A_CALL_RECEIVER = new Set([
  'Request', 'Response', 'HttpContext', 'User', 'Url', 'ModelState', 'TempData', 'ViewData', 'ViewBag', 'Console', 'Math', 'String', 'string', 'Path', 'File', 'Directory',
  'Process', 'Task', 'Results', 'TypedResults', 'Encoding', 'JsonConvert', 'JsonSerializer', 'Convert', 'Guid', 'DateTime', 'DateTimeOffset', 'Enum', 'Array', 'Enumerable', 'Uri', 'WebUtility',
  'HttpUtility', 'Regex', 'Environment', 'Type', 'Activator', 'Assembly', 'System', 'Microsoft', 'Builders', 'BsonDocument', 'CSharpScript', 'Engine', 'XmlReader', 'StatusCodes', 'app', 'builder',
]);

/** Method names that are framework or LINQ calls, not steps in the application's own chain. */
const NOT_A_CODE_CALL = new Set([
  'Ok', 'NotFound', 'BadRequest', 'Created', 'CreatedAtAction', 'NoContent', 'Unauthorized', 'Forbid', 'File', 'Content', 'Json', 'Redirect', 'LocalRedirect', 'RedirectToAction', 'View', 'PartialView', 'StatusCode',
  'ToList', 'ToListAsync', 'ToArray', 'ToArrayAsync', 'FirstOrDefault', 'FirstOrDefaultAsync', 'First', 'FirstAsync', 'Single', 'SingleOrDefault', 'Any', 'AnyAsync', 'Select', 'Where', 'OrderBy', 'OrderByDescending',
  'Skip', 'Take', 'Count', 'CountAsync', 'Include', 'ThenInclude', 'AsNoTracking', 'Contains', 'ToString', 'Equals', 'GetHashCode', 'GetType', 'Trim', 'ToLower', 'ToUpper', 'ToLowerInvariant', 'ToUpperInvariant',
  'Replace', 'Split', 'Substring', 'StartsWith', 'EndsWith', 'IndexOf', 'Append', 'AppendLine', 'Add', 'AddRange', 'Remove', 'Clear', 'TryGetValue', 'ContainsKey', 'GetAwaiter', 'ConfigureAwait', 'Dispose', 'DisposeAsync',
  'SaveChanges', 'SaveChangesAsync', 'FromSqlRaw', 'FromSqlInterpolated', 'FromSql', 'ExecuteSqlRaw', 'ExecuteSqlRawAsync', 'ExecuteSqlInterpolated', 'ExecuteSqlInterpolatedAsync', 'Query', 'QueryAsync', 'QueryFirst',
  'QueryFirstOrDefault', 'QueryFirstOrDefaultAsync', 'QuerySingle', 'QuerySingleOrDefault', 'Execute', 'ExecuteAsync', 'ExecuteScalar', 'ExecuteScalarAsync', 'ExecuteReader', 'ExecuteReaderAsync', 'ExecuteNonQuery',
  'ExecuteNonQueryAsync', 'CreateCommand', 'Open', 'OpenAsync', 'Close', 'Read', 'ReadAsync', 'GetString', 'GetInt32', 'Find', 'FindAsync', 'FindOne', 'FindAll', 'Load', 'LoadXml', 'SelectNodes', 'SelectSingleNode',
  'GetAttribute', 'Deserialize', 'Serialize', 'GetStringAsync', 'GetAsync', 'PostAsync', 'PostAsJsonAsync', 'PutAsync', 'DeleteAsync', 'SendAsync', 'ReadAsStringAsync', 'EvaluateAsync', 'RunCompile', 'Compile', 'Parse',
  'TryParse', 'GetFullPath', 'GetFileName', 'Combine', 'IsLocalUrl', 'HtmlEncode', 'UrlEncode', 'Log', 'LogInformation', 'LogWarning', 'LogError', 'LogDebug', 'LogTrace', 'LogCritical', 'WriteLine', 'Write',
  'WriteAsync', 'Set', 'Get', 'CopyToAsync', 'CopyTo', 'ReadToEnd', 'ReadToEndAsync', 'Start', 'WaitForExit', 'Kill',
]);

interface ResolvedArgument {
  text: string;
  parameters: string[];
  requestSources: string[];
  viaLocals: string[];
  transforms: string[];
  fullText: string;
}

/** Follow identifiers in `expr` back through the method body, a few hops, collecting what feeds them. */
function resolveArgument(expr: string, body: string, parameters: SemParameter[], category: string): ResolvedArgument {
  const byName = new Map(parameters.map((p) => [p.name, p]));
  const seen = new Set<string>();
  const viaLocals: string[] = [];
  const params = new Set<string>();
  const requestSources = new Set<string>();
  const transforms = new Set<string>();
  let fullText = '';
  const visit = (text: string, depth: number) => {
    fullText += `\n${text}`;
    for (const m of text.matchAll(/\b\w*[Rr]equest\.(Query|Form|Headers|Cookies|RouteValues|Body|QueryString|Path)\b/g)) requestSources.add(`Request.${m[1]}`);
    const sanitizer = SANITIZERS[category];
    if (sanitizer && sanitizer.test(text)) transforms.add(sanitizer.exec(text)![0].replace(/\s*\($/, ''));
    if (depth > 4) return;
    for (const word of new Set(blankStrings(text).match(/[A-Za-z_]\w*/g) ?? [])) {
      if (KEYWORDS.has(word)) continue;
      const p = byName.get(word);
      if (p) {
        if (p.location !== 'none') params.add(word);
        continue;
      }
      if (seen.has(word)) continue;
      seen.add(word);
      const feeds = localFeeds(body, word);
      if (!feeds.length) continue;
      viaLocals.push(word);
      for (const feed of feeds) visit(feed, depth + 1);
    }
  };
  visit(expr, 0);
  return { text: expr.replace(/\s+/g, ' ').trim().slice(0, 400), parameters: [...params], requestSources: [...requestSources], viaLocals, transforms: [...transforms], fullText };
}

/** A construction or setting that is the weakness by itself; there is no argument to weigh. */
function noArgument(sink: TextSink): SemArgument {
  return {
    kind: 'none',
    text: sink.api,
    parameters: [],
    requestSources: [],
    viaLocals: [],
    transforms: [],
    guards: [],
    parameterized: false,
    injectable: false,
    reason: sink.verdict === 'safe' ? `${sink.api} is set to a safe value (text analysis)` : `${sink.api} is unsafe regardless of input (text analysis)`,
  };
}

function hasFixedHostPrefix(expr: string): boolean {
  const m = /^\s*(?:\$@?|@\$?)?"([^"{]*)/.exec(expr);
  if (!m) return false;
  const prefix = m[1];
  const scheme = prefix.indexOf('://');
  return scheme > 0 && prefix.indexOf('/', scheme + 3) > scheme + 3;
}

interface Region {
  start: number;
  end: number;
}

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line += 1;
  return line;
}

/** The brace-delimited block starting at the first `{` after `from`, or null. */
function blockAfter(text: string, from: number): Region | null {
  const open = text.indexOf('{', from);
  if (open < 0) return null;
  let depth = 0;
  let inString: string | null = null;
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (ch === '\\') i += 1;
      else if (ch === inString) inString = null;
      continue;
    }
    if (ch === '"' || ch === '\'') {
      inString = ch;
      continue;
    }
    if (ch === '/' && text[i + 1] === '/') {
      const nl = text.indexOf('\n', i);
      i = nl < 0 ? text.length : nl;
      continue;
    }
    if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return { start: open, end: i + 1 };
    }
  }
  return { start: open, end: text.length };
}

function attributeBlock(text: string, before: number): string {
  // Attributes immediately above a declaration: walk back over `[...]` groups and whitespace.
  let i = before;
  let out = '';
  for (;;) {
    while (i > 0 && /\s/.test(text[i - 1])) i -= 1;
    if (text[i - 1] !== ']') break;
    let depth = 0;
    let j = i - 1;
    for (; j >= 0; j--) {
      if (text[j] === ']') depth += 1;
      else if (text[j] === '[') {
        depth -= 1;
        if (depth === 0) break;
      }
    }
    if (j < 0) break;
    out = text.slice(j, i) + '\n' + out;
    i = j;
  }
  return out;
}

function parseAttributes(block: string): Array<{ name: string; args: string }> {
  const out: Array<{ name: string; args: string }> = [];
  const re = /\[\s*([A-Za-z_][\w.]*)(?:\s*\(((?:[^()]|\([^()]*\))*)\))?\s*(?:,|\])/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(block))) {
    let name = m[1].split('.').pop()!;
    if (name.endsWith('Attribute')) name = name.slice(0, -'Attribute'.length);
    out.push({ name, args: m[2] ?? '' });
  }
  return out;
}

function firstString(args: string): string | undefined {
  const m = /^\s*(?:@|\$)?"([^"]*)"/.exec(args);
  return m ? m[1] : undefined;
}

function named(args: string, name: string): string | undefined {
  const m = new RegExp(`\\b${name}\\s*=\\s*"([^"]*)"`).exec(args);
  return m ? m[1] : undefined;
}

function authorizationOf(attrs: Array<{ name: string; args: string }>): SemAuthorization {
  const auth: SemAuthorization = { authorize: false, allowAnonymous: false, policies: [], roles: [], schemes: [], effective: 'unknown' };
  for (const a of attrs) {
    if (a.name === 'AllowAnonymous') auth.allowAnonymous = true;
    if (a.name === 'Authorize') {
      auth.authorize = true;
      const policy = firstString(a.args) ?? named(a.args, 'Policy');
      if (policy) auth.policies.push(policy);
      const roles = named(a.args, 'Roles');
      if (roles) auth.roles.push(...roles.split(',').map((r) => r.trim()).filter(Boolean));
      const schemes = named(a.args, 'AuthenticationSchemes');
      if (schemes) auth.schemes.push(...schemes.split(',').map((s) => s.trim()).filter(Boolean));
    }
  }
  auth.effective = auth.allowAnonymous ? 'anonymous' : auth.authorize ? 'required' : 'unknown';
  return auth;
}

function combineAuth(type: SemAuthorization, method: SemAuthorization): SemAuthorization {
  const auth: SemAuthorization = {
    authorize: type.authorize || method.authorize,
    allowAnonymous: method.allowAnonymous || (type.allowAnonymous && !method.authorize),
    policies: [...new Set([...type.policies, ...method.policies])],
    roles: [...new Set([...type.roles, ...method.roles])],
    schemes: [...new Set([...type.schemes, ...method.schemes])],
    effective: 'unknown',
  };
  auth.effective = auth.allowAnonymous ? 'anonymous' : auth.authorize ? 'required' : 'unknown';
  return auth;
}

function valueKindOf(type: string): SemParameter['valueKind'] {
  const t = type.replace(/\?$/, '').trim();
  if (/^(string|String|char|Guid|DateTime|DateTimeOffset|DateOnly|TimeOnly|TimeSpan|Uri)$/.test(t)) return 'string';
  if (/^(bool|Boolean)$/.test(t)) return 'boolean';
  if (/^(int|long|short|byte|sbyte|uint|ulong|ushort|decimal|double|float|Int32|Int64|Decimal|Double|Single)$/.test(t)) return 'number';
  if (/^(IFormFile|IFormFileCollection)$/.test(t)) return 'file';
  if (/\[\]$|^(List|IEnumerable|IList|ICollection|IReadOnlyList)</.test(t)) return 'array';
  return 'object';
}

function looksLikeService(type: string): boolean {
  const t = type.replace(/\?$/, '').replace(/<.*$/, '');
  return /^I[A-Z]/.test(t) || /(Connection|Context|Client|Service|Repository|Factory|Provider|Manager|Handler|Logger|Accessor)$/.test(t) || /^(CancellationToken|HttpContext|HttpRequest|HttpResponse|ClaimsPrincipal|Stream)$/.test(t);
}

function parametersOf(list: string, routeTemplates: string[], apiController: boolean, minimal: boolean): SemParameter[] {
  const out: SemParameter[] = [];
  for (const raw of splitTopLevel(list)) {
    const m = /^((?:\[[^\]]*\]\s*)*)\s*(?:params\s+|this\s+|ref\s+|out\s+|in\s+)?([\w.<>,\[\]?\s]+?)\s+(\w+)\s*(=.*)?$/s.exec(raw.trim());
    if (!m) continue;
    const attrs = parseAttributes(m[1] ?? '');
    const binding = attrs.find((a) => BINDING_ATTRS.has(a.name));
    const type = m[2].trim();
    const name = m[3];
    const boundName = (binding && named(binding.args, 'Name')) || name;
    const valueKind = valueKindOf(type);
    out.push({ name, type, valueKind, bindingAttribute: binding?.name ?? null, boundName, location: locationOf(binding?.name, valueKind, type, boundName, routeTemplates, apiController, minimal) });
  }
  return out;
}

function locationOf(binding: string | undefined, valueKind: SemParameter['valueKind'], type: string, name: string, templates: string[], apiController: boolean, minimal: boolean): ParameterLocationFact {
  switch (binding) {
    case 'FromQuery':
    case 'AsParameters':
      return 'query';
    case 'FromRoute':
      return 'path';
    case 'FromBody':
      return 'body';
    case 'FromForm':
      return valueKind === 'file' ? 'file' : 'form';
    case 'FromHeader':
      return 'header';
    case 'FromServices':
    case 'FromKeyedServices':
      return 'none';
  }
  if (looksLikeService(type)) return 'none';
  if (valueKind === 'file') return 'file';
  if (templates.some((t) => t.toLowerCase().includes(`{${name.toLowerCase()}`) || t.toLowerCase().includes(`{*${name.toLowerCase()}`))) return 'path';
  if (valueKind === 'string' || valueKind === 'number' || valueKind === 'boolean' || valueKind === 'array') return 'query';
  return apiController || minimal ? 'body' : 'query';
}

function splitTopLevel(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  for (const ch of text) {
    if (ch === '<' || ch === '(' || ch === '[') depth += 1;
    if (ch === '>' || ch === ')' || ch === ']') depth -= 1;
    if (ch === ',' && depth === 0) {
      parts.push(current);
      current = '';
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current);
  return parts;
}

function combineRoute(prefix: string | null, template: string | null, controller: string, action: string, area: string | null): string {
  const tokens = (t: string) => t.replace(/\[controller\]/gi, controller).replace(/\[action\]/gi, action).replace(/\[area\]/gi, area ?? '');
  const p = prefix ? tokens(prefix) : null;
  const t = template ? tokens(template) : null;
  if (t && (t.startsWith('/') || t.startsWith('~/'))) return '/' + t.replace(/^[~/]+/, '');
  const joined = [p, t].filter((s): s is string => !!s).map((s) => s.replace(/^\/+|\/+$/g, '')).join('/');
  return '/' + joined.replace(/\/\//g, '/');
}

function inferVerb(name: string): string {
  for (const [prefix, verb] of [['Get', 'GET'], ['Post', 'POST'], ['Put', 'PUT'], ['Delete', 'DELETE'], ['Patch', 'PATCH'], ['Create', 'POST'], ['Update', 'PUT'], ['Remove', 'DELETE']] as const)
    if (name.startsWith(prefix)) return verb;
  return 'GET';
}

function classifyArgument(expr: string, parameters: SemParameter[], api: string, category: string, body: string, sink?: TextSink): SemArgument {
  const resolved = resolveArgument(expr, body, parameters, category);
  const byName = new Map(parameters.map((p) => [p.name, p]));
  const untyped = resolved.parameters.filter((n) => {
    const p = byName.get(n);
    return p && p.valueKind !== 'number' && p.valueKind !== 'boolean';
  });
  const shape = `${expr}\n${resolved.fullText}`;
  const interpolated = /\$@?"|@\$"/.test(shape) && /\{[^}]+\}/.test(shape);
  const concatenated = /"\s*\+|\+\s*"|\+\s*[A-Za-z_]/.test(shape);
  const format = /\b(string|String)\.(Format|Concat|Join)\s*\(/.test(shape);
  const literal = /^\s*@?"[^"]*"\s*$/.test(expr);
  const kind = literal ? 'literal' : format ? 'format' : interpolated && !resolved.viaLocals.length ? 'interpolated' : concatenated ? 'concatenation' : interpolated ? 'interpolated' : /^[A-Za-z_]\w*$/.test(expr.trim()) ? 'identifier' : 'call';
  const parameterized = FORMATTABLE_APIS.has(api) && /^\s*\$@?"|^\s*@\$"/.test(expr);
  const guardRe = GUARDS[category];
  const guards: string[] = [];
  if (guardRe) {
    for (const m of body.matchAll(new RegExp(guardRe.source, 'g'))) {
      if (resolved.parameters.includes(m[1]) || resolved.viaLocals.includes(m[1]) || expr.includes(m[1])) guards.push(m[0].replace(/\s*\(\s*\w+$/, ''));
    }
  }
  const flows = untyped.length > 0 || resolved.requestSources.length > 0;
  let injectable: boolean;
  let reason: string;
  if (sink?.unsafeWhen && sink.unsafeWhen.test(expr)) {
    injectable = true;
    reason = `argument matches ${sink.unsafeWhen.source.slice(0, 40)} (text analysis)`;
  } else if (sink?.safeWhen && sink.safeWhen.test(expr)) {
    injectable = false;
    reason = sink.api === 'LocalRedirect' ? 'safe by design: the framework rejects non-local targets' : 'argument shape is constant (text analysis)';
  } else if (parameterized) {
    injectable = false;
    reason = 'FormattableString overload: values travel as parameters';
  } else if (kind === 'literal') {
    injectable = false;
    reason = 'constant text';
  } else if (resolved.transforms.length) {
    injectable = false;
    reason = `passes through ${resolved.transforms.join(', ')} (text analysis)`;
  } else if (category === 'ssrf' && hasFixedHostPrefix(expr)) {
    injectable = false;
    reason = 'the host is fixed in the literal prefix; only the path is built (text analysis)';
  } else if (flows) {
    injectable = guards.length === 0;
    reason = guards.length ? `caller-controlled text reaches the argument but ${guards.join(', ')} is checked first (text analysis)` : `caller-controlled text reaches the ${category} argument${resolved.viaLocals.length ? ` via ${resolved.viaLocals.join(', ')}` : ''} (text analysis; not compiler-verified)`;
  } else {
    injectable = false;
    reason = resolved.parameters.length ? 'only typed values are built in (text analysis)' : 'no parameter of this method appears in the argument (text analysis)';
  }
  return {
    kind: parameterized ? 'parameterized' : kind,
    text: resolved.text,
    parameters: resolved.parameters,
    requestSources: resolved.requestSources,
    viaLocals: resolved.viaLocals,
    transforms: resolved.transforms,
    guards: [...new Set(guards)],
    parameterized,
    injectable,
    reason,
  };
}

/** Same facts from the text alone. Everything it produces is labelled syntactic; verdicts are `review` unless the text is conclusive. */
export function fallbackSemantics(files: Record<string, string>): SemanticsDocument {
  const started = Date.now();
  const doc: SemanticsDocument = {
    version: 1,
    generator: 'spectra-semantics-ts-fallback/1.0',
    root: '',
    generatedAt: new Date().toISOString(),
    files: 0,
    diagnostics: { semanticResolution: 'none', referenceAssemblies: 0, compilationErrors: 0, notes: ['TypeScript fallback: facts read from source text without compiler type information'], durationMs: 0 },
    types: [],
    controllers: [],
    minimalEndpoints: [],
    sinks: [],
    calls: [],
    startup: { authentication: [], authorizationPolicies: [], fallbackPolicyRequiresAuthentication: false, middleware: [], services: [], cors: [], settings: [] },
  };
  let sinkCounter = 0;
  /** Candidate call edges; filtered against the types actually declared once every file is read. */
  const rawCalls: Array<{ from: string; to: string; receiver: string; method: string; location: SemLocation; into: string[] }> = [];

  const addSinks = (text: string, file: string, region: Region, typeName: string, methodName: string, methodId: string, parameters: SemParameter[], into: string[], calls: string[] = []) => {
    const body = text.slice(region.start, region.end);
    const offset = region.start;
    const blanked = blankStrings(body);
    for (const m of blanked.matchAll(/(?<![\w.])(_\w+|[A-Za-z]\w*)\s*\.\s*(\w+)\s*(?:<[^>]*>)?\s*\(/g)) {
      const [, receiver, method] = m;
      if (NOT_A_CALL_RECEIVER.has(receiver) || receiver === 'this' || receiver === 'base' || receiver === typeName) continue;
      // A call on an injected field (`_repo.Find`) is application code whatever its name; on a local (`doc.Load`) the framework names are noise.
      if (!receiver.startsWith('_') && NOT_A_CODE_CALL.has(method)) continue;
      const line = lineOf(text, offset + m.index!);
      rawCalls.push({ from: methodId, to: `${receiver}.${method}`, receiver, method, location: { file, line, endLine: line }, into: calls });
    }
    const push = (category: SinkCategory, api: string, index: number, argument: string, spec?: TextSink) => {
      const line = lineOf(text, offset + index);
      const arg = spec?.argument === 'none' ? noArgument(spec) : classifyArgument(argument, parameters, api, category, body.slice(0, index + argument.length + 64), spec);
      const verdict: SemSink['verdict'] =
        spec?.argument === 'none' ? spec.verdict ?? 'unsafe' : arg.injectable ? 'unsafe' : arg.guards.length ? 'review' : arg.kind === 'literal' || arg.parameterized || arg.transforms.length ? 'safe' : arg.parameters.length || arg.viaLocals.length ? (arg.parameters.length ? 'safe' : 'review') : 'safe';
      const sink: SemSink = {
        id: `sink-${++sinkCounter}`,
        category,
        api,
        resolvedType: null,
        location: { file, line, endLine: line },
        enclosingType: typeName,
        enclosingMethod: methodName,
        enclosingMethodId: methodId,
        argument: arg,
        verdict,
        resolution: 'syntactic',
      };
      doc.sinks.push(sink);
      into.push(sink.id);
    };
    const call = (apis: string[], category: SinkCategory) => {
      const re = new RegExp(`\\.(${apis.join('|')})\\s*(?:<[^>]*>)?\\s*\\(`, 'g');
      let m: RegExpExecArray | null;
      while ((m = re.exec(body))) {
        const args = argumentText(body, m.index + m[0].length - 1);
        push(category, m[1], m.index, splitTopLevel(args)[0] ?? '');
      }
    };
    call(SQL_APIS, 'sql');
    // Dapper only on receivers that look like connections.
    const dapper = new RegExp(`\\b(\\w*(?:conn|db|sql)\\w*)\\.(${DAPPER_APIS.join('|')})\\s*(?:<[^>]*>)?\\s*\\(`, 'gi');
    let m: RegExpExecArray | null;
    while ((m = dapper.exec(body))) {
      const args = argumentText(body, m.index + m[0].length - 1);
      const first = splitTopLevel(args)[0] ?? '';
      if (first.trim()) push('sql', m[2], m.index, first);
    }
    const ctor = new RegExp(`new\\s+(${COMMAND_TYPES.join('|')})\\s*\\(`, 'g');
    while ((m = ctor.exec(body))) {
      const args = argumentText(body, m.index + m[0].length - 1);
      const first = splitTopLevel(args)[0] ?? '';
      if (first.trim()) push('sql', m[1], m.index, first);
    }
    const commandText = /\.CommandText\s*=\s*([^;]+);/g;
    while ((m = commandText.exec(body))) push('sql', 'CommandText', m.index, m[1]);
    for (const other of OTHER_SINKS) {
      const re = new RegExp(other.pattern.source, 'g');
      while ((m = re.exec(body))) {
        if (other.argument === 'none') {
          push(other.category, other.api, m.index, '', other);
          continue;
        }
        if (other.assignment) {
          const end = body.indexOf(';', m.index);
          push(other.category, other.api, m.index, body.slice(m.index + m[0].length, end < 0 ? undefined : end), other);
          continue;
        }
        const open = body.indexOf('(', m.index);
        const args = open >= 0 ? argumentText(body, open) : '';
        if (!args.trim() && other.api !== 'Process.Start') continue;
        const parts = splitTopLevel(args);
        const picked =
          other.argument === 'all'
            ? args
            : other.argument === 'second'
              ? (parts[1] ?? '')
              : (parts[0] ?? '');
        push(other.category, other.api, m.index, picked, other);
      }
    }
  };

  for (const [file, text] of Object.entries(files)) {
    if (!CS_FILE.test(file)) continue;
    doc.files += 1;
    const rel = file.replace(/\\/g, '/');

    // Controllers
    const classRe = /\b(?:public|internal)?\s*(?:sealed\s+|abstract\s+|partial\s+)*class\s+(\w+)\s*(?::\s*([^{]+))?\{/g;
    let cm: RegExpExecArray | null;
    while ((cm = classRe.exec(text))) {
      const name = cm[1];
      const bases = (cm[2] ?? '').split(',').map((b) => b.trim().replace(/<.*$/, '')).filter(Boolean);
      const attrs = parseAttributes(attributeBlock(text, cm.index));
      const isApi = attrs.some((a) => a.name === 'ApiController');
      const isController = isApi || bases.some((b) => b === 'ControllerBase' || b === 'Controller' || b.endsWith('Controller')) || (name.endsWith('Controller') && bases.length === 0);
      const block = blockAfter(text, cm.index + cm[0].length - 1);
      if (!block) continue;
      const typeFacts: SemType = { name, fullName: name, kind: 'class', location: { file: rel, line: lineOf(text, cm.index), endLine: lineOf(text, block.end) }, baseTypes: bases.filter((b) => !/^I[A-Z]/.test(b)), interfaces: bases.filter((b) => /^I[A-Z]/.test(b)), methods: [], resolution: 'syntactic' };
      doc.types.push(typeFacts);
      const controller: SemController | null = isController
        ? {
            name,
            fullName: name,
            location: typeFacts.location,
            baseType: typeFacts.baseTypes[0] ?? null,
            isApiController: isApi,
            routePrefixes: attrs.filter((a) => a.name === 'Route').map((a) => firstString(a.args)).filter((s): s is string => !!s),
            area: attrs.find((a) => a.name === 'Area') ? firstString(attrs.find((a) => a.name === 'Area')!.args) ?? null : null,
            authorization: authorizationOf(attrs),
            actions: [],
            resolution: 'syntactic',
          }
        : null;
      const controllerName = name.endsWith('Controller') ? name.slice(0, -'Controller'.length) : name;

      const body = text.slice(block.start, block.end);
      const methodRe = /\b(public|private|protected|internal)\s+(?:static\s+|virtual\s+|override\s+|async\s+)*([\w<>\[\],.?\s]+?)\s+(\w+)\s*\(([^)]*)\)\s*(?:=>|\{)/g;
      let mm: RegExpExecArray | null;
      while ((mm = methodRe.exec(body))) {
        const methodName = mm[3];
        if (methodName === name) continue; // constructor
        const absolute = block.start + mm.index;
        const mattrs = parseAttributes(attributeBlock(text, absolute));
        const isPublic = mm[1] === 'public';
        const isStatic = /\bstatic\b/.test(mm[0]);
        const templates: string[] = [];
        const verbs: string[] = [];
        for (const a of mattrs) {
          if (a.name === 'Route') {
            const t = firstString(a.args);
            if (t !== undefined) templates.push(t);
          } else if (VERB_ATTR[a.name]) {
            if (!verbs.includes(VERB_ATTR[a.name])) verbs.push(VERB_ATTR[a.name]);
            const t = firstString(a.args);
            if (t !== undefined) templates.push(t);
          }
        }
        const routeTemplates: string[] = [];
        if (controller) {
          const prefixes = controller.routePrefixes.length ? controller.routePrefixes : [null];
          const own = templates.length ? templates : [null];
          for (const p of prefixes)
            for (const t of own) {
              const combined = !controller.routePrefixes.length && !templates.length ? combineRoute(null, '[controller]/[action]', controllerName, methodName, controller.area ?? null) : combineRoute(p, t, controllerName, methodName, controller.area ?? null);
              if (!routeTemplates.includes(combined)) routeTemplates.push(combined);
            }
        }
        const parameters = parametersOf(mm[4], routeTemplates, controller?.isApiController ?? false, false);
        const line = lineOf(text, absolute);
        const methodBody = mm[0].endsWith('{') ? blockAfter(text, absolute + mm[0].length - 1) : { start: absolute + mm[0].length, end: Math.min(text.length, (text.indexOf(';', absolute + mm[0].length) + 1) || text.length) };
        const id = `${name}.${methodName}@${rel}:${line}`;
        typeFacts.methods.push({ name: methodName, id, location: { file: rel, line, endLine: methodBody ? lineOf(text, methodBody.end) : line }, isPublic, isStatic, parameters, returnType: mm[2].trim() });
        const sinkIds: string[] = [];
        const callIds: string[] = [];
        if (methodBody) addSinks(text, rel, methodBody, name, methodName, id, parameters, sinkIds, callIds);
        if (controller && isPublic && !isStatic && !mattrs.some((a) => a.name === 'NonAction')) {
          if (!verbs.length) verbs.push(inferVerb(methodName));
          controller.actions.push({ id, name: methodName, location: { file: rel, line, endLine: methodBody ? lineOf(text, methodBody.end) : line }, httpMethods: verbs, routeTemplates, authorization: combineAuth(controller.authorization, authorizationOf(mattrs)), parameters, returnType: mm[2].trim(), sinks: sinkIds, calls: callIds });
        }
      }
      if (controller) doc.controllers.push(controller);
    }

    // Minimal APIs
    const mapRe = /\b(\w+)\.(MapGet|MapPost|MapPut|MapDelete|MapPatch|Map)\s*\(\s*(?:@|\$)?"([^"]*)"\s*,\s*(?:async\s+)?\(([^)]*)\)\s*=>\s*/g;
    let em: RegExpExecArray | null;
    const groups = new Map<string, string>();
    for (const g of text.matchAll(/var\s+(\w+)\s*=\s*\w+\.MapGroup\s*\(\s*"([^"]*)"/g)) groups.set(g[1], g[2]);
    while ((em = mapRe.exec(text))) {
      const verbs = em[2] === 'Map' ? ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'] : [em[2].replace('Map', '').toUpperCase()];
      let template = em[3];
      const prefix = groups.get(em[1]);
      template = prefix ? '/' + `${prefix.replace(/^\/+|\/+$/g, '')}/${template.replace(/^\/+|\/+$/g, '')}`.replace(/^\/+|\/+$/g, '') : template.startsWith('/') ? template : `/${template}`;
      const parameters = parametersOf(em[4], [template], true, true);
      const line = lineOf(text, em.index);
      const id = `minimal@${rel}:${line}`;
      const after = em.index + em[0].length;
      const bodyRegion = text[after] === '{' ? blockAfter(text, after) : { start: after, end: Math.min(text.length, (text.indexOf(');', after) + 1) || text.length) };
      const tail = text.slice(bodyRegion?.end ?? after, (bodyRegion?.end ?? after) + 200);
      const auth: SemAuthorization = { authorize: /\.RequireAuthorization\s*\(/.test(tail), allowAnonymous: /\.AllowAnonymous\s*\(/.test(tail), policies: [...tail.matchAll(/RequireAuthorization\s*\(\s*"([^"]*)"/g)].map((x) => x[1]), roles: [], schemes: [], effective: 'unknown' };
      auth.effective = auth.allowAnonymous ? 'anonymous' : auth.authorize ? 'required' : 'unknown';
      const endpoint: SemEndpoint = { id, location: { file: rel, line, endLine: bodyRegion ? lineOf(text, bodyRegion.end) : line }, httpMethods: verbs, routeTemplate: template, handlerKind: 'lambda', handlerName: null, authorization: auth, parameters, sinks: [], calls: [] };
      if (bodyRegion) addSinks(text, rel, bodyRegion, '<minimal>', `${em[2]} ${template}`, id, parameters, endpoint.sinks, endpoint.calls);
      doc.minimalEndpoints.push(endpoint);
    }

    // Startup facts (text level)
    for (const [api, kind] of Object.entries({ AddJwtBearer: 'jwt', AddCookie: 'cookie', AddOpenIdConnect: 'oidc', AddIdentity: 'identity', AddDefaultIdentity: 'identity', AddIdentityCore: 'identity', AddNegotiate: 'negotiate', AddCertificate: 'certificate', AddMicrosoftIdentityWebApi: 'microsoft-identity' })) {
      for (const m of text.matchAll(new RegExp(`\\.${api}\\s*(?:<[^>]*>)?\\s*\\(`, 'g'))) doc.startup.authentication.push({ kind, api, scheme: null, location: { file: rel, line: lineOf(text, m.index!), endLine: lineOf(text, m.index!) } });
    }
    let order = doc.startup.middleware.length;
    for (const m of text.matchAll(/\bapp\.(Use\w+|MapControllers|MapRazorPages|MapControllerRoute|MapDefaultControllerRoute)\s*\(\s*(?:"([^"]*)")?/g))
      doc.startup.middleware.push({ api: m[1], order: ++order, location: { file: rel, line: lineOf(text, m.index!), endLine: lineOf(text, m.index!) }, argument: m[2] ?? null });
    for (const m of text.matchAll(/\.(AddScoped|AddTransient|AddSingleton)\s*<\s*([\w.]+)\s*(?:,\s*([\w.]+)\s*)?>\s*\(/g))
      doc.startup.services.push({ lifetime: m[1].replace('Add', '').toLowerCase(), service: m[2], implementation: m[3] ?? null, location: { file: rel, line: lineOf(text, m.index!), endLine: lineOf(text, m.index!) } });
    for (const m of text.matchAll(/\.AddDbContext(?:Pool|Factory)?\s*<\s*([\w.]+)\s*>\s*\(([^;]*)/g)) {
      const provider = /\.(Use\w+)\s*\(/.exec(m[2])?.[1] ?? null;
      doc.startup.services.push({ lifetime: 'scoped', service: m[1], implementation: 'DbContext', provider, location: { file: rel, line: lineOf(text, m.index!), endLine: lineOf(text, m.index!) } });
    }
    if (/FallbackPolicy\s*=[^;]*RequireAuthenticatedUser/.test(text)) doc.startup.fallbackPolicyRequiresAuthentication = true;
    for (const m of text.matchAll(/Add(?:Default)?Policy\s*\(\s*(?:"([^"]*)"\s*,\s*)?(?:\w+\s*=>\s*)?([^;]*?)\)\s*;/g)) {
      const inCors = /Allow|WithOrigins/.test(m[2]);
      if (inCors) doc.startup.cors.push({ policyName: m[1] ?? 'Default', allowAnyOrigin: /AllowAnyOrigin/.test(m[2]), allowCredentials: /AllowCredentials/.test(m[2]), allowAnyHeader: /AllowAnyHeader/.test(m[2]), allowAnyMethod: /AllowAnyMethod/.test(m[2]), origins: [...m[2].matchAll(/"([^"]*)"/g)].map((o) => o[1]), location: { file: rel, line: lineOf(text, m.index!), endLine: lineOf(text, m.index!) } });
      else if (m[1]) doc.startup.authorizationPolicies.push({ name: m[1], requirements: [...m[2].matchAll(/\.(Require\w+)\s*\(([^)]*)\)/g)].map((r) => `${r[1]}(${r[2].replace(/"/g, '')})`), location: { file: rel, line: lineOf(text, m.index!), endLine: lineOf(text, m.index!) } });
    }
    if (/AllowAnyOrigin/.test(text) && !doc.startup.cors.some((c) => c.allowAnyOrigin)) {
      const idx = text.search(/AllowAnyOrigin/);
      doc.startup.cors.push({
        policyName: 'Default',
        allowAnyOrigin: true,
        allowCredentials: /AllowCredentials/.test(text),
        allowAnyHeader: /AllowAnyHeader/.test(text),
        allowAnyMethod: /AllowAnyMethod/.test(text),
        origins: [],
        location: { file: rel, line: lineOf(text, idx), endLine: lineOf(text, idx) },
      });
    }
    for (const m of text.matchAll(/\b(options|opt|o|cfg|config)\.([\w.]+)\s*=\s*([^;,\n]+)/g)) {
      const value = m[3].trim();
      const described = /^"/.test(value) ? `<string, ${value.length - 2} chars>` : /GetBytes\("/.test(value) ? '<key from string literal>' : value.length > 120 ? '<expression>' : value;
      doc.startup.settings.push({ api: 'options', path: m[2], value: described, location: { file: rel, line: lineOf(text, m.index!), endLine: lineOf(text, m.index!) } });
    }
  }

  // Call edges: keep calls on injected/local receivers (`_repo.Find`, `service.Load`) and on types declared here (`Helper.Run`).
  const declaredTypes = new Set(doc.types.map((t) => t.name));
  for (const call of rawCalls) {
    const injectedOrLocal = call.receiver.startsWith('_') || /^[a-z]/.test(call.receiver);
    if (!injectedOrLocal && !declaredTypes.has(call.receiver)) continue;
    doc.calls.push({ from: call.from, to: call.to, location: call.location, resolution: 'syntactic' });
    if (!call.into.includes(call.to)) call.into.push(call.to);
  }
  doc.diagnostics.durationMs = Date.now() - started;
  return doc;
}

/** The text between the parenthesis at `open` and its match. */
function argumentText(body: string, open: number): string {
  let depth = 0;
  let inString: string | null = null;
  for (let i = open; i < body.length; i++) {
    const ch = body[i];
    if (inString) {
      if (ch === '\\') i += 1;
      else if (ch === inString) inString = null;
      continue;
    }
    if (ch === '"' || ch === '\'') {
      inString = ch;
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return body.slice(open + 1, i);
    }
  }
  return body.slice(open + 1);
}

/** A declared endpoint as the exposure map takes it, plus the ids of the sinks its handler reaches. */
export type DeclaredEndpoint = SourceEndpoint & { sinks: string[]; handlerId: string };

const HTTP_METHODS = new Set<HttpMethod>(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD', 'TRACE', 'CONNECT']);

/** Endpoints as the exposure map wants them, from either extractor. */
export function declaredEndpoints(semantics: SemanticsDocument): DeclaredEndpoint[] {
  const out: DeclaredEndpoint[] = [];
  const parameters = (ps: SemParameter[]): Parameter[] =>
    ps
      .filter((p) => p.location !== 'none')
      .map((p) => ({ name: p.boundName || p.name, location: p.location as Exclude<ParameterLocationFact, 'none'>, valueKind: p.valueKind, bindingSource: p.bindingAttribute ?? undefined }));
  const authorization = (a: SemAuthorization): Endpoint['authorization'] => ({
    required: a.effective === 'unknown' ? 'unknown' : a.effective === 'required',
    policies: a.policies,
    roles: a.roles,
    allowAnonymous: a.allowAnonymous || undefined,
  });
  const method = (m: string): HttpMethod | null => (HTTP_METHODS.has(m.toUpperCase() as HttpMethod) ? (m.toUpperCase() as HttpMethod) : null);
  for (const controller of semantics.controllers) {
    for (const action of controller.actions) {
      for (const template of action.routeTemplates) {
        for (const verb of action.httpMethods) {
          const m = method(verb);
          if (!m) continue;
          out.push({
            method: m,
            routeTemplate: template,
            handler: { file: action.location.file, className: controller.name, methodName: action.name, line: action.location.line, displayName: `${controller.fullName}.${action.name}` },
            authentication: action.authorization.effective,
            authorization: authorization(action.authorization),
            parameters: parameters(action.parameters),
            sinks: action.sinks,
            handlerId: action.id,
          });
        }
      }
    }
  }
  for (const endpoint of semantics.minimalEndpoints) {
    for (const verb of endpoint.httpMethods) {
      const m = method(verb);
      if (!m) continue;
      out.push({
        method: m,
        routeTemplate: endpoint.routeTemplate,
        handler: { file: endpoint.location.file, methodName: endpoint.handlerName ?? undefined, line: endpoint.location.line, displayName: `${m} ${endpoint.routeTemplate}` },
        authentication: endpoint.authorization.effective,
        authorization: authorization(endpoint.authorization),
        parameters: parameters(endpoint.parameters),
        sinks: endpoint.sinks,
        handlerId: endpoint.id,
      });
    }
  }
  return out;
}
