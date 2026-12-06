/**
 * Following untrusted data to a dangerous call, inside one function (Phase 1, WP-1.2).
 *
 * The question a rule asks is always the same: can something an attacker controls (a **source**)
 * reach an operation that acts on it (a **sink**) without passing through something that makes it
 * safe (a **sanitiser**)?
 *
 *     uid = request.args.get("id")                     source: uid is now attacker controlled
 *     safe = int(uid)                                  sanitiser: safe can only be a number
 *     cur.execute("... WHERE id = " + uid)             sink reached by tainted data: a finding
 *     cur.execute("... WHERE id = ?", (uid,))          the value is bound, not built: not a finding
 *
 * This follows data inside one function, which is where most injection bugs live and where a rule
 * can stay precise. Following data between functions (JS/TS/Python Phase 2 MVP via ProjectIndex)
 * seeds callee parameters when a call passes untrusted data, and (return-taint MVP) marks the
 * assignment when a callee returns a source or a tainted parameter.
 */
import { meaningfulTokens, tokenize, isPython, familyOf, isPhase1Language, type LanguageFamily, type ScanLanguage, type Token } from './tokenize';
import {
  evaluateConstant,
  expressionTokens,
  isBuilt,
  leadingCondition,
  loopBinding,
  mutation,
  EXPRESSION_RECEIVER,
  namedCall,
  parametersOf,
  parseAssignment,
  receiverCall,
  referencedNames,
  splitStatements,
  splitTernary,
  type ConstValue,
  type Parameter,
} from './structure';
import { isPhase1bLanguage } from './lexers';
import { callsIn, type CallTargets, type FunctionRef, type ProjectIndex } from './project';

export interface Statement {
  text: string;
  start: number;
  end: number;
  line: number;
  /** Nesting: a new function body starts a new one, so taint does not leak between handlers. */
  scope: number;
  /**
   * The scopes around this one, innermost first (Phase 1b languages). A statement sees the variables
   * of every block it sits in. Absent for JavaScript and Python, which see their own scope and the
   * top level only.
   */
  enclosing?: readonly number[];
  /** The statement's meaningful tokens, when the splitter already has them. */
  tokens?: readonly Token[];
  /** The scope this statement opens, when it is the header of a function or block. */
  opens?: number;
  /** The innermost function or type around the statement (Phase 1b languages). */
  home?: number;
  /** For a header: what kind of block it opens, and that block's name. */
  opensKind?: 'type' | 'function' | 'block';
  opensName?: string | null;
}

/** Where untrusted data comes from, per language family. The Phase 1b tables arrive with their rules. */
export const SOURCES: Record<LanguageFamily, readonly RegExp[]> = {
  python: [
    /\brequest\.(?:args|form|values|json|data|files|cookies|headers|query_params)\b/,
    /\brequest\.(?:GET|POST|COOKIES|META|body|FILES)\b/,
    /\bflask\.request\.\w+/,
    /\bself\.request\.\w+/,
    /\bsys\.argv\b/,
    /\binput\s*\(/,
  ],
  script: [
    /\breq(?:uest)?\.(?:query|body|params|cookies|headers)\b/,
    /\bctx\.(?:query|request)\b/,
    /\bctx\.(?:params|headers|cookies\.get)\b/,
    /\bwindow\.location\b/,
    /\bdocument\.location\b/,
    /\blocation\.(?:search|hash|href)\b/,
    /\bprocess\.argv\b/,
    /\bnew URLSearchParams\(/,
    // React Router and Next.js: the URL a component was opened with.
    /\buse(?:SearchParams|Params|Location)\s*\(/,
    /\b(?:router|useRouter\s*\(\s*\))\s*\.\s*query\b/,
    // Angular: route and query parameters of the ActivatedRoute, as a snapshot or an observable.
    /\b(?:route|activatedRoute|activeRoute)\s*\.\s*(?:snapshot\s*\.\s*)?(?:paramMap|queryParamMap|params|queryParams|fragment)\b/,
  ],
  // Java and Kotlin: the servlet API, Spring WebFlux, Ktor. Parameters bound by annotation are in
  // PARAMETER_SOURCES below.
  java: [
    /\b\w*[rR]equest\s*\.\s*get(?:Parameter|ParameterValues|ParameterMap|ParameterNames|Header|Headers|HeaderNames|Cookies|QueryString|InputStream|Reader|RequestURI|RequestURL|PathInfo|Part|Parts)\s*\(/,
    /\breq\s*\.\s*get(?:Parameter|ParameterValues|ParameterMap|ParameterNames|Header|Headers|Cookies|QueryString|InputStream|Reader|RequestURI|PathInfo)\s*\(/,
    /\b\w*[rR]equest\s*\.\s*(?:queryParam|queryParams|pathVariable|headers|cookies|bodyToMono|formData)\s*\(/,
    /\bcall\s*\.\s*(?:parameters|request\s*\.\s*(?:queryParameters|headers|cookies)|receiveText|receiveParameters|receive)\b/,
  ],
  // ASP.NET Core and classic ASP.NET. Action parameters bound by the framework are found through
  // isParameterSource.
  csharp: [
    /\bRequest\s*\.\s*(?:Query|QueryString|Form|Headers|Cookies|RouteValues|Params|Body|BodyReader|Path|PathBase|Url|RawUrl|ServerVariables|Files|UserAgent|UrlReferrer)\b/,
    /\bRequest\s*\[/,
    /\bRouteData\s*\.\s*Values\b/,
    // An HttpRequest handed to a minimal API handler, usually named `request` or `req`.
    /\b(?:request|req|httpRequest)\s*\.\s*(?:Query|QueryString|Form|Headers|Cookies|RouteValues)\b/,
  ],
  // net/http, gorilla/mux, chi, Gin, Echo and Fiber. The handler's request is usually `r`, `req` or
  // `c`, so the receiver names are part of the pattern.
  go: [
    /\b(?:r|req|request|httpReq|\w*Req|\w*Request)\s*\.\s*URL\s*\.\s*(?:Query\s*\(|RawQuery\b|Path\b|RawPath\b)/,
    /\b(?:r|req|request|httpReq|\w*Req|\w*Request)\s*\.\s*(?:FormValue|PostFormValue|FormFile|Cookie|Cookies|Referer|UserAgent)\s*\(/,
    /\b(?:r|req|request|httpReq|\w*Req|\w*Request)\s*\.\s*(?:Form|PostForm|MultipartForm|Body|Header|RequestURI|Host)\b/,
    /\bmux\s*\.\s*Vars\s*\(/,
    /\bchi\s*\.\s*URLParam\s*\(/,
    /\b(?:c|ctx)\s*\.\s*(?:Query|DefaultQuery|Param|Params|PostForm|DefaultPostForm|GetHeader|Cookie|QueryArray|PostFormArray|QueryMap|FormFile|GetRawData|QueryParam|QueryParams|FormValue|FormParams|Body|BodyParser|ShouldBind\w*|Bind\w*)\s*\(/,
  ],
  // Plain PHP, Laravel, Symfony and CodeIgniter.
  php: [
    /\$_(?:GET|POST|REQUEST|COOKIE|FILES|SESSION)\b/,
    /\$_SERVER\s*\[\s*['"](?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PATH_INFO|ORIG_PATH_INFO|PHP_SELF)['"]/,
    /php:\/\/input/,
    /\bgetallheaders\s*\(/,
    /\$request\s*->\s*(?:input|get|query|post|all|cookie|header|route|json|only|except|string|file|getContent)\s*\(/,
    /\$request\s*->\s*(?:query|request|cookies|headers|attributes|files)\s*->\s*(?:get|all)\s*\(/,
    /(?<![\w$>])request\s*\(\s*['"]/,
    /(?<![\w$>])request\s*\(\s*\)\s*->\s*(?:input|get|query|post|all|cookie|header)\s*\(/,
    /\b(?:Input|Request)\s*::\s*(?:get|all|input|query)\s*\(/,
    /\$this\s*->\s*input\s*->\s*(?:get|post|cookie|get_post|post_get|server|request_headers)\s*\(/,
  ],
  // Rails, Sinatra and Rack: `params` is the request in both frameworks.
  ruby: [
    /(?<![\w@$.])params\b/,
    /\brequest\s*\.\s*(?:params|query_string|body|headers|cookies|env|url|fullpath|path|referer|referrer|user_agent|raw_post|query_parameters|request_parameters|path_parameters|GET|POST)\b/,
    /(?<![\w@$.])cookies\s*\[/,
  ],
};

/** Calls that make a value safe whatever it held before. */
export const SANITISERS: Record<LanguageFamily, readonly RegExp[]> = {
  python: [
    /\bint\s*\(/,
    /\bfloat\s*\(/,
    /\bbool\s*\(/,
    /\buuid\.UUID\s*\(/,
    /\bshlex\.quote\s*\(/,
    /\bos\.path\.basename\s*\(/,
    /\bsecure_filename\s*\(/,
    /\bhtml\.escape\s*\(/,
    /\bmarkupsafe\.escape\s*\(/,
    /\bescape\s*\(/,
  ],
  script: [
    /\bNumber\s*\(/,
    /\bparseInt\s*\(/,
    /\bparseFloat\s*\(/,
    /\bBoolean\s*\(/,
    /\bencodeURIComponent\s*\(/,
    /\bpath\.basename\s*\(/,
    /\bvalidator\.\w+\s*\(/,
    /\bDOMPurify\.sanitize\s*\(/,
    /\bescapeHtml\s*\(/,
    /\bmysql\.escape\s*\(/,
  ],
  // Conversions that leave nothing an attacker can use in any context. Encoders that are only safe
  // for one kind of sink (HTML, SQL, LDAP) belong to the rule for that sink.
  java: [
    /\bInteger\s*\.\s*(?:parseInt|valueOf)\s*\(/,
    /\bLong\s*\.\s*(?:parseLong|valueOf)\s*\(/,
    /\b(?:Double|Float|Short|Byte)\s*\.\s*parse\w+\s*\(/,
    /\bBoolean\s*\.\s*parseBoolean\s*\(/,
    /\bUUID\s*\.\s*fromString\s*\(/,
    /\.to(?:Int|Long|Double|Float|Boolean)(?:OrNull)?\s*\(\s*\)/,
  ],
  csharp: [
    /\b(?:int|long|short|byte|uint|ulong|decimal|double|float|bool|Int32|Int64|Int16|Decimal|Double|Boolean|Guid|DateTime|DateTimeOffset)\s*\.\s*(?:Parse|ParseExact)\s*\(/,
    /\bConvert\s*\.\s*To(?:Int16|Int32|Int64|UInt32|UInt64|Decimal|Double|Single|Boolean|DateTime|Byte)\s*\(/,
  ],
  go: [/\bstrconv\s*\.\s*(?:Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)\s*\(/, /\buuid\s*\.\s*(?:Parse|MustParse)\s*\(/],
  php: [
    /\b(?:intval|floatval|boolval)\s*\(/,
    /\bis_numeric\s*\(/,
    /\(\s*(?:int|integer|float|double|bool|boolean)\s*\)/,
    /\bfilter_var\s*\([^)]*FILTER_VALIDATE_(?:INT|FLOAT|BOOLEAN|BOOL)\b/,
  ],
  ruby: [/\.to_(?:i|f|r|c)\b/, /(?<![\w.])(?:Integer|Float|Rational)\s*\(/],
};

export function sourceSet(language: ScanLanguage): readonly RegExp[] {
  return SOURCES[familyOf(language)];
}

export function sanitiserSet(language: ScanLanguage): readonly RegExp[] {
  return SANITISERS[familyOf(language)];
}

/**
 * Parameters a framework fills from the request, recognised by their annotation: Spring and JAX-RS
 * in Java and Kotlin, ASP.NET model binding attributes in C#.
 */
export const PARAMETER_SOURCES: Record<LanguageFamily, readonly RegExp[]> = {
  script: [],
  python: [],
  java: [
    /@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|MatrixVariable|RequestPart|ModelAttribute|QueryParam|PathParam|FormParam|HeaderParam|CookieParam|BeanParam)\b/,
  ],
  csharp: [/\[\s*(?:FromQuery|FromBody|FromRoute|FromForm|FromHeader)\b/],
  go: [],
  php: [],
  ruby: [],
};

/**
 * PHP (and similar) shell builtins whose return is not the argument. Argument taint must not flow
 * into the assigned result; the call itself remains a CMDI sink when the argument is tainted.
 */
const OPAQUE_SHELL_RETURNS = new Set([
  'shell_exec',
  'system',
  'exec',
  'passthru',
  'popen',
  'proc_open',
  'pcntl_exec',
]);

/** Types that cannot carry an injection, whatever the caller sends. */
const SAFE_PARAMETER_TYPE =
  /^(?:int|long|short|byte|bool|boolean|double|float|decimal|char|uint|ulong|ushort|sbyte|Int|Long|Short|Byte|Boolean|Double|Float|Integer|Guid|UUID|DateTime|DateTimeOffset|LocalDate|LocalDateTime|Instant|CancellationToken)\??$/;

/** Framework objects handed to a handler. The request itself is read through the source patterns. */
const FRAMEWORK_PARAMETER_TYPE =
  /\b(?:HttpServletRequest|HttpServletResponse|ServletRequest|ServletResponse|HttpSession|Model|ModelMap|BindingResult|Errors|Principal|Authentication|Locale|WebRequest|RedirectAttributes|Pageable|Sort|HttpContext|HttpRequest|HttpResponse|ILogger|IFormFile|Request|Response|ApplicationCall)\b|\[\s*FromServices\b/;

/** ASP.NET Core types a minimal API handler receives from the service container, not from the request. */
const SERVICE_PARAMETER_TYPE =
  /^(?:I[A-Z]\w*|ClaimsPrincipal|\w*(?:Context|Connection|Service|Repository|Client|Factory|Options|Logger|Provider|Manager|Store|Cache|Mediator|Sender|Configuration|Environment))(?:<.*>)?\??$/;

/** The declared type of a parameter, without annotations or the name: `List<String>`, `int?`. */
function parameterType(parameter: Parameter, family: LanguageFamily): string {
  const withoutAnnotations = parameter.text
    .replace(/@\s*\w+(?:\s*\.\s*\w+)*(?:\s*\([^)]*\))?/g, ' ')
    .replace(/\[[^\]]*\]/g, ' ')
    .trim();
  if (family === 'java' && withoutAnnotations.includes(':')) {
    return withoutAnnotations.split(':')[1].split('=')[0].replace(/\s+/g, ''); // Kotlin: name: Type
  }
  const beforeDefault = withoutAnnotations.split('=')[0];
  const words = beforeDefault.replace(/\s+/g, ' ').trim().split(' ');
  words.pop(); // the name
  return words.filter((w) => !['final', 'ref', 'out', 'in', 'params', 'readonly'].includes(w)).join('').trim();
}

/**
 * Does the framework fill this parameter from the request? By annotation anywhere, and by the
 * conventions of the frameworks that bind every argument of a handler: a Spring mapping method, an
 * ASP.NET controller action, a Laravel controller method or route closure.
 */
export function isParameterSource(parameter: Parameter, header: string, typeHeader: string, family: LanguageFamily): boolean {
  // A number or a date cannot carry an injection, however the framework filled it.
  if (FRAMEWORK_PARAMETER_TYPE.test(parameter.text)) return false;
  const type = parameterType(parameter, family);
  if (SAFE_PARAMETER_TYPE.test(type)) return false;
  if (PARAMETER_SOURCES[family].some((re) => re.test(parameter.text))) return true;

  switch (family) {
    case 'java':
      return /@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b/.test(header);
    case 'csharp':
      // Minimal APIs: `app.MapGet("/users/{id}", (string id, AppDb db) => ...)`. Simple types bind from
      // the route and the query, complex ones from the body; services from the container are not input.
      if (/\.\s*Map(?:Get|Post|Put|Delete|Patch|Methods|Fallback)\s*\(/.test(header)) return !SERVICE_PARAMETER_TYPE.test(type);
      return (
        /\bpublic\b/.test(header) &&
        /\bclass\s+\w*Controller\b|:\s*(?:Controller|ControllerBase)\b|\[\s*ApiController\b/.test(typeHeader)
      );
    case 'php': {
      // Typed with a class (Request, a model) is an object the framework built, not raw input.
      const classTyped = /^\??[A-Z\\]/.test(type) && !/^\??(?:string|mixed)$/i.test(type);
      if (classTyped) return false;
      if (/\bRoute::(?:get|post|put|patch|delete|any|match)\s*\(/.test(header)) return true;
      return /\bpublic\s+function\b/.test(header) && /\bextends\s+\w*Controller\b/.test(typeHeader);
    }
    default:
      return false;
  }
}

/** The scopes a statement can see, innermost first. */
export function scopeChain(statement: Statement): number[] {
  if (statement.enclosing) return [statement.scope, ...statement.enclosing];
  return statement.scope === 0 ? [0] : [statement.scope, 0];
}

/**
 * Split a file into statements, keeping bracketed expressions together so a call wrapped over five
 * lines is one statement. `scope` increases inside a function body, so taint stays local.
 */
export function statementsOf(source: string, language: ScanLanguage): Statement[] {
  if (isPhase1bLanguage(language)) return splitStatements(source, language).statements;
  const tokens = tokenize(source, language);
  const python = isPython(language);
  const statements: Statement[] = [];

  let depth = 0;
  let scope = 0;
  const scopeStack: number[] = [];
  // Per open brace: a block (with the bracket depth outside it, restored when it closes) or a
  // literal (an object, a destructuring pattern, a JSX expression), which stays in its statement.
  const braces: Array<{ kind: 'block'; depth: number } | { kind: 'literal' }> = [];
  let buffer: Token[] = [];
  // The buffer without whitespace, kept as it grows: a minified library has statements of thousands
  // of tokens, and reading the whole buffer again at every brace would be quadratic.
  let meaningfulSoFar: Token[] = [];
  let line = 1;
  let lineOfBuffer = 1;

  const flush = () => {
    const meaningful = meaningfulSoFar;
    meaningfulSoFar = [];
    if (meaningful.length) {
      const start = meaningful[0].start;
      const end = meaningful[meaningful.length - 1].end;
      // JavaScript and TypeScript: the blocks around this one, nearest first, so a variable read in
      // the function body is still known inside its `try` or `if`.
      const enclosing = python ? undefined : [...scopeStack].reverse();
      statements.push({ text: source.slice(start, end), start, end, line: lineOfBuffer, scope, ...(enclosing ? { enclosing } : {}) });
    }
    buffer = [];
  };

  // Every token can carry newlines, a docstring most of all, so the count is taken from all of
  // them: a statement that thinks it is on the wrong line puts its finding on the wrong line.
  const newlinesIn = (value: string): number => {
    let count = 0;
    for (let i = 0; i < value.length; i++) if (value[i] === '\n') count += 1;
    return count;
  };

  for (const token of tokens) {
    if (!buffer.length) lineOfBuffer = line;
    if (token.type === 'whitespace' || token.type === 'comment') {
      const breaks = newlinesIn(token.value);
      if (breaks && depth === 0) {
        flush();
        line += breaks;
        continue;
      }
      line += breaks;
      if (token.type === 'comment') continue;
      buffer.push(token);
      continue;
    }
    const breaksInToken = newlinesIn(token.value);
    meaningfulSoFar.push(token);

    if (token.type === 'punct') {
      if (token.value === '(' || token.value === '[') depth += 1;
      if (token.value === ')' || token.value === ']') depth = Math.max(0, depth - 1);
      if (!python && token.value === '{') {
        buffer.push(token);
        line += breaksInToken;
        if (!opensScriptBlock(meaningfulSoFar)) {
          // `findOne({ _id: id })`, `const opts = {`, `({ query }: Request)`: part of this statement.
          braces.push({ kind: 'literal' });
          depth += 1;
          continue;
        }
        // A function body, `if`, `try`, class: a scope of its own, whose statements split at line
        // breaks even when the function is an argument, as in `router.get('/x', (req, res) => {`.
        const before = statements.length;
        flush();
        braces.push({ kind: 'block', depth });
        depth = 0;
        scopeStack.push(scope);
        scope = statements.length + 1;
        // The header remembers the block it opens, so a rule can read the condition around a sink.
        if (statements.length > before) statements[statements.length - 1].opens = scope;
        continue;
      }
      if (!python && token.value === '}') {
        const open = braces.pop();
        if (open?.kind === 'literal') {
          buffer.push(token);
          depth = Math.max(0, depth - 1);
          line += breaksInToken;
          continue;
        }
        flush();
        scope = scopeStack.pop() ?? 0;
        depth = open?.kind === 'block' ? open.depth : 0;
        line += breaksInToken;
        continue;
      }
      if (!python && token.value === ';' && depth === 0) {
        buffer.push(token);
        flush();
        line += breaksInToken;
        continue;
      }
    }

    buffer.push(token);
    line += breaksInToken;
  }
  flush();

  if (python) return withPythonScopes(source, statements);
  return statements;
}

/**
 * `await users.findOne({...})`, `sessions.get(token)`, `User.findByPk(id)`: a lookup by key on a
 * named object, which returns stored data. Group 1 is the object looked in.
 */
const STORED_LOOKUP = /^\s*(?:await\s+)?((?!req\b|request\b|ctx\b)[\w$]+(?:\s*\??\.\s*[\w$]+)*?)\s*\??\.\s*(?:get|findByPk|findById|findOne|findUnique|findFirst|findAll|findMany|findAndCountAll)\s*\(/;

/** Receivers that are an XPath engine: `xp`, `xpath`, `xPath`, `myXPath`. */
const XPATH_RECEIVER = /^(?:xp|xpath|xPath|\w*XPath)$/i;

/**
 * XPath.evaluate / compile(...).evaluate: the value is from the document being queried, not from
 * the expression that chose which nodes. Same idea as sessions.get(token) — the key selects, the
 * store supplies the data. Returns the document argument, or null when the call is not an XPath query.
 */
function xpathQueriedDocument(expression: string, language: ScanLanguage): string | null {
  if (familyOf(language) !== 'java') return null;
  const call = namedCall(expression, language);
  if (!call || call.method !== 'evaluate' || !call.args.length) return null;

  // xp.compile(expr).evaluate(document[, returnType])
  if (call.qualifier === EXPRESSION_RECEIVER && /\.compile\s*\(/.test(expression)) return call.args[0];

  // compiled.evaluate(document, XPathConstants.…): first argument is the document.
  if (call.args.length >= 2 && /\bXPathConstants\b/.test(call.args[1])) return call.args[0];

  // xp.evaluate(expression, document[, returnType])
  if (call.qualifier && XPATH_RECEIVER.test(call.qualifier) && call.args.length >= 2) return call.args[1];

  return null;
}

/** Request values that are always strings in Express (route parameters, headers), and ones that can be objects. */
const STRING_ONLY_READ = /\b(?:req|request|ctx)\s*\.\s*(?:params|headers)\b/;
const OBJECT_READ = /\b(?:req|request|ctx)\s*\.\s*(?:query|body|cookies)\b/;

/** The lookup when it is the whole value (a property read after it is fine: `.data.email`). */
function storedLookup(rhs: string): RegExpExecArray | null {
  const m = STORED_LOOKUP.exec(rhs);
  if (!m) return null;
  let depth = 0;
  let quote: string | null = null;
  for (let i = m.index + m[0].length - 1; i < rhs.length; i++) {
    const ch = rhs[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(') depth += 1;
    else if (ch === ')' && --depth === 0) {
      return /^(?:\s*\??\.\s*[\w$]+|\s*!)*\s*;?\s*$/.test(rhs.slice(i + 1)) ? m : null;
    }
  }
  return null;
}

/** The two branches of a top-level `cond ? a : b`, as text, or null when the expression is not one. */
function ternaryBranches(expression: string, language: ScanLanguage): [string, string] | null {
  const tokens = expressionTokens(expression, language);
  const ternary = splitTernary(tokens);
  if (!ternary || !ternary.whenTrue.length || !ternary.whenFalse.length) return null;
  const text = (part: readonly Token[]) => expression.slice(part[0].start, part[part.length - 1].end);
  return [text(ternary.whenTrue), text(ternary.whenFalse)];
}

/** Keywords after which a JavaScript `{` opens a block. */
const SCRIPT_BLOCK_KEYWORDS = new Set(['else', 'try', 'finally', 'do', 'catch', 'static']);
/** Declarations whose `{` opens a body even though a name comes right before it. */
const SCRIPT_BODY_DECLARATIONS = /^(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?(?:class|interface|enum|namespace|module)\b/;

/**
 * Does the `{` at the end of this buffer open a block of code, or a literal? A block follows `)`
 * (a function, `if`, `for`, `catch`), `=>`, `else`/`try`/`finally`/`do`, a class or interface
 * header, a `case` label, a function's return type (`): Promise<void> {`), or nothing at all. Any
 * other `{` (after `=`, `(`, `,`, `:`, `return`, `>` in JSX) is an object, pattern or expression.
 */
function opensScriptBlock(meaningful: readonly Token[]): boolean {
  const prev = meaningful[meaningful.length - 2];
  if (!prev) return true; // a bare block
  const first = meaningful[0];
  if (prev.type === 'punct' && prev.value === ')') return true;
  if (prev.type === 'punct' && prev.value === '=>') return true;
  if (prev.type === 'punct' && prev.value === '>' && meaningful[meaningful.length - 3]?.type === 'punct' && meaningful[meaningful.length - 3].value === '=') return true; // `= >` split arrow
  if (prev.type === 'keyword' && SCRIPT_BLOCK_KEYWORDS.has(prev.value)) return true;
  if ((first.type === 'keyword' || first.type === 'identifier') && (first.value === 'case' || first.value === 'default') && prev.type === 'punct' && prev.value === ':') return true;
  // `export class ProfileComponent implements OnInit {`, `interface Props {` (but `type P = {` is a
  // literal). A declaration header is short, so only the start of a long buffer is read.
  const head = meaningful.length <= 40 ? meaningful : meaningful.slice(0, 40);
  if (head.length === meaningful.length && SCRIPT_BODY_DECLARATIONS.test(head.map((t) => t.value).join(' ')) && !head.some((t) => t.type === 'punct' && t.value === '=')) return true;
  // `function f(): string {`, `ngOnInit(): void {`, `get x(): Promise<T> {`: a return type after `)`,
  // which is a few tokens long; a longer look-back is some other expression.
  let depth = 0;
  for (let k = meaningful.length - 2; k >= 0 && k >= meaningful.length - 64; k--) {
    const t = meaningful[k];
    if (t.type !== 'punct') continue;
    if (t.value === '>' || t.value === ']' || t.value === '}') depth += 1;
    else if (t.value === '<' || t.value === '[' || t.value === '{') depth -= 1;
    else if (depth === 0 && (t.value === '=' || t.value === ',' || t.value === '(' || t.value === '?' || t.value === '=>')) return false;
    else if (depth === 0 && t.value === ':') return meaningful[k - 1]?.type === 'punct' && meaningful[k - 1].value === ')';
  }
  return false;
}

/** Python scopes come from indentation: a `def` starts one, and it ends when the indent returns. */
function withPythonScopes(source: string, statements: Statement[]): Statement[] {
  const lineStart = new Map<number, number>();
  let line = 1;
  lineStart.set(1, 0);
  for (let i = 0; i < source.length; i++) {
    if (source[i] === '\n') lineStart.set(++line, i + 1);
  }

  const indentOf = (statement: Statement): number => {
    const start = lineStart.get(statement.line) ?? statement.start;
    let indent = 0;
    for (let i = start; i < source.length && (source[i] === ' ' || source[i] === '\t'); i++) indent += source[i] === '\t' ? 4 : 1;
    return indent;
  };

  const open: Array<{ indent: number; scope: number }> = [];
  let scope = 0;
  let counter = 0;

  return statements.map((statement) => {
    const indent = indentOf(statement);
    while (open.length && indent <= open[open.length - 1].indent) {
      open.pop();
      scope = open.length ? open[open.length - 1].scope : 0;
    }
    // Header keeps the outer scope; `opens` is the body scope (same shape as JS brace blocks).
    const classHeader = /^\s*class\s+([A-Za-z_]\w*)\s*[:(]/.exec(statement.text);
    if (classHeader) {
      counter += 1;
      open.push({ indent, scope: counter });
      const bodyScope = counter;
      const header: Statement = {
        ...statement,
        scope,
        opens: bodyScope,
        opensKind: 'type',
        opensName: classHeader[1],
      };
      scope = bodyScope;
      return header;
    }
    if (/^\s*(?:async\s+)?def\s+\w+/.test(statement.text)) {
      counter += 1;
      open.push({ indent, scope: counter });
      const bodyScope = counter;
      const enclosing = scope > 0 ? [scope] : undefined;
      const header = { ...statement, scope, opens: bodyScope, ...(enclosing ? { enclosing } : {}) };
      scope = bodyScope;
      return header;
    }
    return { ...statement, scope };
  });
}

export interface TaintState {
  /** Variables holding untrusted data, per scope. */
  tainted: Map<number, Set<string>>;
  /** Where each variable became tainted, for the trace. */
  origin: Map<string, { line: number; label: string }>;
  /**
   * Variables forced to a plain string or number. Still untrusted (a string can hold SQL), but no
   * longer able to carry an object, which is what a NoSQL operator needs.
   */
  primitive: Set<string>;
  /**
   * Variables assigned from a sanitiser, per scope: safe to hand to a sink that would otherwise be
   * dangerous. Per scope, because two functions often name their local variables the same way, and
   * one of them sanitising says nothing about the other.
   */
  safe: Map<number, Set<string>>;
  /**
   * Phase 1b languages: variables holding a string built from untrusted data, by joining,
   * formatting or appending. `stmt.execute(sql)` is an injection when `sql` was built that way.
   */
  constructed?: Set<string>;
  /**
   * Phase 1b languages: the text each variable was last computed from, followed back through the
   * variables it came from. A rule looks here for its own encoder: `safe = encodeForHTML(p)` is still
   * untrusted for SQL, and no longer a problem for HTML.
   */
  derivedFrom?: Map<string, string>;
  /** Phase 1b languages: statements (by start offset) that cannot run, such as the dead branch of `if (constant)`. */
  dead?: Set<number>;
  /**
   * Phase 1b languages: what each variable held, in order. Per scope and name, the positions (a
   * statement's start) where it became tainted or clean. A statement sees the last event before it,
   * so `query = "..." + id; run(query); query = "SELECT 1"` still reports the run.
   */
  events?: Map<number, Map<string, Array<{ at: number; tainted: boolean }>>>;
}

/** Coercions that flatten a value to a primitive without making its contents safe. */
export const COERCIONS: Record<LanguageFamily, readonly RegExp[]> = {
  python: [/\bstr\s*\(/, /\brepr\s*\(/],
  // String methods return strings, so their result can no longer carry an object such as a NoSQL
  // operator: `email.replace(/[aeiou]/g, '*')`.
  script: [
    /\bString\s*\(/,
    /\.toString\s*\(/,
    /`[^`]*\$\{/,
    // (Not `slice`: arrays have one too.)
    /\.(?:replace|replaceAll|trim|trimStart|trimEnd|toLowerCase|toUpperCase|substring|substr|padStart|padEnd|normalize)\s*\(/,
  ],
  java: [],
  csharp: [],
  go: [],
  php: [],
  ruby: [],
};

function matchesAny(text: string, patterns: readonly RegExp[]): boolean {
  return patterns.some((re) => re.test(text));
}

/** The name on the left of an assignment, including simple destructuring. */
function assignedNames(statement: string, language: ScanLanguage): string[] {
  const python = isPython(language);
  if (!python) {
    // TypeScript and module declarations: `let criteria: any = ...`, `export const url: string = ...`,
    // `const { a, b }: Body = req.body`. The type is not part of the name.
    const declared = /^\s*(?:export\s+)?(?:const|let|var)\s+([\w$]+|\{[^=]*?\}|\[[^=]*?\])\s*(?::[^=]*?)?\s*=(?![=>])/.exec(statement);
    if (declared) {
      const left = declared[1];
      return /[{[]/.test(left) ? [...left.matchAll(/[\w$]+/g)].map((m) => m[0]) : [left];
    }
  }
  const assignment = python
    ? /^\s*([\w$.,\s()[\]]+?)\s*=(?!=)/.exec(statement)
    : /^\s*(?:const|let|var)?\s*([\w$.,\s{}[\]]+?)\s*=(?!=|>)/.exec(statement);
  if (!assignment) return [];
  const left = assignment[1];
  if (/[{[(]/.test(left)) {
    return [...left.matchAll(/[\w$]+/g)].map((m) => m[0]).filter((name) => !['const', 'let', 'var'].includes(name));
  }
  return left.includes('.') ? [] : left.split(',').map((n) => n.trim()).filter(Boolean);
}

/**
 * Walk the statements of a file and record which variables hold untrusted data.
 * Assignments from a sanitiser clear the taint; assignments from a source or from a tainted value
 * set it.
 */
export interface ExtraSources {
  patterns: readonly RegExp[];
  exclusive?: boolean;
}

function resolveSources(language: ScanLanguage, extra?: ExtraSources): readonly RegExp[] {
  if (!extra) return sourceSet(language);
  return extra.exclusive ? extra.patterns : [...sourceSet(language), ...extra.patterns];
}

export function trackTaint(
  statements: readonly Statement[],
  language: ScanLanguage,
  project?: ProjectContext,
  extraSources?: ExtraSources,
  seed?: { scope: number; names: string[]; built?: boolean; primitive?: boolean },
): TaintState {
  if (!isPhase1Language(language)) return trackTaintInScopes(statements, language, project, extraSources);
  const sources = resolveSources(language, extraSources);
  const sanitisers = sanitiserSet(language);
  const coercions = isPython(language) ? COERCIONS.python : COERCIONS.script;
  // Built earlier into a variable: `sql = "…" + name` then `raw(sql)` / `execute(sql)`.
  const constructed = new Set<string>();
  const state: TaintState = { tainted: new Map(), origin: new Map(), primitive: new Set(), safe: new Map(), constructed };

  const setFor = (scope: number): Set<string> => {
    let set = state.tainted.get(scope);
    if (!set) {
      set = new Set<string>();
      state.tainted.set(scope, set);
    }
    return set;
  };

  // Handler parameters a framework fills from the request: they are tainted in the body below.
  if (!extraSources?.exclusive) {
    statements.forEach((statement, index) => {
      const body = statements[index + 1];
      if (!body || body.scope === statement.scope) return;
      for (const { name, label } of handlerParameters(statements, index, language)) {
        setFor(body.scope).add(name);
        if (!state.origin.has(name)) state.origin.set(name, { line: statement.line, label });
      }
    });
  }

  // Cross-file seed: a caller passed untrusted data as this parameter. MVP treats the value as a
  // scalar so `requiresRawValue` filters (operator injection) stay quiet until object-shape taint
  // lands; string-built sinks such as `$where` still fire.
  if (seed) {
    for (const name of seed.names) {
      setFor(seed.scope).add(name);
      if (seed.built) constructed.add(name);
      if (seed.primitive !== false) state.primitive.add(name);
      if (!state.origin.has(name)) state.origin.set(name, { line: 0, label: `source: parameter ${name}` });
    }
  }

  // JavaScript and TypeScript: where each variable was declared, so `x = req.query.q` inside an `if`
  // updates the `let x` of the function around it.
  const script = !isPython(language);
  const declared = new Map<number, Set<string>>();
  const home = (name: string, statement: Statement): number => {
    if (!script) return statement.scope;
    return scopeChain(statement).find((scope) => declared.get(scope)?.has(name)) ?? statement.scope;
  };

  for (const statement of statements) {
    const names = assignedNames(statement.text, language);
    if (names.length) {
      if (script && /^\s*(?:export\s+)?(?:const|let|var)\b/.test(statement.text)) {
        const here = declared.get(statement.scope) ?? new Set<string>();
        for (const name of names) here.add(name);
        declared.set(statement.scope, here);
      }

      const rhs = statement.text.slice(statement.text.indexOf('=') + 1);
      // JavaScript `cond ? a : b`: the condition only chooses, the branches are the value. A value is
      // sanitised only when every branch that carries untrusted data is. A lookup by key returns what
      // was stored, so only the thing looked in counts: `sessions.get(req.cookies.token)` is the
      // server's record, `params.get('q')` on a tainted `params` is still the request.
      const lookup = script ? storedLookup(rhs) : null;
      const parts = lookup ? [lookup[1]] : (script && ternaryBranches(rhs, language)) || [rhs];
      const carries = (part: string) =>
        matchesAny(part, sources) ||
        (script
          ? scriptReferences(part, language).some((name) => taintedIn(name, statement, state))
          : [...(state.tainted.get(statement.scope) ?? []), ...(state.tainted.get(0) ?? [])].some((name) => new RegExp(`\\b${name}\\b`).test(part)));
      const fromSource = parts.some((part) => matchesAny(part, sources));
      const fromTainted = parts.some(carries);
      const viaVariable = script && parts.some((part) => scriptReferences(part, language).some((name) => taintedIn(name, statement, state)));
      // Phase 2 return-taint: `const x = readQuery()` where readQuery returns req.query.q.
      let fromReturn = false;
      let returnLabel = '';
      if (project && !fromSource && !fromTainted) {
        for (const part of parts) {
          const probe: Statement = { ...statement, text: part.trim() };
          for (const call of callsIn(probe, language)) {
            const reached = project.targets(call.name, call.qualifier, call.args.length).functions.filter((fn) => fn.header !== statement);
            if (!reached.length) continue;
            const argTaint = call.args.map((arg) => {
              if (matchesAny(arg, sources)) return true;
              return script
                ? scriptReferences(arg, language).some((n) => taintedIn(n, statement, state))
                : [...(state.tainted.get(statement.scope) ?? []), ...(state.tainted.get(0) ?? [])].some((n) =>
                    new RegExp(`\\b${n}\\b`).test(arg),
                  );
            });
            for (const fn of reached) {
              const answer = project.returnsTaint(fn, argTaint);
              if (answer?.tainted) {
                fromReturn = true;
                returnLabel = `source: returned by ${fn.name}`;
                break;
              }
            }
            if (fromReturn) break;
          }
          if (fromReturn) break;
        }
      }
      const sanitised =
        parts.length === 1
          ? matchesAny(rhs, sanitisers)
          : parts.some((part) => matchesAny(part, sanitisers)) && parts.every((part) => matchesAny(part, sanitisers) || !carries(part));

      for (const name of names) {
        const target = home(name, statement);
        const scoped = setFor(target);
        if (sanitised) {
          // A clean value replaces what the variable held only where it was declared; inside a branch
          // it may not run, so the variable stays untrusted outside it.
          if (target === statement.scope) {
            scoped.delete(name);
            state.tainted.get(0)?.delete(name);
          }
          const safeHere = state.safe.get(statement.scope) ?? new Set<string>();
          safeHere.add(name);
          state.safe.set(statement.scope, safeHere);
          continue;
        }
        if (fromSource || fromTainted || fromReturn) {
          scoped.add(name);
          if (matchesAny(rhs, coercions)) state.primitive.add(name);
          // `const id = req.params.id`: a route parameter or header is a string, whatever it holds.
          else if (script && fromSource && !viaVariable && STRING_ONLY_READ.test(rhs) && !OBJECT_READ.test(rhs)) state.primitive.add(name);
          const rhsBuilt = parts.some((part) => isConstructed(part, language));
          const viaBuilt = script
            ? parts.some((part) =>
                scriptReferences(part, language).some((via) => constructed.has(via) && taintedIn(via, statement, state)),
              )
            : [...constructed].some((via) => new RegExp(`\\b${via}\\b`).test(rhs));
          if (rhsBuilt || viaBuilt) constructed.add(name);
          if (!state.origin.has(name)) {
            const viaName = script
              ? parts.flatMap((part) => scriptReferences(part, language)).find((n) => taintedIn(n, statement, state))
              : [...(state.tainted.get(statement.scope) ?? []), ...(state.tainted.get(0) ?? [])].find((n) =>
                  new RegExp(`\\b${n}\\b`).test(rhs),
                );
            state.origin.set(name, {
              line: statement.line,
              label: fromSource
                ? `source: ${firstMatch(rhs, sources)}`
                : fromReturn
                  ? returnLabel
                  : `carries untrusted data from ${viaName ?? name}`,
            });
          }
        }
      }
    }

    // Phase 2 MVP: untrusted arguments handed to a function elsewhere (JS/TS/Python).
    if (project) {
      for (const call of callsIn(statement, language)) {
        const functions = project.targets(call.name, call.qualifier, call.args.length).functions.filter((fn) => fn.header !== statement);
        if (!functions.length) continue;
        call.args.forEach((arg, index) => {
          const fromSource = matchesAny(arg, sources);
          const via = script
            ? scriptReferences(arg, language).find((name) => taintedIn(name, statement, state))
            : [...(state.tainted.get(statement.scope) ?? []), ...(state.tainted.get(0) ?? [])].find((name) =>
                new RegExp(`\\b${name}\\b`).test(arg),
              );
          if (!fromSource && !via) return;
          const built = isConstructed(arg, language) || Boolean(via && constructed.has(via));
          const label = fromSource ? `source: ${firstMatch(arg, sources)}` : `carries untrusted data from ${via}`;
          const objectShaped = isWholeObjectSource(arg);
          for (const fn of functions) project.onTaintedCall(fn, index, built, statement, label, objectShaped);
        });
      }
    }
  }

  return state;
}

/** `req.body` / `req.query` / `req.cookies` as a whole value — still able to carry `$ne` operators. */
function isWholeObjectSource(arg: string): boolean {
  return /^\s*(?:req|request|ctx)\s*\.\s*(?:query|body|cookies)\s*;?\s*$/.test(arg);
}

/** Python types and TypeScript types that cannot carry an injection. */
const SAFE_HANDLER_TYPE = /^(?:int|float|bool|UUID|uuid\.UUID|date|datetime|Decimal|number|boolean|bigint)\b/;

/**
 * Parameters of a request handler that the framework fills from the request, in the Phase 1
 * languages: NestJS `@Query('q') q: string`, and the arguments of a Flask or FastAPI route function
 * (`@app.route("/users/<name>")` then `def show(name):`). Numbers, injected dependencies and the
 * request object itself are left out.
 */
function handlerParameters(statements: readonly Statement[], index: number, language: ScanLanguage): Array<{ name: string; label: string }> {
  const text = statements[index].text;
  const found: Array<{ name: string; label: string }> = [];

  if (!isPython(language)) {
    if (!text.trimEnd().endsWith('{')) return found;
    // Express handlers written with the request taken apart: `({ query, body }: Request, res) => {`.
    const destructured = /\(\s*\{([^}]*)\}\s*:\s*(?:express\s*\.\s*)?Request\b/.exec(text);
    for (const part of destructured?.[1].split(',') ?? []) {
      const m = /^\s*(query|params|body|cookies|headers|file|files)\s*(?::\s*([\w$]+))?\s*$/.exec(part);
      if (m) found.push({ name: m[2] ?? m[1], label: `source: request ${m[1]}` });
    }
    for (const m of text.matchAll(/@(Query|Param|Body|Headers|Cookies)\s*\(([^)]*)\)\s*([\w$]+)\s*(?::\s*([\w$.[\]<>]+))?/g)) {
      if (m[4] && SAFE_HANDLER_TYPE.test(m[4])) continue;
      if (/Parse(?:Int|Float|Bool|UUID)Pipe/.test(m[2])) continue;
      found.push({ name: m[3], label: `source: parameter @${m[1]}(${m[2].trim()})` });
    }
    return found;
  }

  const signature = /^\s*(?:async\s+)?def\s+\w+\s*\(([\s\S]*)\)\s*(?:->[\s\S]*)?:\s*$/.exec(text);
  if (!signature) return found;
  // The decorators are the statements just above the def.
  let route: string | null = null;
  for (let k = index - 1; k >= 0 && /^\s*@/.test(statements[k].text); k--) {
    if (/^\s*@\s*[\w.]*\b(?:route|get|post|put|delete|patch|api_route|websocket)\s*\(/.test(statements[k].text)) route = statements[k].text;
  }
  if (!route) return found;
  const converted = new Set([...route.matchAll(/<(?:int|float|uuid):(\w+)>/g)].map((m) => m[1]));

  let depth = 0;
  let current = '';
  const params: string[] = [];
  for (const ch of signature[1]) {
    if ('([{'.includes(ch)) depth += 1;
    else if (')]}'.includes(ch)) depth -= 1;
    if (ch === ',' && depth === 0) {
      params.push(current);
      current = '';
      continue;
    }
    current += ch;
  }
  params.push(current);

  for (const param of params) {
    const m = /^\s*([A-Za-z_]\w*)\s*(?::\s*([^=]+?))?\s*(?:=\s*([\s\S]+))?$/.exec(param);
    if (!m) continue; // *args, **kwargs
    const [, name, type, fallback] = m;
    if (['self', 'cls', 'request', 'req', 'db', 'session'].includes(name) || name.startsWith('_')) continue;
    if (converted.has(name) || (type && SAFE_HANDLER_TYPE.test(type.trim()))) continue;
    if (fallback && /\bDepends\s*\(/.test(fallback)) continue;
    if (type && /\b(?:Request|Session|BackgroundTasks|Response|WebSocket)\b/.test(type)) continue;
    found.push({ name, label: `source: route parameter ${name}` });
  }
  return found;
}

const isPunct = (t: Token | undefined, value: string) => t?.type === 'punct' && t.value === value;
const isKeyword = (t: Token | undefined, value: string) => t?.type === 'keyword' && t.value === value;

/** What a function in this file does with its arguments: which of them can reach what it returns. */
interface MethodSummary {
  params: boolean[];
  /** It returns request data of its own, whatever it is given. */
  returnsSource: boolean;
  /**
   * Per parameter, what the value went through on its way out, when one return carries it:
   * `return HtmlUtils.htmlEscape(param)`. A caller's sink uses it to see an encoder applied in here.
   */
  through?: Array<string | undefined>;
}

/**
 * Run a function body once with the given names tainted and report whether a return of its own
 * carries them, and what that return did to them. With two tainted returns, the second may skip
 * the encoder the first applies, so nothing is claimed about what the value went through.
 */
function returnOf(run: (onReturn: (statement: Statement, tainted: boolean, through: string) => void) => void, scope: number): { tainted: boolean; through?: string } {
  const paths: string[] = [];
  run((statement, carried, through) => {
    if (statement.home === scope && carried) paths.push(through);
  });
  return { tainted: paths.length > 0, ...(paths.length === 1 ? { through: paths[0] } : {}) };
}

/** One element of a list or entry of a map: tainted or not, and how. */
interface Cell {
  tainted: boolean;
  label: string;
  via: string | null;
  built: boolean;
  /** What a function did to the value before returning it, when it came back through one. */
  through?: string;
}

type Container = { kind: 'list'; items: Cell[] } | { kind: 'map'; entries: Map<string, Cell> };

/** A fresh, empty collection: `new ArrayList<>()`, `new HashMap<String, Object>()`, `mutableListOf()`. */
const EMPTY_COLLECTION =
  /^(?:new\s+[\w.]+(?:\s*<[^()]*>)?\s*\(\s*\)|(?:mutableListOf|mutableMapOf|arrayListOf|hashMapOf|ArrayList|HashMap|LinkedHashMap|LinkedList)\s*(?:<[^()]*>)?\s*\(\s*\))$/;

/**
 * The Phase 1b version of trackTaint. Same questions, answered from tokens and with nested scopes:
 * the innermost scope that has an opinion about a name decides, so sanitising a value inside an
 * `if` makes it safe there without pretending it was safe before the `if`.
 *
 * On top of that, three things keep it from reporting code that cannot run or data that cannot
 * arrive: branches whose condition is a constant are pruned, lists and maps are followed element by
 * element, and a call to a function in the same file is judged by what that function returns.
 */
function trackTaintInScopes(statements: readonly Statement[], language: ScanLanguage, project?: ProjectContext, extraSources?: ExtraSources): TaintState {
  return analyseScopes(statements, language, { summaries: methodSummaries(statements, language), project, extraSources });
}

/** What the engine may ask about the rest of the project while it analyses one file. */
export interface ProjectContext {
  path: string;
  /** The functions a call can reach; `complete` when that list is known to be all of them. */
  targets(name: string, qualifier: string | null, arity: number): CallTargets;
  /** Does the function return untrusted data when these arguments are tainted? Undefined when unknown. */
  returnsTaint(fn: FunctionRef, tainted: readonly boolean[]): { tainted: boolean; through?: string } | undefined;
  /**
   * An argument carrying untrusted data is passed to a function: it may reach a sink there.
   * `objectShaped` is true when the argument is a whole request object (`req.body` / `req.query`),
   * so operator-injection rules (requiresRawValue) can still fire in the callee.
   */
  onTaintedCall(fn: FunctionRef, index: number, built: boolean, statement: Statement, label: string, objectShaped?: boolean): void;
}

/**
 * Summaries of functions across the project, computed when a call first needs them and remembered.
 * The rule engine supplies what happens at a tainted call (sast.ts turns it into findings at the sink).
 */
export class ProjectAnalysis {
  private readonly returns = new Map<string, MethodSummary | 'pending'>();
  private readonly fileSummaries = new Map<string, Map<string, MethodSummary[]>>();

  constructor(
    readonly index: ProjectIndex,
    private readonly taintedCall: (
      fn: FunctionRef,
      index: number,
      built: boolean,
      statement: Statement,
      label: string,
      fromPath: string,
      objectShaped?: boolean,
    ) => void,
  ) {}

  /**
   * What one file may ask of the project. A `hypothetical` context is for working out what a function
   * returns: its parameters are tainted only to see where they go, so a call it makes with them is not
   * untrusted data reaching anything, and reports nothing.
   */
  context(path: string, language: ScanLanguage, hypothetical = false): ProjectContext {
    return {
      path,
      targets: (name, qualifier, arity) => this.index.targets(name, qualifier, arity, path, language),
      returnsTaint: (fn, tainted) => {
        const summary = this.returnSummary(fn);
        if (!summary) return undefined;
        if (summary.returnsSource) return { tainted: true };
        const index = tainted.findIndex((t, i) => t && summary.params[i]);
        return index < 0 ? { tainted: false } : { tainted: true, through: summary.through?.[index] };
      },
      onTaintedCall: hypothetical
        ? () => {}
        : (fn, index, built, statement, label, objectShaped) =>
            this.taintedCall(fn, index, built, statement, label, path, objectShaped),
    };
  }

  /** The state of a function's body with one parameter tainted (or none), for its sink summary. */
  analyseFunction(fn: FunctionRef, index: number | null, built: boolean, objectShaped = false): TaintState {
    const seed =
      index === null || !fn.params[index]
        ? undefined
        : {
            scope: fn.scope,
            names: [fn.params[index]],
            built,
            // Whole request objects keep their shape for requiresRawValue; string fields stay scalar.
            ...(isPhase1Language(fn.language) ? { primitive: !objectShaped } : {}),
          };
    // JS/TS keep the Phase 1 engine; seed the parameter and re-run it on the callee body.
    if (isPhase1Language(fn.language)) {
      return trackTaint(fn.body, fn.language, this.context(fn.path, fn.language), undefined, seed);
    }
    return analyseScopes(fn.body, fn.language, {
      summaries: this.summariesOf(fn),
      seed,
      project: this.context(fn.path, fn.language),
    });
  }

  private summariesOf(fn: FunctionRef): Map<string, MethodSummary[]> {
    let summaries = this.fileSummaries.get(fn.path);
    if (!summaries) {
      summaries = methodSummaries(fn.fileStatements, fn.language);
      this.fileSummaries.set(fn.path, summaries);
    }
    return summaries;
  }

  private returnSummary(fn: FunctionRef): MethodSummary | undefined {
    const known = this.returns.get(fn.id);
    if (known === 'pending') return undefined; // a call back into a function still being summarised
    if (known) return known;
    // Phase 2 MVP: JS/TS/Python return-taint — a light scan of `return` lines (Phase 1 engine has no
    // onReturn). Phase 1b languages keep the full analyseScopes summary below.
    if (isPhase1Language(fn.language)) {
      const sources = sourceSet(fn.language);
      const params = fn.params.map(() => false);
      let returnsSource = false;
      for (const statement of fn.body) {
        const returned = /^\s*return\b([\s\S]*)$/.exec(statement.text);
        if (!returned) continue;
        const expr = returned[1].replace(/;\s*$/, '').trim();
        if (!expr || expr === 'undefined' || expr === 'None' || expr === 'null') continue;
        if (matchesAny(expr, sources)) returnsSource = true;
        fn.params.forEach((param, i) => {
          if (param && new RegExp(`(?:^|[^\\w$])${param.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:$|[^\\w$])`).test(expr)) {
            params[i] = true;
          }
        });
      }
      const summary: MethodSummary = { returnsSource, params };
      this.returns.set(fn.id, summary);
      return summary;
    }
    this.returns.set(fn.id, 'pending');
    const returnsWith = (index: number | null) =>
      returnOf(
        (onReturn) =>
          analyseScopes(fn.body, fn.language, {
            summaries: this.summariesOf(fn),
            seed: index === null ? undefined : { scope: fn.scope, names: [fn.params[index]] },
            project: this.context(fn.path, fn.language, true),
            onReturn,
          }),
        fn.scope
      );
    const byParam = fn.params.map((_, i) => returnsWith(i));
    const summary: MethodSummary = { returnsSource: returnsWith(null).tainted, params: byParam.map((r) => r.tainted), through: byParam.map((r) => r.through) };
    this.returns.set(fn.id, summary);
    return summary;
  }
}

/** For every named function in the file: which parameters reach a return, and whether it returns a source. */
function methodSummaries(statements: readonly Statement[], language: ScanLanguage): Map<string, MethodSummary[]> {
  const summaries = new Map<string, MethodSummary[]>();
  for (const header of statements) {
    if (header.opens === undefined || header.opensKind !== 'function' || !header.opensName || header.opensName.startsWith('<')) continue;
    const scope = header.opens;
    const body = statements.filter((s) => s !== header && scopeChain(s).includes(scope));
    // Ruby's last expression is the return value; other languages need an explicit `return`.
    const returns = body.some((s) => s.home === scope && (language === 'ruby' || /^return\b/.test(s.text)));
    if (!returns) continue;
    const params = parametersOf(header.tokens ?? [], language).map((p) => p.name);

    const returnsWith = (seed: string[]) => returnOf((onReturn) => analyseScopes(body, language, { summaries, seed: { scope, names: seed }, onReturn }), scope);
    const byParam = params.map((name) => returnsWith([name]));
    const summary: MethodSummary = { returnsSource: returnsWith([]).tainted, params: byParam.map((r) => r.tainted), through: byParam.map((r) => r.through) };
    const list = summaries.get(header.opensName) ?? [];
    list.push(summary);
    summaries.set(header.opensName, list);
  }
  return summaries;
}

function analyseScopes(
  statements: readonly Statement[],
  language: ScanLanguage,
  options: {
    summaries: Map<string, MethodSummary[]>;
    seed?: { scope: number; names: string[]; built?: boolean };
    /** Each `return`: whether it carries taint, and the text the value went through to get there. */
    onReturn?: (statement: Statement, tainted: boolean, through: string) => void;
    project?: ProjectContext;
    extraSources?: ExtraSources;
  }
): TaintState {
  const sources = resolveSources(language, options.extraSources);
  const sanitisers = sanitiserSet(language);
  const coercions = COERCIONS[familyOf(language)];
  const constructed = new Set<string>();
  const derivedFrom = new Map<string, string>();
  const dead = new Set<number>();
  const events = new Map<number, Map<string, Array<{ at: number; tainted: boolean }>>>();
  const state: TaintState = { tainted: new Map(), origin: new Map(), primitive: new Set(), safe: new Map(), constructed, derivedFrom, dead, events };
  const record = (scope: number, name: string, at: number, tainted: boolean) => {
    let names = events.get(scope);
    if (!names) {
      names = new Map();
      events.set(scope, names);
    }
    const list = names.get(name) ?? [];
    list.push({ at, tainted });
    names.set(name, list);
  };

  const setOf = (map: Map<number, Set<string>>, scope: number): Set<string> => {
    let set = map.get(scope);
    if (!set) {
      set = new Set<string>();
      map.set(scope, set);
    }
    return set;
  };
  // Where each variable lives. A declaration puts it in its own block; a plain reassignment updates
  // it where it was declared, so `param = request.getHeader(..)` inside an `if` taints the method's
  // `param`. A variable never declared (PHP, Ruby) lives in the function around it.
  const declared = new Map<number, Set<string>>();
  const homeOf = (name: string, statement: Statement, declares: boolean): number => {
    if (!declares) {
      for (const scope of scopeChain(statement)) if (declared.get(scope)?.has(name)) return scope;
    }
    const scope = declares ? statement.scope : statement.home ?? statement.scope;
    setOf(declared, scope).add(name);
    return scope;
  };
  // Header text per scope, so a method can ask about the class it sits in.
  const headers = new Map<number, string>();

  const taint = (name: string, scope: number, statement: Statement, cell: Cell, coerced: boolean, from: string) => {
    setOf(state.tainted, scope).add(name);
    state.safe.get(scope)?.delete(name);
    record(scope, name, statement.start, true);
    derivedFrom.set(name, `${from} ${cell.via ? derivedFrom.get(cell.via) ?? '' : ''} ${cell.through ?? ''}`.slice(0, 2000));
    if (cell.built) constructed.add(name);
    if (coerced) state.primitive.add(name);
    if (!state.origin.has(name)) state.origin.set(name, { line: statement.line, label: cell.label });
  };
  const untainted: Cell = { tainted: false, label: '', via: null, built: false };
  const carriesTaint = (text: string, statement: Statement): Cell => {
    if (matchesAny(text, sources)) return { tainted: true, label: `source: ${firstMatch(text, sources)}`, via: null, built: isBuilt(text, language) };
    const via = referencedNames(text, language).find((name) => taintedIn(name, statement, state));
    if (!via) return untainted;
    return { tainted: true, label: `carries untrusted data from ${via}`, via, built: isBuilt(text, language) || constructed.has(via) };
  };

  // Constants and the branches they decide.
  const constants = new Map<string, ConstValue>();
  // A value is only constant if its function assigns it once. `$protect = false` in one case of a
  // switch on a runtime value and `$protect = true` in another is not a constant, whatever came last.
  const assignments = new Map<string, number>();
  for (const statement of statements) {
    const parsed = parseAssignment(statement, language);
    for (const name of parsed?.names ?? []) {
      const key = `${statement.home ?? 0}:${name}`;
      assignments.set(key, (assignments.get(key) ?? 0) + 1);
    }
  }
  const deadScopes = new Set<number>();
  const lastIf = new Map<number, boolean | undefined>();
  const switches = new Map<number, { value: ConstValue; live: boolean; matched: boolean }>();
  // Go gives every case of a switch or select its own block: see the declaration rule below.
  const caseBlocks = new Set<number>();
  // Collections followed element by element, while every operation on them is one we understand.
  const containers = new Map<string, Container>();

  const textOf = (tokens: readonly Token[], text: string) => (tokens.length ? text.slice(tokens[0].start, tokens[tokens.length - 1].end) : '');

  /** What an expression carries: a pruned ternary, an element of a collection, a same-file call, or its names. */
  const valueOf = (expression: string, statement: Statement): { cell: Cell; text: string } => {
    let text = expression.trim();
    const ternary = splitTernary(expressionTokens(text, language));
    if (ternary) {
      const decided = evaluateConstant(ternary.condition, constants);
      if (decided !== undefined) text = textOf(decided ? ternary.whenTrue : ternary.whenFalse, text).trim();
    }
    const read = receiverCall(text, language);
    const container = read ? containers.get(read.name) : undefined;
    if (read && container && read.method === 'get' && read.args.length === 1) {
      const key = evaluateConstant(expressionTokens(read.args[0], language), constants);
      if (container.kind === 'list' && typeof key === 'number' && key >= 0 && key < container.items.length) return { cell: container.items[key], text };
      if (container.kind === 'map' && typeof key === 'string') return { cell: container.entries.get(key) ?? untainted, text };
    }
    // XPath.evaluate: only the document being queried counts, not the expression that selected nodes.
    const queried = xpathQueriedDocument(text, language);
    if (queried !== null) return { cell: carriesTaint(queried, statement), text };
    const call = namedCall(text, language);
    const summary = call ? options.summaries.get(call.method)?.find((s) => s.params.length === call.args.length) : undefined;
    if (call && summary) {
      if (summary.returnsSource) return { cell: { tainted: true, label: `source: returned by ${call.method}`, via: null, built: false }, text };
      for (let i = 0; i < call.args.length; i++) {
        if (!summary.params[i]) continue;
        const arg = carriesTaint(call.args[i], statement);
        if (arg.tainted) return { cell: { ...arg, label: `${arg.label}, through ${call.method}`, through: summary.through?.[i] }, text };
      }
      return { cell: untainted, text };
    }
    // A function in another file (or one this file's summaries could not answer): ask the project.
    const reached = call && !summary && options.project ? options.project.targets(call.method, call.qualifier, call.args.length) : null;
    if (call && reached?.functions.length && options.project) {
      const cells = call.args.map((arg) => carriesTaint(arg, statement));
      // Through a field, any of several functions may run: tainted if one of them returns taint,
      // clean only when every one of them is known and none does.
      const answers = reached.functions.map((fn) => options.project!.returnsTaint(fn, cells.map((c) => c.tainted)));
      if (reached.complete && answers.every((a) => a?.tainted === false)) return { cell: untainted, text };
      const tainting = answers.filter((a) => a?.tainted);
      const returning = reached.functions[answers.findIndex((a) => a?.tainted)];
      if (returning) {
        const first = cells.find((c) => c.tainted);
        // Several functions may run, or the match was made by name alone: then what one of them
        // encodes says nothing about the value.
        const through = reached.complete && tainting.length === 1 ? tainting[0]!.through : undefined;
        const cell: Cell = first
          ? { ...first, label: `${first.label}, through ${returning.name}`, through }
          : { tainted: true, label: `source: returned by ${returning.name}`, via: null, built: false };
        return { cell, text };
      }
    }
    // Ruby: `custom_fields.join(",")` — the receiver is a zero-arity method whose result is still
    // untrusted after a string/collection helper (railsgoat admin → Analytics.hits_by_ip).
    if (language === 'ruby' && call?.qualifier && /^[a-z_]/.test(call.qualifier)) {
      const local = options.summaries.get(call.qualifier)?.find((s) => s.params.length === 0);
      if (local?.returnsSource) {
        return { cell: { tainted: true, label: `source: returned by ${call.qualifier}`, via: null, built: false }, text };
      }
      if (options.project) {
        const recv = options.project.targets(call.qualifier, null, 0);
        const answers = recv.functions.map((fn) => options.project!.returnsTaint(fn, []));
        if (answers.some((a) => a?.tainted)) {
          return { cell: { tainted: true, label: `source: returned by ${call.qualifier}`, via: null, built: false }, text };
        }
      }
    }
    // Shell builtins consume their argument as a command. The return is command output / a status,
    // not the same value — so `$cmd = shell_exec(...$target)` must not keep $target's taint for a
    // later XSS echo of $cmd. Inline `echo shell_exec(...$target)` still sees $target in the sink.
    if (call && !call.qualifier && OPAQUE_SHELL_RETURNS.has(call.method)) {
      return { cell: untainted, text };
    }
    return { cell: carriesTaint(text, statement), text };
  };

  /** Keep a list or map model up to date; false when the operation is one the model cannot follow. */
  const followContainer = (statement: Statement): boolean => {
    const call = receiverCall(statement.text, language);
    if (!call) return false;
    const container = containers.get(call.name);
    if (!container) return false;
    const constant = (arg: string) => evaluateConstant(expressionTokens(arg, language), constants);
    const { method, args } = call;
    if (method === 'add' && args.length === 1 && container.kind === 'list') container.items.push(valueOf(args[0], statement).cell);
    else if ((method === 'put' || method === 'set') && args.length === 2 && container.kind === 'map' && typeof constant(args[0]) === 'string') {
      container.entries.set(constant(args[0]) as string, valueOf(args[1], statement).cell);
    } else if (method === 'set' && args.length === 2 && container.kind === 'list' && typeof constant(args[0]) === 'number') {
      container.items[constant(args[0]) as number] = valueOf(args[1], statement).cell;
    } else if (method === 'remove' && args.length === 1 && container.kind === 'list' && typeof constant(args[0]) === 'number') {
      container.items.splice(constant(args[0]) as number, 1);
    } else if (method === 'remove' && args.length === 1 && container.kind === 'map' && typeof constant(args[0]) === 'string') {
      container.entries.delete(constant(args[0]) as string);
    } else if (method === 'clear' && !args.length) {
      if (container.kind === 'list') container.items = [];
      else container.entries.clear();
    } else if (!['get', 'size', 'isEmpty', 'contains', 'containsKey', 'length', 'Count', 'ContainsKey'].includes(method)) {
      containers.delete(call.name); // an operation the model does not know: fall back to the whole collection
      return false;
    }
    return true;
  };

  if (options.seed) {
    for (const name of options.seed.names) {
      setOf(declared, options.seed.scope).add(name);
      setOf(state.tainted, options.seed.scope).add(name);
      record(options.seed.scope, name, -1, true);
      if (options.seed.built) constructed.add(name);
      state.origin.set(name, { line: 0, label: `source: parameter ${name}` });
    }
  }

  const family = familyOf(language);
  for (const statement of statements) {
    const tokens = statement.tokens ?? expressionTokens(statement.text, language);
    const markDead = () => {
      dead.add(statement.start);
      if (statement.opens !== undefined) deadScopes.add(statement.opens);
    };
    if (scopeChain(statement).some((scope) => deadScopes.has(scope))) {
      markDead();
      continue;
    }

    // Inside a switch on a constant, only the matching case runs.
    const inSwitch = switches.get(statement.scope);
    if (inSwitch) {
      const isLabel = isKeyword(tokens[0], 'case') || isKeyword(tokens[0], 'default');
      if (isLabel) {
        const arrow = tokens.findIndex((t) => isPunct(t, '->') || isPunct(t, '=>'));
        const labelEnd = arrow >= 0 ? arrow : tokens.length - 1;
        const values = isKeyword(tokens[0], 'default') ? null : splitTernaryFree(tokens.slice(1, labelEnd)).map((part) => evaluateConstant(part, constants));
        const matches = values === null ? !inSwitch.matched : values.some((v) => v === inSwitch.value);
        if (arrow >= 0) {
          if (!matches) {
            markDead();
            continue;
          }
          inSwitch.matched = true;
        } else {
          inSwitch.live = inSwitch.live || matches;
          if (matches) inSwitch.matched = true;
          continue;
        }
      } else if (!inSwitch.live) {
        markDead();
        continue;
      } else if (isKeyword(tokens[0], 'break')) {
        inSwitch.live = false;
        continue;
      }
    }

    if (family === 'go' && statement.opens !== undefined && (isKeyword(tokens[0], 'switch') || isKeyword(tokens[0], 'select'))) {
      caseBlocks.add(statement.opens);
    }

    // if (constant) ... else ...: the branch that cannot run is not analysed.
    const condition = leadingCondition(tokens);
    if (condition?.keyword === 'switch') {
      const value = evaluateConstant(condition.condition, constants);
      if (statement.opens !== undefined && value !== undefined) switches.set(statement.opens, { value, live: false, matched: false });
    } else if (condition) {
      const value = evaluateConstant(condition.condition, constants);
      const previous = lastIf.get(statement.scope);
      const branchDead = condition.keyword === 'else if' ? previous === true || value === false || value === 0 : value !== undefined && !value;
      lastIf.set(
        statement.scope,
        condition.keyword === 'else if'
          ? previous === true || (value !== undefined && Boolean(value)) ? true : previous === undefined || value === undefined ? undefined : false
          : value === undefined ? undefined : Boolean(value)
      );
      if (branchDead) {
        markDead();
        continue;
      }
    } else if (isKeyword(tokens[0], 'else')) {
      if (lastIf.get(statement.scope) === true) {
        markDead();
        continue;
      }
    } else {
      lastIf.delete(statement.scope);
    }

    // Untrusted data handed to a function we can see: it may reach a sink there, in this file or another.
    if (options.project && !(statement.opens !== undefined && statement.opensKind === 'function')) {
      for (const call of callsIn(statement)) {
        const functions = options.project.targets(call.name, call.qualifier, call.args.length).functions.filter((fn) => fn.header !== statement);
        if (!functions.length) continue;
        call.args.forEach((arg, index) => {
          const { cell } = valueOf(arg, statement);
          if (cell.tainted) {
            const objectShaped = isWholeObjectSource(arg);
            for (const fn of functions) options.project!.onTaintedCall(fn, index, cell.built, statement, cell.label, objectShaped);
          }
        });
      }
    }

    // A function header: its parameters live in the body, and some of them are the request.
    if (statement.opens !== undefined) {
      headers.set(statement.opens, statement.text);
      const typeHeader = headers.get(statement.scope) ?? '';
      for (const parameter of parametersOf(statement.tokens ?? [], language)) {
        setOf(declared, statement.opens).add(parameter.name);
        if (isParameterSource(parameter, statement.text, typeHeader, family)) {
          taint(parameter.name, statement.opens, statement, { tainted: true, label: `source: parameter ${parameter.text}`, via: null, built: false }, false, parameter.text);
        }
      }
      // for (Cookie c : request.getCookies()): the loop variable holds what the collection held.
      const loop = loopBinding(statement.tokens ?? [], language);
      if (loop) {
        const carried = carriesTaint(loop.iterable, statement);
        for (const name of loop.names) {
          setOf(declared, statement.opens).add(name);
          if (carried.tainted) taint(name, statement.opens, statement, carried, false, loop.iterable);
        }
      }
      // `if (is_numeric($octet[0]) && …)`: inside the block those names are numbers, so a rebuild
      // from them (DVWA exec/impossible) is safe for injection sinks. Record an event so
      // event-ordered taintedIn sees the clear before outer explode taint.
      if (condition && (condition.keyword === 'if' || condition.keyword === 'else if') && family === 'php') {
        for (const match of statement.text.matchAll(/\bis_numeric\s*\(\s*(\$\w+)/g)) {
          setOf(state.safe, statement.opens).add(match[1]);
          state.tainted.get(statement.opens)?.delete(match[1]);
          record(statement.opens, match[1], statement.start, false);
        }
      }
    }

    // Go fills a struct through a pointer: json.NewDecoder(r.Body).Decode(&req), c.ShouldBindJSON(&req).
    if (family === 'go' && matchesAny(statement.text, sources)) {
      const cell: Cell = { tainted: true, label: `source: ${firstMatch(statement.text, sources)}`, via: null, built: false };
      for (const [, name] of statement.text.matchAll(/(?<![&\w)\]])&\s*([A-Za-z_]\w*)/g)) {
        taint(name, homeOf(name, statement, false), statement, cell, false, statement.text);
      }
    }

    if (options.onReturn && isKeyword(tokens[0], 'return') && tokens.length > 1) {
      const expression = statement.text.slice(tokens[1].start - (statement.tokens ? statement.start : 0)).replace(/;\s*$/, '');
      const { cell } = valueOf(expression, statement);
      options.onReturn(statement, cell.tainted, `${expression} ${cell.via ? derivedFrom.get(cell.via) ?? '' : ''} ${cell.through ?? ''}`.slice(0, 2000));
      continue;
    }

    const assignment = parseAssignment(statement, language);
    if (assignment && assignment.names.length) {
      const { names, declares } = assignment;
      const { cell, text: rhs } = valueOf(assignment.rhs, statement);
      const constant = names.length === 1 ? evaluateConstant(expressionTokens(rhs, language), constants) : undefined;
      for (const name of names) {
        if (constant !== undefined && assignments.get(`${statement.home ?? 0}:${name}`) === 1) constants.set(name, constant);
        else constants.delete(name);
        if (EMPTY_COLLECTION.test(rhs)) {
          const kind = /Map|map|Dictionary|Hash/.test(rhs) ? 'map' : 'list';
          containers.set(name, kind === 'map' ? { kind, entries: new Map() } : { kind, items: [] });
        } else {
          containers.delete(name);
        }
      }
      if (matchesAny(rhs, sanitisers)) {
        for (const name of names) {
          const scope = homeOf(name, statement, declares);
          state.tainted.get(scope)?.delete(name);
          setOf(state.safe, scope).add(name);
          record(scope, name, statement.start, false);
        }
        continue;
      }
      // `Long total = jdbc.queryForObject(sql, Long.class)`: a number, a date or a UUID cannot carry
      // markup, a query or a path, whatever it was computed from.
      const scalar = assignment.type !== undefined && SAFE_PARAMETER_TYPE.test(assignment.type);
      for (const name of names) {
        const scope = homeOf(name, statement, declares);
        if (!cell.tainted || scalar) {
          // A clean value assigned unconditionally, at the variable's own level, replaces what it held.
          // Inside a branch it may not run, so the old value is kept outside — but within this
          // block a rebuild from validated parts (DVWA exec/impossible) must look clean.
          if (!declares && scope === statement.scope && !condition && !isKeyword(tokens[0], 'else')) {
            state.tainted.get(scope)?.delete(name);
            record(scope, name, statement.start, false);
          } else if (declares && caseBlocks.has(statement.scope)) {
            // Go: `query := "SELECT ?"` in one case is a new variable, whatever `query` held in the
            // case above it. From here to the end of this case it is clean.
            record(scope, name, statement.start, false);
          } else if (!condition && !isKeyword(tokens[0], 'else')) {
            // Branch-local clear only when the RHS is rebuilt from names this block marked safe
            // (is_numeric-validated octets → `$ip = $octet[0].'.'.…`). Do not fire for
            // `new DOMDocument()` / `$obj->prop = true` — those would leave a clean event on the
            // block scope and hide a later loadXML→textContent taint on the same object.
            const refs = referencedNames(rhs, language).filter((n) => n !== name);
            const safeHere = state.safe.get(statement.scope);
            if (
              safeHere &&
              refs.some((n) => safeHere.has(n)) &&
              refs.every((n) => safeHere.has(n) || !taintedIn(n, statement, state))
            ) {
              setOf(state.safe, statement.scope).add(name);
              record(statement.scope, name, statement.start, false);
            }
          }
          continue;
        }
        taint(name, scope, statement, cell, matchesAny(rhs, coercions), rhs);
      }
      continue;
    }

    // list.add(x), map.put("k", v): follow the element when the collection is being modelled.
    const followed = followContainer(statement);

    // sb.append(param), cmd.add(param), sql << param: the variable as a whole now holds the value.
    const mutated = mutation(statement, language);
    if (!mutated) continue;
    const carried = followed ? valueOf(mutated.value, statement).cell : carriesTaint(mutated.value, statement);
    if (!carried.tainted) continue;
    taint(mutated.name, homeOf(mutated.name, statement, false), statement, { ...carried, built: mutated.builds || carried.built }, false, mutated.value);
  }

  // Ruby: the last expression of a method is its return value when there is no explicit `return`.
  if (options.onReturn && language === 'ruby') {
    const explicit = statements.some((s) => {
      const head = (s.tokens ?? expressionTokens(s.text, language))[0];
      return isKeyword(head, 'return');
    });
    if (!explicit) {
      const last = [...statements].reverse().find((s) => {
        if (s.opens !== undefined) return false;
        const head = (s.tokens ?? expressionTokens(s.text, language))[0];
        if (!head) return false;
        if (head.type === 'keyword' && ['else', 'elsif', 'when', 'rescue', 'ensure', 'end'].includes(head.value)) return false;
        return true;
      });
      if (last) {
        const { cell } = valueOf(last.text, last);
        options.onReturn(last, cell.tainted, `${last.text} ${cell.via ? derivedFrom.get(cell.via) ?? '' : ''} ${cell.through ?? ''}`.slice(0, 2000));
      }
    }
  }
  return state;
}

/** Case labels separated by commas (`case 'A', 'B':`), each evaluated on its own. */
function splitTernaryFree(tokens: readonly Token[]): Token[][] {
  const parts: Token[][] = [[]];
  for (const t of tokens) {
    if (t.type === 'punct' && t.value === ',') parts.push([]);
    else parts[parts.length - 1].push(t);
  }
  return parts.filter((p) => p.length);
}

/** Phase 1b: is `name` tainted where this statement runs? The innermost scope that knows the name decides. */
function taintedIn(name: string, statement: Statement, state: TaintState): boolean {
  if (state.events) {
    // In statement order: the last thing assigned to the name before this statement decides.
    for (const scope of scopeChain(statement)) {
      const list = state.events.get(scope)?.get(name);
      if (!list) continue;
      let last: boolean | undefined;
      for (const event of list) {
        if (event.at >= statement.start) break;
        last = event.tainted;
      }
      if (last !== undefined) return last;
    }
    return false;
  }
  for (const scope of scopeChain(statement)) {
    if (state.safe.get(scope)?.has(name)) return false;
    if (state.tainted.get(scope)?.has(name)) return true;
  }
  return false;
}

function firstMatch(text: string, patterns: readonly RegExp[]): string {
  for (const re of patterns) {
    const m = re.exec(text);
    if (m) return m[0];
  }
  return 'untrusted input';
}

/** Is this expression carrying untrusted data, directly or through a variable? */
export function isTainted(expression: string, statement: Statement, state: TaintState, language: ScanLanguage, extraSources?: ExtraSources): { tainted: boolean; via: string | null } {
  const sources = resolveSources(language, extraSources);
  if (matchesAny(expression, sources)) return { tainted: true, via: firstMatch(expression, sources) };
  if (!isPhase1Language(language)) {
    const via = referencedNames(expression, language).find((name) => taintedIn(name, statement, state));
    return { tainted: Boolean(via), via: via ?? null };
  }

  // JavaScript and TypeScript look through the blocks around the statement (a sanitised copy in a
  // nearer block wins), and count a name only where it is used as a variable; Python keeps its
  // function scope and the module, and its word match.
  if (statement.enclosing) {
    const via = scriptReferences(expression, language).find((name) => taintedIn(name, statement, state));
    return { tainted: Boolean(via), via: via ?? null };
  }
  const names = new Set(visibleScopes(statement).flatMap((scope) => [...(state.tainted.get(scope) ?? [])]));
  for (const name of names) {
    if (new RegExp(`\\b${name}\\b`).test(expression)) return { tainted: true, via: name };
  }
  return { tainted: false, via: null };
}

/**
 * The variables a JavaScript expression reads: identifiers, and the code inside `${...}`, but not a
 * property after `.` (`user.email`), not an object key (`{ email: other }`), and not string text.
 */
export function scriptReferences(expression: string, language: ScanLanguage): string[] {
  // Every rule reads the same few expressions of a statement, so the answer is kept for a while.
  const key = `${language}\u0000${expression}`;
  const known = referenceCache.get(key);
  if (known) return known;
  const names = readScriptReferences(expression, language);
  if (referenceCache.size > 20_000) referenceCache.clear();
  referenceCache.set(key, names);
  return names;
}

const referenceCache = new Map<string, string[]>();

function readScriptReferences(expression: string, language: ScanLanguage): string[] {
  const tokens = meaningfulTokens(tokenize(expression, language, { fragment: true }));
  const names: string[] = [];
  tokens.forEach((token, k) => {
    if (token.type === 'string' && token.value.startsWith('`')) {
      for (const [, code] of token.value.matchAll(/\$\{([^}]*)\}/g)) names.push(...scriptReferences(code, language));
      return;
    }
    if (token.type !== 'identifier') return;
    const prev = tokens[k - 1];
    const next = tokens[k + 1];
    // Property access `obj.prop` — skip. Spread `...args` is three `.` puncts, not a member.
    if (prev?.type === 'punct' && prev.value === '.') {
      const prev2 = tokens[k - 2];
      const prev3 = tokens[k - 3];
      const spread =
        prev2?.type === 'punct' &&
        prev2.value === '.' &&
        prev3?.type === 'punct' &&
        prev3.value === '.';
      if (!spread) return;
    }
    if (next?.type === 'punct' && next.value === ':' && prev?.type === 'punct' && (prev.value === '{' || prev.value === ',')) return;
    names.push(token.value);
  });
  return names;
}

/** The scopes whose variables a statement can see. */
function visibleScopes(statement: Statement): number[] {
  return statement.enclosing ? scopeChain(statement) : [statement.scope, 0];
}

/**
 * isTainted for rules that ask for strict names (see ScanRule.strictNames), in JavaScript and
 * Python: a variable counts when it appears as code or inside `${...}` / f-string `{...}`, not when
 * its name merely appears in string text.
 */
export function isTaintedStrict(expression: string, statement: Statement, state: TaintState, language: ScanLanguage, extraSources?: ExtraSources): { tainted: boolean; via: string | null } {
  if (!isPhase1Language(language)) return isTainted(expression, statement, state, language, extraSources);
  const sources = resolveSources(language, extraSources);
  if (matchesAny(expression, sources)) return { tainted: true, via: firstMatch(expression, sources) };

  const names = new Set<string>();
  for (const token of meaningfulTokens(tokenize(expression, language))) {
    if (token.type === 'identifier') names.add(token.value);
    if (token.type !== 'string') continue;
    const embedded = isPython(language)
      ? /^[a-z]*f[a-z]*["']/i.test(token.value)
        ? [...token.value.matchAll(/(?<!\{)\{([^{}]+)\}(?!\})/g)].map((m) => m[1])
        : []
      : token.value.startsWith('`')
        ? [...token.value.matchAll(/\$\{([^}]*)\}/g)].map((m) => m[1])
        : [];
    for (const code of embedded) for (const name of identifiersIn(code, language)) names.add(name);
  }
  const known = new Set(visibleScopes(statement).flatMap((scope) => [...(state.tainted.get(scope) ?? [])]));
  const via = [...names].find((name) => known.has(name) && (!statement.enclosing || taintedIn(name, statement, state)));
  return { tainted: Boolean(via), via: via ?? null };
}

/** Was this name sanitised in the scope the statement belongs to? */
export function isSafeName(name: string, statement: Statement, state: TaintState): boolean {
  if (statement.enclosing) {
    for (const scope of scopeChain(statement)) {
      if (state.safe.get(scope)?.has(name)) return true;
      if (state.tainted.get(scope)?.has(name)) return false;
    }
    return false;
  }
  return Boolean(state.safe.get(statement.scope)?.has(name) || state.safe.get(0)?.has(name));
}

/** Every identifier in an expression, ignoring strings, numbers and punctuation. */
export function identifiersIn(expression: string, language: ScanLanguage): string[] {
  return meaningfulTokens(tokenize(expression, language, { fragment: true }))
    .filter((t) => t.type === 'identifier')
    .map((t) => t.value);
}

/** Is the untrusted part of this expression wrapped in something that makes it safe? */
export function isSanitised(expression: string, language: ScanLanguage, extra: readonly RegExp[] = []): boolean {
  return matchesAny(expression, [...sanitiserSet(language), ...extra]);
}

/**
 * Is the value built rather than passed? Concatenation, formatting and interpolation all mean the
 * value becomes part of the statement instead of being handed over as data.
 */
export function isConstructed(expression: string, language: ScanLanguage): boolean {
  if (!isPhase1Language(language)) return isBuilt(expression, language);
  if (isPython(language)) {
    return /\+/.test(expression) || /%\s*[\w(]/.test(expression) || /\.format\s*\(/.test(expression) || /^[a-z]*f["']/i.test(expression.trim()) || /\bf["']/.test(expression);
  }
  return /\+/.test(expression) || /\$\{/.test(expression) || /\.concat\s*\(/.test(expression) || /`[^`]*\$\{/.test(expression);
}

/** Split a call's arguments, respecting brackets and strings. */
export function splitArguments(callText: string): string[] {
  const open = callText.indexOf('(');
  if (open < 0) return [];
  let depth = 0;
  let current = '';
  const args: string[] = [];
  let quote: string | null = null;

  for (let i = open; i < callText.length; i++) {
    const ch = callText[i];
    if (quote) {
      current += ch;
      if (ch === quote && callText[i - 1] !== '\\') quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth += 1;
      if (depth === 1 && ch === '(') continue;
      current += ch;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') {
      depth -= 1;
      if (depth === 0) {
        args.push(current.trim());
        return args;
      }
      current += ch;
      continue;
    }
    if (ch === ',' && depth === 1) {
      args.push(current.trim());
      current = '';
      continue;
    }
    current += ch;
  }

  if (current.trim()) args.push(current.trim());
  return args;
}

/** The text of the call that starts at `index`, up to its closing bracket. */
export function callTextAt(source: string, index: number): string {
  const open = source.indexOf('(', index);
  if (open < 0) return source.slice(index);
  let depth = 0;
  let quote: string | null = null;
  for (let i = open; i < source.length; i++) {
    const ch = source[i];
    if (quote) {
      if (ch === quote && source[i - 1] !== '\\') quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) return source.slice(index, i + 1);
    }
  }
  return source.slice(index);
}

export { meaningfulTokens, tokenize };
