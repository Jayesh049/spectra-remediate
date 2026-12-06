/**
 * C# rules (Phase 1b, step 3): ASP.NET Core and classic ASP.NET, ADO.NET, Entity Framework, Dapper.
 *
 * Fixtures live under test/fixtures/rules/csharp. Razor views (.cshtml) are not read yet and are
 * reported as not analysed; what a controller hands them is covered through the controller.
 */
import type { ScanRule } from './types';

const INJECTION = 'A05:2025 - Injection';
const ACCESS = 'A01:2025 - Broken Access Control';
const INTEGRITY = 'A08:2025 - Software and Data Integrity Failures';
// OWASP Top 10:2025 folded SSRF into Broken Access Control (relabelled 29 Sep 2026).
const SSRF = 'A01:2025 - Broken Access Control';
const MISCONFIG = 'A02:2025 - Security Misconfiguration';
const DESIGN = 'A06:2025 - Insecure Design';

/** `new SqlCommand(`, with or without a namespace in front. */
const construct = (names: string) => new RegExp(`\\bnew\\s+(?:[\\w]+\\.)*(?:${names})\\s*\\(`);

/** A URL whose scheme and host are fixed, with input only after the first slash. */
const FIXED_HOST = /\(\s*[$@]*"https?:\/\/[^"/{]+\/[^"]*(?:"\s*\+|\{)/;

export const CSHARP_RULES: readonly ScanRule[] = [
  {
    id: 'aise.csharp.sqli.tainted-sql-string',
    languages: ['csharp'],
    mode: 'taint',
    cwe: [89],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['ado.net', 'entity-framework', 'dapper'],
    title: 'SQL query built from untrusted input',
    message:
      'Untrusted input is joined or interpolated into SQL text before it runs, so an attacker can change what the query does and read or alter data.',
    remediation:
      'Use parameters: SqlCommand.Parameters.AddWithValue, Dapper with an anonymous parameter object, or EF Core FromSqlInterpolated / FromSql with an interpolated string, which binds each value.',
    requiresConstruction: true,
    sinks: [
      {
        re: construct('SqlCommand|OleDbCommand|OdbcCommand|MySqlCommand|NpgsqlCommand|SqliteCommand|SQLiteCommand|OracleCommand'),
        focus: 0,
        label: 'sink: SqlCommand',
      },
      { re: /\.\s*CommandText\s*=(?!=)/, focus: 'rhs', label: 'sink: DbCommand.CommandText' },
      { re: /\.\s*(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|ExecuteSqlCommand|ExecuteSqlCommandAsync|SqlQuery|SqlQueryRaw)\s*(?:<[^>()]*>)?\s*\(/, focus: 0, label: 'sink: Entity Framework raw SQL' },
      // EF Core FromSql: an interpolated string written in the call is parameterised; a string variable is raw SQL.
      { re: /\.\s*FromSql\s*\(/, focus: 0, unless: /FromSql\s*\(\s*\$@?"/, label: 'sink: Entity Framework FromSql' },
      {
        re: /(?<![\w.])(?:conn|connection|db|cnn|con|_db|_connection|_conn|\w*[cC]onnection|\w*Conn)\s*\.\s*(?:Query|QueryAsync|QueryFirst\w*|QuerySingle\w*|QueryMultiple\w*|Execute|ExecuteAsync|ExecuteScalar\w*|ExecuteReader\w*)\s*(?:<[^>()]*>)?\s*\(/,
        focus: 0,
        label: 'sink: Dapper',
      },
    ],
  },
  {
    id: 'aise.csharp.cmdi.tainted-command',
    languages: ['csharp'],
    mode: 'taint',
    cwe: [78],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['.net'],
    title: 'Operating system command built from untrusted input',
    message: 'Untrusted input reaches a process the server starts, so an attacker can run commands of their own.',
    remediation:
      'Start a fixed program with arguments from an allow list, use ProcessStartInfo.ArgumentList so each argument is passed as one, and never route input through cmd.exe /c or /bin/sh -c.',
    sinks: [
      { re: /\bProcess\s*\.\s*Start\s*\(/, focus: 'any', label: 'sink: Process.Start' },
      { re: construct('ProcessStartInfo'), focus: 'any', label: 'sink: ProcessStartInfo' },
    ],
  },
  {
    id: 'aise.csharp.path.tainted-path',
    languages: ['csharp'],
    mode: 'taint',
    cwe: [22],
    owasp: [ACCESS],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['.net', 'asp.net-core'],
    title: 'File path built from untrusted input',
    message: 'Untrusted input decides which file is read, written or sent back, so an attacker can use ..\\ to reach files outside the intended folder.',
    remediation:
      'Take only the file name with Path.GetFileName, combine it with a fixed folder, and check Path.GetFullPath(result) still starts with that folder before using it.',
    sanitisers: [/\bPath\s*\.\s*GetFileName\s*\(/],
    sinks: [
      {
        re: /\bFile\s*\.\s*(?:ReadAllText|ReadAllTextAsync|ReadAllBytes|ReadAllBytesAsync|ReadAllLines|ReadLines|OpenRead|OpenWrite|OpenText|Open|Create|CreateText|Delete|WriteAllText|WriteAllTextAsync|WriteAllBytes|AppendAllText|Copy|Move|Replace)\s*\(/,
        focus: 'any',
        label: 'sink: System.IO.File',
      },
      { re: /\bDirectory\s*\.\s*(?:GetFiles|EnumerateFiles|GetDirectories|Delete|CreateDirectory|Move)\s*\(/, focus: 0, label: 'sink: System.IO.Directory' },
      { re: construct('FileStream|StreamReader|StreamWriter|FileInfo|DirectoryInfo'), focus: 0, label: 'sink: FileStream' },
      { re: /(?<![\w.])(?:PhysicalFile|PhysicalFileResult)\s*\(/, focus: 0, label: 'sink: PhysicalFile' },
    ],
  },
  {
    id: 'aise.csharp.ssrf.tainted-url',
    languages: ['csharp'],
    mode: 'taint',
    cwe: [918],
    owasp: [SSRF],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['httpclient', 'webclient'],
    title: 'Outbound request to an address from untrusted input',
    message:
      'Untrusted input decides which address the server calls, which reaches internal services and cloud metadata a user cannot reach directly.',
    remediation: 'Accept an identifier rather than a URL, or parse it with Uri and check the host against an allow list before sending.',
    sinks: [
      {
        re: /(?<![\w.])(?:client|httpClient|_httpClient|_client|http|\w*[cC]lient)\s*\.\s*(?:GetAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|PostAsync|PostAsJsonAsync|PutAsync|DeleteAsync|PatchAsync|DownloadString|DownloadStringTaskAsync|DownloadData|DownloadFile|OpenRead)\s*\(/,
        focus: 0,
        unless: FIXED_HOST,
        label: 'sink: HttpClient',
      },
      { re: /\b(?:Http)?WebRequest\s*\.\s*Create(?:Http)?\s*\(/, focus: 0, unless: FIXED_HOST, label: 'sink: WebRequest.Create' },
      { re: construct('Uri'), focus: 0, unless: FIXED_HOST, requireInFile: /HttpClient|WebClient|WebRequest|SendAsync/, label: 'sink: Uri' },
    ],
  },
  {
    id: 'aise.csharp.xss.tainted-html',
    languages: ['csharp'],
    mode: 'taint',
    cwe: [79],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'high',
    likelihood: 'high',
    impact: 'medium',
    frameworks: ['asp.net-core', 'asp.net'],
    title: 'Untrusted input written into a page as HTML',
    message:
      "Untrusted input is written into the response as markup rather than text, so an attacker can make the page run script in another user's browser.",
    remediation:
      'Return data and let Razor encode it, or encode with HtmlEncoder.Default.Encode / WebUtility.HtmlEncode. Do not wrap input in Html.Raw or HtmlString.',
    sanitisers: [
      /\bHtmlEncoder\s*\.\s*Default\s*\.\s*Encode\s*\(/,
      /\b(?:WebUtility|HttpUtility|AntiXssEncoder|Encoder)\s*\.\s*HtmlEncode\s*\(/,
      /\bSanitize\s*\(/,
    ],
    sinks: [
      { re: /\bHtml\s*\.\s*Raw\s*\(/, focus: 0, label: 'sink: Html.Raw' },
      { re: construct('HtmlString|MvcHtmlString'), focus: 0, label: 'sink: HtmlString' },
      { re: /\bResponse\s*\.\s*(?:Write|WriteAsync)\s*\(/, focus: 0, label: 'sink: Response.Write' },
      { re: /(?<![\w.])Content\s*\(/, focus: 0, require: /text\/html/, label: 'sink: Content(..., "text/html")' },
    ],
  },
  {
    id: 'aise.csharp.deserialize.unsafe-formatter',
    languages: ['csharp'],
    mode: 'pattern',
    cwe: [502],
    owasp: [INTEGRITY],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['.net', 'json.net'],
    title: 'Objects rebuilt from data in a way that can run code',
    message:
      'This deserialiser reads type names from the data itself. A crafted payload names a type whose construction runs code as the application.',
    remediation:
      'Use System.Text.Json or Json.NET with TypeNameHandling.None into a fixed type. BinaryFormatter, SoapFormatter, NetDataContractSerializer and LosFormatter cannot be made safe.',
    sinks: [
      { re: construct('BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter'), focus: 'call', label: 'sink: BinaryFormatter' },
      { re: /\bTypeNameHandling\s*=\s*TypeNameHandling\s*\.\s*(?:All|Auto|Objects|Arrays)\b/, focus: 'rhs', label: 'sink: TypeNameHandling' },
      { re: construct('JavaScriptSerializer'), focus: 'call', require: /SimpleTypeResolver/, label: 'sink: JavaScriptSerializer with type resolver' },
    ],
  },
  {
    id: 'aise.csharp.xxe.unsafe-parser',
    languages: ['csharp'],
    mode: 'pattern',
    cwe: [611],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['system.xml'],
    title: 'XML parser that resolves external entities',
    message: 'This XML reader is set to process DTDs or resolve external resources. A crafted document can read local files or make the server call other hosts.',
    remediation: 'Leave DtdProcessing at Prohibit and XmlResolver at null (the defaults in current .NET), and use XmlReader.Create with those settings.',
    sinks: [
      { re: /\bDtdProcessing\s*=\s*DtdProcessing\s*\.\s*Parse\b/, focus: 'rhs', label: 'sink: DtdProcessing.Parse' },
      { re: /\bXmlResolver\s*=\s*new\s+XmlUrlResolver\b/, focus: 'rhs', label: 'sink: XmlUrlResolver' },
      // XmlTextReader and XmlDocument resolve no external entities by default since .NET Framework
      // 4.5.2 and in every .NET Core, so only the settings that switch it back on are reported.
    ],
  },
  {
    id: 'aise.csharp.deserialize.tainted-type',
    languages: ['csharp'],
    mode: 'taint',
    cwe: [502],
    owasp: [INTEGRITY],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['.net'],
    title: 'The request chooses the type that is deserialised',
    message:
      'The type a serializer builds is taken from the request, so an attacker can name a type whose construction or properties run code (ObjectDataProvider and similar gadgets).',
    remediation: 'Deserialise into a fixed type, or map the requested name to a short allow list of types before creating the serializer.',
    sinks: [
      { re: construct('XmlSerializer|DataContractSerializer|DataContractJsonSerializer|XmlObjectSerializer'), focus: 0, label: 'sink: serializer for a requested type' },
    ],
  },
  {
    id: 'aise.csharp.redirect.tainted-url',
    languages: ['csharp'],
    mode: 'taint',
    cwe: [601],
    owasp: [ACCESS],
    severity: 'medium',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['asp.net core', 'asp.net mvc'],
    title: 'Redirect to an address from untrusted input',
    message: 'Untrusted input decides where the user is sent, so a link on your domain can forward people to a phishing page that looks like yours.',
    remediation: 'Use LocalRedirect (or RedirectToAction), or check Url.IsLocalUrl(returnUrl) before redirecting, and send anything else to a fixed page.',
    // LocalRedirect is the safe form, and does not match: `Redirect` must not follow a letter or a dot.
    sinks: [
      { re: /(?<![\w.])Redirect(?:Permanent|PreserveMethod|PermanentPreserveMethod)?\s*\(/, focus: 0, unlessGuardedBy: /\bIsLocalUrl\s*\(/, label: 'sink: Redirect' },
      { re: /\b(?:Response|Results|TypedResults)\s*\.\s*Redirect\s*\(/, focus: 0, unlessGuardedBy: /\bIsLocalUrl\s*\(/, label: 'sink: Response.Redirect' },
    ],
  },

  // ---------------------------------------------------------------- coverage wave 1 (28 Sep 2026)
  // Fixtures: test/fixtures/rules/csharp/DirectoryController.cs.
  {
    id: 'aise.csharp.ldapi.tainted-filter',
    languages: ['csharp'],
    mode: 'taint',
    requiresConstruction: true,
    cwe: [90],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['system.directoryservices', 'system.directoryservices.protocols'],
    title: 'LDAP filter built from untrusted input',
    message: 'Untrusted input is joined into an LDAP filter, so characters such as *, ( and ) change the query: finding every user, or signing in without the right password.',
    remediation: 'Escape the value for LDAP filters (Encoder.LdapFilterEncode from AntiXSS, or replace \\ * ( ) and NUL with their \\xx escapes) before it is joined into the filter.',
    sanitisers: [/\bLdapFilterEncode\s*\(/, /\bEscapeLdap\w*\s*\(/],
    sinks: [
      { re: construct('DirectorySearcher'), focus: 'any', label: 'sink: new DirectorySearcher' },
      { re: /\b\w+\s*\.\s*Filter\s*=(?![=>])/, focus: 'rhs', requireInFile: /\bDirectorySearcher\b|\bDirectoryServices\b|\bLdapConnection\b/, label: 'sink: searcher.Filter' },
      { re: construct('SearchRequest'), focus: 1, requireInFile: /\bLdapConnection\b|DirectoryServices\.Protocols/, label: 'sink: new SearchRequest' },
    ],
  },
  {
    id: 'aise.csharp.codei.tainted-script',
    languages: ['csharp'],
    mode: 'taint',
    cwe: [94, 470],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['roslyn-scripting', 'system.linq.dynamic.core', '.net'],
    title: 'Code, expression or type chosen by untrusted input',
    message:
      'The request supplies C# script, a Dynamic LINQ expression or the name of a type to create, so an attacker can run code in the application or build objects it never meant to expose.',
    remediation: 'Do not evaluate request text. Map the few allowed choices to code you wrote (a switch or a dictionary of known types and sort fields).',
    sinks: [
      { re: /\bCSharpScript\s*\.\s*(?:EvaluateAsync|RunAsync|Create)\s*(?:<[^>()]*>)?\s*\(/, focus: 0, label: 'sink: CSharpScript' },
      { re: /\bDynamicExpressionParser\s*\.\s*Parse\w*\s*\(/, focus: 'any', label: 'sink: DynamicExpressionParser' },
      { re: /\.\s*(?:Where|OrderBy|OrderByDescending|Select|GroupBy)\s*\(/, focus: 0, unless: /=>/, requireInFile: /System\.Linq\.Dynamic/, label: 'sink: Dynamic LINQ string' },
      { re: /\bType\s*\.\s*GetType\s*\(/, focus: 0, requireInFile: /\bActivator\s*\.\s*CreateInstance\b/, label: 'sink: Type.GetType for Activator' },
    ],
  },
  {
    id: 'aise.csharp.nosqli.tainted-filter',
    languages: ['csharp'],
    mode: 'taint',
    cwe: [943],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['mongodb.driver'],
    title: 'MongoDB filter built from untrusted input',
    message: 'The request text becomes a MongoDB filter, so operators such as $ne, $gt or $where in it change which documents match or run JavaScript in the database.',
    remediation: 'Build filters with Builders<T>.Filter.Eq(x => x.Name, value) or a lambda, which pass the value as data; never parse request text into a BsonDocument filter.',
    sinks: [
      { re: /\bBsonDocument\s*\.\s*Parse\s*\(/, focus: 0, label: 'sink: BsonDocument.Parse' },
      { re: /\bnew\s+JsonFilterDefinition\s*<[^>]*>\s*\(/, focus: 0, label: 'sink: JsonFilterDefinition' },
      { re: /\bnew\s+BsonDocument\s*\(\s*"\$where"\s*,/, focus: 1, label: 'sink: $where' },
      { re: /\.\s*Find(?:Async)?\s*\(/, focus: 0, unless: /=>|Builders\s*</, requireInFile: /\bMongoDB\.Driver\b|IMongoCollection/, label: 'sink: collection.Find(json)' },
    ],
  },
  {
    id: 'aise.csharp.ssti.tainted-template',
    languages: ['csharp'],
    mode: 'taint',
    cwe: [1336, 94],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['razorengine', 'razorlight', 'scriban', 'dotliquid', 'fluid'],
    title: 'Template built from untrusted input',
    message: 'The template text itself comes from the request, and Razor-based engines compile it to C#, so an attacker can write template code that runs on the server.',
    remediation: 'Keep templates in files you ship and pass user data as the model, never as the template. For user-editable templates use a sandboxed engine (Scriban, Fluid) with a strict member allow list.',
    sinks: [
      { re: /\b(?:Engine\s*\.\s*Razor|\w*[rR]azor\w*)\s*\.\s*(?:RunCompile|Compile|CompileRenderStringAsync|CompileRenderAsync|Parse)\w*\s*\(/, focus: 0, label: 'sink: Razor engine compile' },
      { re: /\bTemplate\s*\.\s*Parse\s*\(/, focus: 0, requireInFile: /\bScriban\b|\bDotLiquid\b/, label: 'sink: Template.Parse' },
    ],
  },
  {
    id: 'aise.csharp.xpathi.tainted-expression',
    languages: ['csharp'],
    mode: 'taint',
    requiresConstruction: true,
    cwe: [643],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['system.xml', 'system.xml.xpath'],
    title: 'XPath expression built from untrusted input',
    message: "Untrusted input is joined into an XPath expression, so a value such as ' or '1'='1 changes which nodes match and can read data the query was meant to hide.",
    remediation: 'Use a precompiled XPathExpression with variables (XsltArgumentList, a custom XsltContext), or reject anything but the characters you expect before the value reaches the query.',
    sinks: [
      { re: /\.\s*(?:SelectNodes|SelectSingleNode)\s*\(/, focus: 0, label: 'sink: SelectNodes' },
      { re: /\b\w*(?:[nN]av|[nN]avigator)\w*\s*\.\s*(?:Select|Evaluate|Compile|SelectSingleNode|Matches)\s*\(/, focus: 0, label: 'sink: XPathNavigator.Select' },
      { re: /\bXPathExpression\s*\.\s*Compile\s*\(/, focus: 0, label: 'sink: XPathExpression.Compile' },
    ],
  },
  {
    id: 'aise.csharp.trust.tainted-session',
    languages: ['csharp'],
    mode: 'pattern',
    skipTests: true,
    cwe: [501],
    owasp: [DESIGN],
    severity: 'low',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['aspnet', 'aspnetcore'],
    title: 'Request data stored in the session as if it were trusted',
    message:
      'A value from the request is put into the session, where the rest of the application treats session values as trusted (checked, or set by the server). Mixing the two lets a user plant values the application relies on.',
    remediation:
      'Validate the value against what it should be before storing it in the session, and keep request data and server-decided values under separate, clearly named keys.',
    sinks: [
      {
        re: /\b(?:HttpContext\s*\.\s*)?Session\s*\.\s*(?:Set(?:String|Int32)?|SetObject)\s*\(\s*[^,]+,\s*(?:Request|req)\b/,
        focus: 'match',
        label: 'sink: Session.Set from Request',
      },
      {
        re: /\bSession\s*\[\s*[^\]]+\]\s*=\s*(?:Request|req)\b/,
        focus: 'match',
        label: 'sink: Session[key] = Request',
      },
    ],
  },
];
