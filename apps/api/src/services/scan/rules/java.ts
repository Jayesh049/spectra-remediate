/**
 * Java and Kotlin rules (Phase 1b, step 3).
 *
 * Kotlin runs on the same libraries (JDBC, Spring, the servlet API, java.io), so it shares these
 * rules; its own syntax (no `new`, string templates) is handled by the engine. Every rule has
 * fixtures under test/fixtures/rules/java and test/fixtures/rules/kotlin that must fire and must not.
 *
 * Encoders that are safe for one kind of sink only (ESAPI encodeForHTML, OWASP Encode.forHtml) are
 * listed on the rule for that sink, never as general sanitisers: HTML-encoding does not fix SQL.
 */
import type { ScanRule } from './types';

const INJECTION = 'A05:2025 - Injection';
const ACCESS = 'A01:2025 - Broken Access Control';
const INTEGRITY = 'A08:2025 - Software and Data Integrity Failures';
// OWASP Top 10:2025 folded SSRF into Broken Access Control (relabelled 29 Sep 2026).
const SSRF = 'A01:2025 - Broken Access Control';
const MISCONFIG = 'A02:2025 - Security Misconfiguration';

const JVM = ['java', 'kotlin'] as const;

/**
 * A URL whose scheme and host are fixed text, with input only in the path or query:
 * `"https://api.example.com/users/" + id`. The server still calls the host it meant to call.
 */
const FIXED_HOST = /\(\s*"https?:\/\/[^"/$]+\/[^"]*(?:"\s*\+|\$)/;

/** `new Foo(` in Java, `Foo(` in Kotlin: a constructor call in either language. */
const construct = (names: string) => new RegExp(`(?:\\bnew\\s+|(?<![\\w.$]))(?:[\\w]+\\.)*(?:${names})\\s*\\(`);

/**
 * The last call of a chain: `Runtime.getRuntime().exec(` matches at `exec`, so the arguments read
 * are exec's and not getRuntime's.
 */
const after = (chain: string, method: string) => new RegExp(`(?<=${chain}\\s*\\.\\s*)(?:${method})\\s*\\(`);

export const JAVA_RULES: readonly ScanRule[] = [
  {
    id: 'aise.java.sqli.tainted-sql-string',
    languages: JVM,
    mode: 'taint',
    cwe: [89],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['jdbc', 'spring-jdbc', 'jpa', 'hibernate'],
    title: 'SQL query built from untrusted input',
    message:
      'Untrusted input is joined into a SQL statement before it runs, so an attacker can change what the query does and read or alter data.',
    remediation:
      'Use a PreparedStatement with ? placeholders and setString/setInt, or named parameters in JPA and JdbcTemplate. Never join request values into the SQL text.',
    requiresConstruction: true,
    sanitisers: [/\bESAPI\s*\.\s*encoder\s*\(\s*\)\s*\.\s*encodeForSQL\s*\(/],
    sinks: [
      { re: /\b[\w.]*\b(?:executeQuery|executeUpdate|executeLargeUpdate|addBatch)\s*\(/, focus: 0, label: 'sink: Statement.executeQuery' },
      // `execute` is also an Executor method; a lambda or method reference in the call is that one.
      { re: /\b[\w.]*\bexecute\s*\(/, focus: 0, unless: /->|::/, label: 'sink: Statement.execute' },
      { re: /\b[\w.]*\bprepare(?:Statement|Call)\s*\(/, focus: 0, label: 'sink: Connection.prepareStatement' },
      { re: /\b[\w.]*\b(?:createQuery|createNativeQuery|createSQLQuery)\s*\(/, focus: 0, label: 'sink: EntityManager.createQuery' },
      {
        re: /\b\w*[jJ][dD][bB][cC]\w*\s*\.\s*(?:query|queryForObject|queryForList|queryForMap|queryForRowSet|queryForLong|queryForInt|update|batchUpdate|execute)\s*\(/,
        focus: 0,
        label: 'sink: JdbcTemplate',
      },
    ],
  },
  {
    id: 'aise.java.cmdi.tainted-command',
    languages: JVM,
    mode: 'taint',
    cwe: [78],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['jdk'],
    title: 'Operating system command built from untrusted input',
    message: 'Untrusted input reaches a command the server runs, so an attacker can run commands of their own.',
    remediation:
      'Run a fixed program with a fixed argument list, choose it from an allow list rather than from input, and never pass input through sh -c or cmd /c.',
    sanitisers: [/\bESAPI\s*\.\s*encoder\s*\(\s*\)\s*\.\s*encodeForOS\s*\(/],
    sinks: [
      { re: after('\\bRuntime\\s*\\.\\s*getRuntime\\s*\\(\\s*\\)', 'exec'), focus: 'any', label: 'sink: Runtime.exec' },
      { re: /(?<![\w.])(?:r|rt|run|runtime|\w*Runtime)\s*\.\s*exec\s*\(/, focus: 'any', label: 'sink: Runtime.exec' },
      { re: construct('ProcessBuilder'), focus: 'any', label: 'sink: ProcessBuilder' },
      { re: /\b\w+\s*\.\s*command\s*\(/, focus: 'any', label: 'sink: ProcessBuilder.command' },
    ],
  },
  {
    id: 'aise.java.path.tainted-path',
    languages: JVM,
    mode: 'taint',
    cwe: [22],
    owasp: [ACCESS],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['jdk', 'spring'],
    title: 'File path built from untrusted input',
    message: 'Untrusted input decides which file is opened, so an attacker can use ../ to read or overwrite files outside the intended folder.',
    remediation:
      'Look the file up by an identifier you control, or resolve the path with normalize() and check it still starts with the intended folder before opening it.',
    sanitisers: [/\bFilenameUtils\s*\.\s*getName\s*\(/, /\.getFileName\s*\(\s*\)/],
    sinks: [
      {
        re: construct('File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|FileSystemResource'),
        focus: 'any',
        label: 'sink: java.io.File',
      },
      { re: /\b(?:Paths\s*\.\s*get|Path\s*\.\s*of)\s*\(/, focus: 'any', label: 'sink: Paths.get' },
      {
        re: /\bFiles\s*\.\s*(?:readAllBytes|readAllLines|readString|lines|newInputStream|newOutputStream|newBufferedReader|newBufferedWriter|write|writeString|delete|deleteIfExists|copy|move|createFile)\s*\(/,
        focus: 0,
        label: 'sink: java.nio.file.Files',
      },
    ],
  },
  {
    id: 'aise.java.ssrf.tainted-url',
    languages: JVM,
    mode: 'taint',
    cwe: [918],
    owasp: [SSRF],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['jdk', 'spring', 'apache-httpclient', 'jsoup'],
    title: 'Outbound request to an address from untrusted input',
    message:
      'Untrusted input decides which address the server connects to, which reaches internal services and cloud metadata a user cannot reach directly.',
    remediation: 'Accept an identifier rather than a URL, or resolve the host and check it against an allow list before connecting.',
    sinks: [
      { re: construct('URL|URI|HttpGet|HttpPost|HttpPut|HttpDelete|HttpHead'), focus: 0, unless: FIXED_HOST, label: 'sink: java.net.URL' },
      { re: /\bURI\s*\.\s*create\s*\(/, focus: 0, unless: FIXED_HOST, label: 'sink: URI.create' },
      {
        re: /\b\w*[rR]estTemplate\s*\.\s*(?:getForObject|getForEntity|postForObject|postForEntity|exchange|execute|put|delete|headForHeaders)\s*\(/,
        focus: 0,
        unless: FIXED_HOST,
        label: 'sink: RestTemplate',
      },
      { re: /\bJsoup\s*\.\s*connect\s*\(/, focus: 0, label: 'sink: Jsoup.connect' },
    ],
  },
  {
    id: 'aise.java.xss.tainted-response',
    languages: JVM,
    mode: 'taint',
    cwe: [79],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'high',
    likelihood: 'high',
    impact: 'medium',
    frameworks: ['servlet'],
    title: 'Untrusted input written into the response page',
    message:
      "Untrusted input is written straight into the HTML response, so an attacker can make the page run script in another user's browser.",
    remediation:
      'Encode for the place the value lands (Encode.forHtml, ESAPI encodeForHTML, HtmlUtils.htmlEscape), or render through a template engine that escapes by default.',
    sanitisers: [
      // ESAPI's encoder, and the project helpers that copy its name (`Utils.encodeForHTML`).
      /(?<![\w$])encodeForHTML(?:Attribute)?\s*\(/,
      /\bEncode\s*\.\s*forHtml(?:Content|Attribute)?\s*\(/,
      /\bStringEscapeUtils\s*\.\s*escapeHtml[34]?\s*\(/,
      /\bHtmlUtils\s*\.\s*htmlEscape\s*\(/,
    ],
    sinks: [
      { re: after('\\bgetWriter\\s*\\(\\s*\\)', 'print|println|write|printf|format|append'), focus: 'any', label: 'sink: response writer' },
      { re: /(?<![\w.])(?:out|writer|pw|printWriter|respWriter)\s*\.\s*(?:print|println|write|printf|format|append)\s*\(/, focus: 'any', label: 'sink: response writer' },
      { re: after('\\bgetOutputStream\\s*\\(\\s*\\)', 'print|println|write'), focus: 'any', label: 'sink: response stream' },
    ],
  },
  {
    id: 'aise.java.ldapi.tainted-filter',
    languages: JVM,
    mode: 'taint',
    cwe: [90],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['jndi', 'spring-ldap'],
    title: 'LDAP filter built from untrusted input',
    message: 'Untrusted input is joined into an LDAP search filter, so an attacker can widen the search and read directory entries they should not see.',
    remediation: 'Encode each value with an LDAP filter encoder (ESAPI encodeForLDAP, Spring LdapEncoder.filterEncode) or build the filter with a filter builder.',
    requiresConstruction: true,
    sanitisers: [/\bESAPI\s*\.\s*encoder\s*\(\s*\)\s*\.\s*encodeForLDAP\s*\(/, /\bLdapEncoder\s*\.\s*filterEncode\s*\(/],
    sinks: [
      { re: /(?<![\w.])(?:ctx|context|dirContext|dirCtx|idc|ldapContext|ldapTemplate|\w*Ctx|\w*DirContext)\s*\.\s*search\s*\(/, focus: 'any', label: 'sink: DirContext.search' },
    ],
  },
  {
    id: 'aise.java.xpathi.tainted-expression',
    languages: JVM,
    mode: 'taint',
    cwe: [643],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['javax.xml.xpath'],
    title: 'XPath expression built from untrusted input',
    message: 'Untrusted input is joined into an XPath expression, so an attacker can change which nodes it selects and read data outside their own.',
    remediation: 'Use XPath variables through an XPathVariableResolver, or encode the value for XPath before it is joined into the expression.',
    requiresConstruction: true,
    sanitisers: [/\bESAPI\s*\.\s*encoder\s*\(\s*\)\s*\.\s*encodeForXPath\s*\(/],
    sinks: [{ re: /(?<![\w.])(?:xp|xpath|xPath|\w*XPath)\s*\.\s*(?:evaluate|compile)\s*\(/, focus: 0, label: 'sink: XPath.evaluate' }],
  },
  {
    id: 'aise.java.codei.tainted-expression',
    languages: JVM,
    mode: 'taint',
    cwe: [94],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['javax.script', 'spring-expression', 'groovy'],
    title: 'Code or expression built from untrusted input and run',
    message: 'Untrusted input is evaluated as a script or expression, so an attacker can run code as the application.',
    remediation: 'Do not evaluate input. Map the few operations you need to fixed code, or use a SimpleEvaluationContext with no type access for SpEL.',
    sinks: [
      { re: /\b\w*[eE]ngine\s*\.\s*eval\s*\(/, focus: 0, label: 'sink: ScriptEngine.eval' },
      { re: /\b\w*[pP]arser\s*\.\s*parseExpression\s*\(/, focus: 0, label: 'sink: SpEL parseExpression' },
      { re: after('\\bGroovyShell\\s*\\([^)]*\\)', 'evaluate|parse|run'), focus: 0, label: 'sink: GroovyShell' },
      { re: /\b\w*[sS]hell\s*\.\s*(?:evaluate|parse)\s*\(/, focus: 0, label: 'sink: GroovyShell' },
    ],
  },
  {
    id: 'aise.java.xxe.unsafe-parser',
    languages: JVM,
    mode: 'pattern',
    cwe: [611],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['jaxp', 'dom4j', 'jdom'],
    title: 'XML parser that resolves external entities',
    message:
      'This XML parser is created with its default settings, which resolve external entities. A crafted document can read local files or make the server call other hosts.',
    remediation:
      'Turn DTDs off before parsing: factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true), or set XMLConstants.ACCESS_EXTERNAL_DTD and ACCESS_EXTERNAL_SCHEMA to "".',
    sinks: [
      {
        re: /\b(?:DocumentBuilderFactory|SAXParserFactory|TransformerFactory|SchemaFactory)\s*\.\s*newInstance\s*\(/,
        focus: 'call',
        unlessInFile: /disallow-doctype-decl|FEATURE_SECURE_PROCESSING|ACCESS_EXTERNAL_DTD|external-general-entities|setExpandEntityReferences\s*\(\s*false/,
        label: 'sink: XML parser factory',
      },
      {
        re: /\bXMLInputFactory\s*\.\s*new(?:Instance|Factory)\s*\(/,
        focus: 'call',
        unlessInFile: /SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES|ACCESS_EXTERNAL_DTD/,
        label: 'sink: XMLInputFactory',
      },
      { re: construct('SAXReader|SAXBuilder'), focus: 'call', unlessInFile: /disallow-doctype-decl|external-general-entities/, label: 'sink: SAXReader' },
    ],
  },
  {
    id: 'aise.java.deserialize.unsafe-object-input',
    languages: JVM,
    mode: 'pattern',
    cwe: [502],
    owasp: [INTEGRITY],
    severity: 'critical',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['jdk', 'xstream', 'snakeyaml', 'jackson'],
    title: 'Objects rebuilt from data in a way that can run code',
    message:
      'This reads objects of any class from a stream. If the stream can come from outside, a crafted payload builds objects whose side effects run code as the application.',
    remediation:
      'Exchange plain data (JSON into a fixed class) instead of serialised objects. If you must read objects, set an ObjectInputFilter allow list; for SnakeYAML use SafeConstructor.',
    sinks: [
      { re: construct('ObjectInputStream|XMLDecoder'), focus: 'call', unlessInFile: /setObjectInputFilter|ObjectInputFilter/, label: 'sink: ObjectInputStream' },
      { re: construct('XStream'), focus: 'call', unlessInFile: /allowTypes|addPermission|setupDefaultSecurity/, label: 'sink: XStream' },
      { re: construct('Yaml'), focus: 'call', unlessInFile: /SafeConstructor/, label: 'sink: SnakeYAML' },
      { re: /\.\s*(?:enableDefaultTyping|activateDefaultTyping)\s*\(/, focus: 'call', label: 'sink: Jackson default typing' },
    ],
  },

  // ---------------------------------------------------------------- coverage wave 2 (29 Sep 2026)
  // Fixtures: test/fixtures/rules/java/Wave2Controller.java.
  {
    id: 'aise.java.nosqli.tainted-filter',
    languages: JVM,
    mode: 'taint',
    cwe: [943],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['mongodb-driver', 'spring-data-mongodb'],
    title: 'MongoDB filter built from untrusted input',
    message: 'Request text becomes a MongoDB filter or a $where expression, so operators such as $ne, $gt or $where in it change which documents match or run JavaScript in the database.',
    remediation: 'Build filters with Filters.eq("name", value) or Criteria.where("name").is(value), which pass the value as data; never parse request text into a filter.',
    sinks: [
      { re: /\b(?:Document|BasicDBObject|BsonDocument)\s*\.\s*parse\s*\(/, focus: 0, label: 'sink: Document.parse' },
      { re: /\bFilters\s*\.\s*where\s*\(/, focus: 0, label: 'sink: Filters.where' },
      { re: construct('BasicQuery'), focus: 0, label: 'sink: new BasicQuery' },
      { re: /(?:\bnew\s+|(?<![\w.$]))(?:Document|BasicDBObject)\s*\(\s*"\$where"\s*,/, focus: 1, label: 'sink: $where' },
    ],
  },
  {
    id: 'aise.java.ssti.tainted-template',
    languages: JVM,
    mode: 'taint',
    cwe: [1336, 94],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['velocity', 'freemarker', 'pebble'],
    title: 'Template built from untrusted input',
    message: 'The template text itself comes from the request, and Velocity, FreeMarker and Pebble templates can call Java methods, so an attacker can write a template that runs code on the server.',
    remediation: 'Keep templates in files you ship and pass user data as model values. For user-editable templates, use a sandboxed engine configuration with no class or method access.',
    sinks: [
      { re: /\b\w*[vV]elocity\w*\s*\.\s*evaluate\s*\(/, focus: 3, label: 'sink: Velocity.evaluate' },
      { re: construct('Template'), focus: 1, requireInFile: /\bfreemarker\b/, label: 'sink: FreeMarker Template' },
      { re: /\.\s*getLiteralTemplate\s*\(/, focus: 0, requireInFile: /\bpebble\b/i, label: 'sink: Pebble literal template' },
    ],
  },
  {
    id: 'aise.java.redirect.tainted-url',
    languages: JVM,
    mode: 'taint',
    cwe: [601],
    owasp: [ACCESS],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['servlet', 'spring-mvc'],
    title: 'Redirect to an address from untrusted input',
    message: 'The redirect target comes from the request, so a link to this site can send users on to a lookalike page that asks for their password.',
    remediation: 'Redirect only to paths on this site (check the value starts with a single "/"), or map a key to a known URL.',
    sinks: [
      { re: /\.\s*sendRedirect\s*\(/, focus: 0, unlessGuardedBy: /startsWith\s*\(\s*"\/"|isSafe|isAllowed|allowList|whitelist/i, label: 'sink: sendRedirect' },
      { re: /"redirect:"\s*\+\s*[^;]+/, focus: 'match', unlessGuardedBy: /startsWith\s*\(\s*"\/"|isSafe|isAllowed|allowList|whitelist/i, label: 'sink: "redirect:" + value' },
      { re: construct('RedirectView'), focus: 0, label: 'sink: new RedirectView' },
      { re: /\.\s*setHeader\s*\(\s*"Location"\s*,/, focus: 1, label: 'sink: Location header' },
    ],
  },
  {
    id: 'aise.java.reflect.tainted-class',
    languages: JVM,
    mode: 'taint',
    cwe: [470],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['jdk'],
    title: 'Class chosen by untrusted input',
    message: 'The request names the class to load or create, so an attacker can make the application build any class on its classpath, including ones whose constructors or setters do dangerous things.',
    remediation: 'Map the few allowed names to classes you wrote (a switch or a Map<String, Class<?>>) instead of loading whatever the request names.',
    sinks: [
      { re: /\bClass\s*\.\s*forName\s*\(/, focus: 0, label: 'sink: Class.forName' },
      { re: /\.\s*loadClass\s*\(/, focus: 0, label: 'sink: ClassLoader.loadClass' },
    ],
  },
  {
    id: 'aise.java.trust.tainted-session',
    languages: JVM,
    mode: 'taint',
    cwe: [501],
    owasp: ['A06:2025 - Insecure Design'],
    severity: 'low',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['servlet'],
    title: 'Request data stored in the session as if it were trusted',
    message: 'A value from the request is put into the session, where the rest of the application treats session values as trusted (checked, or set by the server). Mixing the two lets a user plant values the application relies on.',
    remediation: 'Validate the value against what it should be before storing it in the session, and keep request data and server-decided values under separate, clearly named keys.',
    sinks: [{ re: /(?<=\b(?:getSession\s*\([^)]*\)|session|httpSession)\s*\.\s*)(?:setAttribute|putValue)\s*\(/, focus: 'any', label: 'sink: session.setAttribute' }],
  },
];
