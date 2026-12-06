/**
 * Go rules (Phase 1b, step 3): database/sql, sqlx, GORM, os/exec, net/http, Gin and Echo.
 *
 * Go has no deserialiser that runs code and its XML decoder does not resolve external entities, so
 * those two classes have no Go rule. Fixtures live under test/fixtures/rules/go.
 */
import type { ScanRule } from './types';

const INJECTION = 'A05:2025 - Injection';
const ACCESS = 'A01:2025 - Broken Access Control';
// OWASP Top 10:2025 folded SSRF into Broken Access Control (relabelled 29 Sep 2026).
const SSRF = 'A01:2025 - Broken Access Control';
const DESIGN = 'A06:2025 - Insecure Design';

/** A URL whose scheme and host are fixed, directly or as the start of a Sprintf format. */
const FIXED_HOST = /\(\s*(?:fmt\s*\.\s*Sprintf\s*\(\s*)?"https?:\/\/[^"/%]+\/[^"]*"\s*[+,]/;

/** The receivers a handler's response writer usually has. */
const WRITER = '(?:w|rw|writer|resp|res|response)';

export const GO_RULES: readonly ScanRule[] = [
  {
    id: 'aise.go.sqli.tainted-sql-string',
    languages: ['go'],
    mode: 'taint',
    cwe: [89],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['database/sql', 'sqlx', 'gorm'],
    title: 'SQL query built from untrusted input',
    message: 'Untrusted input is joined or formatted into SQL text before it runs, so an attacker can change what the query does and read or alter data.',
    remediation: 'Pass values as arguments with placeholders: db.Query("... WHERE id = $1", id), or GORM db.Where("name = ?", name). Never build SQL with + or fmt.Sprintf.',
    requiresConstruction: true,
    sinks: [
      {
        // `s.db.Query(` is the usual shape, so a field on a receiver counts.
        re: /(?<!\w)(?:db|tx|conn|stmt|DB|sqlDB|database|\w*[dD][bB]|\w*Tx|\w*Conn)\s*\.\s*(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Raw|Select|Get|Queryx|QueryRowx|NamedExec|NamedQuery|MustExec|Prepare|PrepareContext)\s*\(/,
        focus: 'any',
        label: 'sink: database/sql',
      },
      { re: /\.\s*(?:Where|Order|Group|Having|Joins|Select|Pluck)\s*\(/, focus: 0, requireInFile: /gorm\.io|jinzhu\/gorm/, label: 'sink: GORM clause' },
    ],
  },
  {
    id: 'aise.go.cmdi.tainted-command',
    languages: ['go'],
    mode: 'taint',
    cwe: [78],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['os/exec'],
    title: 'Operating system command built from untrusted input',
    message:
      'Untrusted input chooses the program the server runs, or reaches a shell through sh -c, so an attacker can run commands of their own.',
    remediation: 'Run a fixed program with separate arguments, never through sh -c, and check each argument against what you expect (a hostname, a number).',
    sinks: [
      { re: /\bexec\s*\.\s*Command\s*\(/, focus: 0, label: 'sink: exec.Command' },
      { re: /\bexec\s*\.\s*CommandContext\s*\(/, focus: 1, label: 'sink: exec.CommandContext' },
      // Through a shell, every argument is part of the command line.
      { re: /\bexec\s*\.\s*Command(?:Context)?\s*\(/, focus: 'any', require: /"(?:sh|bash|\/bin\/sh|\/bin\/bash|zsh|cmd|cmd\.exe|powershell|pwsh)"/, label: 'sink: exec.Command through a shell' },
      { re: /\bsyscall\s*\.\s*Exec\s*\(/, focus: 'any', label: 'sink: syscall.Exec' },
    ],
  },
  {
    id: 'aise.go.path.tainted-path',
    languages: ['go'],
    mode: 'taint',
    cwe: [22],
    owasp: [ACCESS],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['os', 'net/http'],
    title: 'File path built from untrusted input',
    message: 'Untrusted input decides which file is opened or served, so an attacker can use ../ to reach files outside the intended folder.',
    remediation: 'Take filepath.Base of the input, join it to a fixed folder, and check the cleaned result still has that folder as its prefix. Or serve with http.FS over an fs.Sub.',
    sanitisers: [/\bfilepath\s*\.\s*Base\s*\(/, /\bpath\s*\.\s*Base\s*\(/],
    sinks: [
      {
        re: /\b(?:os|ioutil)\s*\.\s*(?:Open|OpenFile|ReadFile|Create|Remove|RemoveAll|WriteFile|ReadDir|Mkdir|MkdirAll|Stat|Lstat)\s*\(/,
        focus: 0,
        label: 'sink: os.Open',
      },
      { re: /\bhttp\s*\.\s*ServeFile\s*\(/, focus: 2, label: 'sink: http.ServeFile' },
      { re: /\b(?:c|ctx)\s*\.\s*(?:File|Attachment|SendFile|FileAttachment)\s*\(/, focus: 0, label: 'sink: framework file response' },
    ],
  },
  {
    id: 'aise.go.ssrf.tainted-url',
    languages: ['go'],
    mode: 'taint',
    cwe: [918],
    owasp: [SSRF],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['net/http'],
    title: 'Outbound request to an address from untrusted input',
    message: 'Untrusted input decides which address the server calls, which reaches internal services and cloud metadata a user cannot reach directly.',
    remediation: 'Accept an identifier rather than a URL, or parse it with url.Parse and check the host against an allow list before the request.',
    sinks: [
      { re: /\bhttp\s*\.\s*(?:Get|Post|Head|PostForm)\s*\(/, focus: 0, unless: FIXED_HOST, label: 'sink: http.Get' },
      { re: /\bhttp\s*\.\s*NewRequest\s*\(/, focus: 1, unless: FIXED_HOST, label: 'sink: http.NewRequest' },
      { re: /\bhttp\s*\.\s*NewRequestWithContext\s*\(/, focus: 2, unless: FIXED_HOST, label: 'sink: http.NewRequestWithContext' },
      { re: /(?<![\w.])(?:client|httpClient|\w*Client)\s*\.\s*(?:Get|Post|Head|PostForm)\s*\(/, focus: 0, unless: FIXED_HOST, label: 'sink: http.Client' },
    ],
  },
  {
    id: 'aise.go.xss.tainted-response',
    languages: ['go'],
    mode: 'taint',
    cwe: [79],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'high',
    impact: 'medium',
    frameworks: ['net/http', 'html/template', 'echo', 'gin'],
    title: 'Untrusted input written into the response as HTML',
    message:
      "Untrusted input is written into the response without HTML encoding, or marked as trusted HTML, so an attacker can make the page run script in another user's browser.",
    remediation: 'Render through html/template, which encodes by context, and never convert input to template.HTML. For a plain write, encode with html.EscapeString.',
    sanitisers: [/\bhtml\s*\.\s*EscapeString\s*\(/, /\btemplate\s*\.\s*HTMLEscapeString\s*\(/],
    sinks: [
      { re: new RegExp(`\\bfmt\\s*\\.\\s*Fprint(?:f|ln)?\\s*\\(\\s*${WRITER}\\s*,`), focus: 'any', label: 'sink: fmt.Fprintf(w, ...)' },
      { re: new RegExp(`(?<![\\w.])${WRITER}\\s*\\.\\s*Write\\s*\\(`), focus: 0, label: 'sink: ResponseWriter.Write' },
      { re: new RegExp(`\\bio\\s*\\.\\s*WriteString\\s*\\(\\s*${WRITER}\\s*,`), focus: 1, label: 'sink: io.WriteString' },
      { re: /\btemplate\s*\.\s*HTML\s*\(/, focus: 0, label: 'sink: template.HTML' },
      { re: /\b(?:c|ctx)\s*\.\s*HTML\s*\(/, focus: 1, label: 'sink: Echo c.HTML' },
    ],
  },
  {
    id: 'aise.go.codei.tainted-plugin',
    languages: ['go'],
    mode: 'pattern',
    skipTests: true,
    cwe: [94, 470],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['plugin', 'reflect'],
    title: 'Code or plugin chosen by untrusted input',
    message:
      'Untrusted input chooses a plugin path or a reflected call target, so an attacker can load code or invoke methods the application did not intend.',
    remediation:
      'Map the input to a fixed allow-list of plugin paths or method names. Never pass request data to plugin.Open or to reflect Call/MethodByName.',
    sinks: [
      {
        re: /\bplugin\s*\.\s*Open\s*\(\s*(?:r|req|request|c)\.(?:FormValue|PostFormValue|URL|Query|Param)\b/,
        focus: 'match',
        label: 'sink: plugin.Open(request)',
      },
      {
        re: /\bplugin\s*\.\s*Open\s*\([^;]*\+\s*\w+/,
        focus: 'match',
        label: 'sink: plugin.Open(path + var)',
      },
      {
        re: /\.(?:MethodByName|Call|CallSlice)\s*\(\s*(?:r|req|request|c)\.(?:FormValue|PostFormValue|URL|Query|Param)\b/,
        focus: 'match',
        label: 'sink: reflect MethodByName/Call(request)',
      },
    ],
  },
  {
    id: 'aise.go.trust.tainted-session',
    languages: ['go'],
    mode: 'pattern',
    skipTests: true,
    cwe: [501],
    owasp: [DESIGN],
    severity: 'low',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['gorilla/sessions', 'gin', 'echo'],
    title: 'Request data stored in the session as if it were trusted',
    message:
      'A value from the request is put into the session, where the rest of the application treats session values as trusted (checked, or set by the server). Mixing the two lets a user plant values the application relies on.',
    remediation:
      'Validate the value against what it should be before storing it in the session, and keep request data and server-decided values under separate, clearly named keys.',
    sinks: [
      {
        re: /\.Values\s*\[\s*[^\]]+\]\s*=\s*(?:r|req|request|c)\.(?:FormValue|PostFormValue|URL|Query|Param)\b/,
        focus: 'match',
        label: 'sink: session.Values = request',
      },
    ],
  },
  {
    id: 'aise.go.redirect.tainted-url',
    languages: ['go'],
    mode: 'pattern',
    skipTests: true,
    cwe: [601],
    owasp: [ACCESS],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['net/http', 'gin', 'echo'],
    title: 'Redirect to an address from untrusted input',
    message:
      'The redirect target comes from the request, so a link to this site can send users on to a lookalike page that asks for their password.',
    remediation:
      'Redirect only to a fixed path, or allow only relative paths that start with a single slash after parsing the URL.',
    sinks: [
      {
        re: /\bhttp\s*\.\s*Redirect\s*\([^;]*\b(?:r|req|request)\s*\.\s*(?:FormValue|URL|PostFormValue)\b/,
        focus: 'match',
        label: 'sink: http.Redirect from request',
      },
      {
        re: /\.(?:Redirect|RedirectPermanent)\s*\([^;]*\bc\s*\.\s*(?:Query|Param|Form)\b/,
        focus: 'match',
        label: 'sink: Gin/Echo Redirect from request',
      },
    ],
  },
  {
    id: 'aise.go.nosqli.tainted-filter',
    languages: ['go'],
    mode: 'pattern',
    skipTests: true,
    cwe: [943],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['mongo-driver'],
    title: 'NoSQL filter built from untrusted input',
    message:
      'Untrusted input is placed into a MongoDB filter (often under $where or via bson.Unmarshal on request bodies), so an attacker can change which documents match.',
    remediation:
      'Build filters with bson.D{{Key: "name", Value: value}} and typed fields. Never unmarshal request JSON straight into a filter document.',
    sinks: [
      {
        re: /\bbson\s*\.\s*(?:M|D)\s*\{[^}]*["']\$where["']/,
        focus: 'match',
        label: 'sink: bson $where',
      },
      {
        re: /\.(?:Find|FindOne|FindOneAndUpdate|UpdateOne|UpdateMany|DeleteOne|DeleteMany)\s*\([^;]*bson\s*\.\s*Unmarshal\s*\(/,
        focus: 'match',
        requireInFile: /\bgo\.mongodb\.org\/mongo-driver\b|\bmongo\s*\.\s*Collection\b/,
        label: 'sink: Find(bson.Unmarshal)',
      },
    ],
  },
  {
    id: 'aise.go.ldapi.tainted-filter',
    languages: ['go'],
    mode: 'pattern',
    skipTests: true,
    cwe: [90],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['go-ldap'],
    title: 'LDAP filter built from untrusted input',
    message:
      'Untrusted input is joined into an LDAP filter (Sprintf or +), so characters such as *, ( and ) change the query: finding every user, or logging in without the right password.',
    remediation:
      'Escape every user value with ldap.EscapeFilter before building the filter string, or map the input to a fixed allow-list of filters.',
    sinks: [
      {
        re: /\b(?:ldap\.)?NewSearchRequest\s*\([^;]*fmt\s*\.\s*Sprintf\s*\(/,
        focus: 'match',
        label: 'sink: NewSearchRequest(fmt.Sprintf)',
      },
      {
        re: /\b(?:ldap\.)?NewSearchRequest\s*\([^;]*["'][^"']*["']\s*\+\s*\w+/,
        focus: 'match',
        label: 'sink: NewSearchRequest(filter + var)',
      },
    ],
  },
  {
    id: 'aise.go.ssti.tainted-template',
    languages: ['go'],
    mode: 'pattern',
    skipTests: true,
    cwe: [1336, 94],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['text/template', 'html/template'],
    title: 'Template built from untrusted input',
    message:
      'The template text itself comes from the request. text/template and html/template can call methods on data passed in, so an attacker-controlled template can reach powerful APIs on the server.',
    remediation:
      'Keep templates in files you ship and pass user data as Execute arguments. Never Parse request bodies or query strings as template source.',
    sinks: [
      {
        re: /\.(?:Parse|ParseFS|ParseFiles)\s*\(\s*(?:r|req|request|c)\.(?:FormValue|PostFormValue|URL|Query|Param)\b/,
        focus: 'match',
        label: 'sink: template.Parse(request)',
      },
      {
        re: /\btemplate\s*\.\s*(?:New|Must)\s*\([^)]*\)\s*\.\s*Parse\s*\(\s*(?:r|req|request|c)\./,
        focus: 'match',
        label: 'sink: template.New(...).Parse(request)',
      },
    ],
  },
  {
    id: 'aise.go.xpathi.tainted-expression',
    languages: ['go'],
    mode: 'pattern',
    skipTests: true,
    cwe: [643],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['xmlquery', 'xpath', 'goxpath'],
    title: 'XPath expression built from untrusted input',
    message:
      'Untrusted input is joined into an XPath expression (xmlquery.Query/Find or goxpath.MustParse), so an attacker can change which nodes it selects and read data outside their own.',
    remediation:
      'Keep the expression fixed and bind values through the engine’s variable API, or reject anything but the characters you expect before joining.',
    sinks: [
      {
        re: /\bxmlquery\s*\.\s*(?:Query|QueryAll|Find|FindOne)\s*\([^;]*fmt\s*\.\s*Sprintf\s*\(/,
        focus: 'match',
        label: 'sink: xmlquery.Query(fmt.Sprintf)',
      },
      {
        re: /\bxmlquery\s*\.\s*(?:Query|QueryAll|Find|FindOne)\s*\([^;]*["'][^"']*["']\s*\+\s*\w+/,
        focus: 'match',
        label: 'sink: xmlquery.Query(expr + var)',
      },
      {
        re: /\bgoxpath\s*\.\s*MustParse\s*\([^;]*\+/,
        focus: 'match',
        label: 'sink: goxpath.MustParse concat',
      },
    ],
  },
];
