/**
 * Ruby rules (Phase 1b, step 3): Rails (ActiveRecord, controllers) and Sinatra.
 *
 * Ruby calls often drop their brackets (`system "ls #{dir}"`); the engine reads the rest of the
 * statement as the arguments. ERB views are not read yet and are reported as not analysed.
 * Fixtures live under test/fixtures/rules/ruby.
 */
import type { ScanRule } from './types';

const INJECTION = 'A05:2025 - Injection';
const ACCESS = 'A01:2025 - Broken Access Control';
const INTEGRITY = 'A08:2025 - Software and Data Integrity Failures';
// OWASP Top 10:2025 folded SSRF into Broken Access Control (relabelled 29 Sep 2026).
const SSRF = 'A01:2025 - Broken Access Control';
const MISCONFIG = 'A02:2025 - Security Misconfiguration';
const DESIGN = 'A06:2025 - Insecure Design';

/** A plain call, with or without brackets: `system(` or `system "`, not `obj.system`. */
const fn = (names: string) => new RegExp(`(?<![\\w.:@$])(?:${names})(?:\\s*\\(|\\s+(?=[\\w"'\`%:@$\\[]))`);

/** A method call on something: `.where(` or `.where "`. */
const method = (names: string) => new RegExp(`\\.\\s*(?:${names})(?:\\s*\\(|\\s+(?=[\\w"'\`%:@$\\[]))`);

/** A URL whose scheme and host are fixed, with input only after the first slash. */
const FIXED_HOST = /(?:\(|\s)\s*"https?:\/\/[^"/#]+\/[^"]*(?:"\s*\+|#\{)/;

/** A receiver followed by a method: `params[:name].html_safe`, `"<p>#{x}</p>".html_safe`. */
const RECEIVER = String.raw`(?:"(?:[^"\\]|\\.)*"|[\w@$:.\[\]()]+)`;

export const RUBY_RULES: readonly ScanRule[] = [
  {
    id: 'aise.ruby.sqli.tainted-sql-string',
    languages: ['ruby'],
    mode: 'taint',
    cwe: [89],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['activerecord', 'rails', 'sequel'],
    title: 'SQL query built from untrusted input',
    message: 'Untrusted input is interpolated or joined into SQL text before it runs, so an attacker can change what the query does and read or alter data.',
    remediation:
      'Pass values separately: where(name: params[:name]) or where("name = ?", params[:name]). For raw SQL use sanitize_sql_array or bind parameters with exec_query.',
    requiresConstruction: true,
    sanitisers: [/\bsanitize_sql(?:_array|_for_conditions|_like)?\b/, /\bconnection\s*\.\s*quote\s*\(/, /\bquote_string\s*\(/],
    sinks: [
      {
        re: method('where|not|find_by|find_by_sql|select|order|reorder|group|having|joins|pluck|exists\\?|delete_all|update_all|destroy_by|delete_by|calculate|from|lock'),
        focus: 0,
        label: 'sink: ActiveRecord query',
      },
      // Bare `select("#{col}")` / `where("...")` inside a model scope (implicit receiver), not only `.select(`.
      {
        re: fn('where|not|find_by|find_by_sql|select|order|reorder|group|having|joins|pluck|exists\\?|delete_all|update_all|destroy_by|delete_by|calculate|from|lock'),
        focus: 0,
        label: 'sink: ActiveRecord query',
      },
      { re: method('execute|exec_query|exec_update|exec_delete|exec_insert|select_all|select_one|select_value|select_values|select_rows'), focus: 0, label: 'sink: connection.execute' },
    ],
  },
  {
    id: 'aise.ruby.cmdi.tainted-command',
    languages: ['ruby'],
    mode: 'taint',
    cwe: [78],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['ruby'],
    title: 'Shell command built from untrusted input',
    message: 'Untrusted input reaches a shell command, so an attacker can run commands of their own on the server.',
    remediation:
      'Pass the program and each argument separately (system("ping", "-c", "1", host)), which skips the shell, or escape with Shellwords.escape. Never interpolate input into backticks or %x().',
    sanitisers: [/\bShellwords\s*\.\s*(?:escape|shellescape)\s*\(/, /\.shellescape\b/],
    sinks: [
      { re: fn('system|exec|spawn|Kernel\\.system|Kernel\\.exec|Kernel\\.spawn'), focus: 0, label: 'sink: system' },
      { re: /\b(?:IO\s*\.\s*popen|Open3\s*\.\s*(?:capture2|capture2e|capture3|popen2|popen2e|popen3|pipeline\w*))\s*\(/, focus: 0, label: 'sink: Open3' },
      { re: /`(?:[^`\\]|\\.)*`|%x(?:\([^)]*\)|\[[^\]]*\]|\{[^}]*\}|<[^>]*>|(\W)[\s\S]*?\1)/, focus: 'match', label: 'sink: backtick command' },
    ],
  },
  {
    id: 'aise.ruby.path.tainted-path',
    languages: ['ruby'],
    mode: 'taint',
    cwe: [22],
    owasp: [ACCESS],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['ruby', 'rails', 'sinatra'],
    title: 'File path built from untrusted input',
    message: 'Untrusted input decides which file is read, written or sent, so an attacker can use ../ to reach files outside the intended folder.',
    remediation: 'Take File.basename of the input, join it to a fixed folder, and check File.expand_path of the result still starts with that folder.',
    sanitisers: [/\bFile\s*\.\s*basename\s*\(/],
    sinks: [
      {
        re: /\b(?:File|IO)\s*\.\s*(?:read|open|new|write|readlines|foreach|binread|binwrite|delete|unlink|rename)(?:\s*\(|\s+(?=[\w"'@$:]))/,
        focus: 0,
        label: 'sink: File.read',
      },
      { re: /\bFileUtils\s*\.\s*(?:rm|rm_f|rm_r|rm_rf|cp|cp_r|mv|mkdir_p|touch)(?:\s*\(|\s+(?=[\w"'@$:]))/, focus: 'any', label: 'sink: FileUtils' },
      { re: /\bPathname\s*\.\s*new\s*\(/, focus: 0, requireInFile: /\.(?:read|write|open|delete|unlink|binread)\b/, label: 'sink: Pathname' },
      { re: fn('send_file|send_data_file'), focus: 0, label: 'sink: send_file' },
      { re: /\brender\b[^\n]*?\bfile:[^\n]*/, focus: 'match', label: 'sink: render file:' },
    ],
  },
  {
    id: 'aise.ruby.ssrf.tainted-url',
    languages: ['ruby'],
    mode: 'taint',
    cwe: [918],
    owasp: [SSRF],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['net/http', 'open-uri', 'httparty', 'faraday', 'rest-client'],
    title: 'Outbound request to an address from untrusted input',
    message: 'Untrusted input decides which address the server calls, which reaches internal services and cloud metadata a user cannot reach directly.',
    remediation: 'Accept an identifier rather than a URL, or parse it with URI and check the host against an allow list before the request.',
    sinks: [
      { re: /\bNet\s*::\s*HTTP\s*\.\s*(?:get|get_response|post|post_form|start|new)\s*\(/, focus: 0, unless: FIXED_HOST, label: 'sink: Net::HTTP' },
      { re: /\bURI\s*\.\s*open\s*\(|\bURI\s*\(\s*[^)]*\)\s*\.\s*open\b/, focus: 0, unless: FIXED_HOST, label: 'sink: URI.open' },
      {
        re: /\b(?:HTTParty|Faraday|RestClient|Excon|HTTP|Typhoeus)\s*\.\s*(?:get|post|put|patch|delete|head|new)(?:\s*\(|\s+(?=[\w"'@$:]))/,
        focus: 0,
        unless: FIXED_HOST,
        label: 'sink: HTTP client',
      },
    ],
  },
  {
    id: 'aise.ruby.xss.unescaped-output',
    languages: ['ruby'],
    mode: 'taint',
    cwe: [79],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'high',
    likelihood: 'high',
    impact: 'medium',
    frameworks: ['rails', 'sinatra'],
    title: 'Untrusted input marked as safe HTML',
    message:
      "Untrusted input is marked as trusted HTML or rendered as raw markup, so Rails skips its escaping and an attacker can make the page run script in another user's browser.",
    remediation: 'Let Rails escape it: drop html_safe and raw, or sanitize() it first when some markup must survive.',
    sanitisers: [/\b(?:sanitize|strip_tags|h|html_escape|escape_html|escapeHTML)\s*\(/, /\bERB\s*::\s*Util\s*\.\s*html_escape\b/, /\bCGI\s*\.\s*escapeHTML\b/, /\bRack\s*::\s*Utils\s*\.\s*escape_html\b/],
    sinks: [
      { re: new RegExp(`${RECEIVER}\\.html_safe\\b`), focus: 'match', label: 'sink: html_safe' },
      { re: fn('raw'), focus: 0, label: 'sink: raw' },
      { re: /\brender\b[^\n]*?\b(?:html|body):[^\n]*/, focus: 'match', label: 'sink: render html:' },
    ],
  },
  {
    id: 'aise.ruby.codei.tainted-code',
    languages: ['ruby'],
    mode: 'taint',
    cwe: [94, 95, 470],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['ruby', 'rails'],
    title: 'Code, class or method chosen by untrusted input',
    message: 'Untrusted input is run as Ruby, rendered as a template, or picks the class or method that runs, so an attacker can run code as the application.',
    remediation: 'Map the input to a fixed list of classes, methods or templates; never eval it, constantize it or pass it to send.',
    sinks: [
      { re: fn('eval|instance_eval|class_eval|module_eval|instance_exec'), focus: 0, label: 'sink: eval' },
      { re: method('send|public_send|__send__|try|method'), focus: 0, label: 'sink: send' },
      { re: new RegExp(`${RECEIVER}\\.(?:constantize|safe_constantize)\\b`), focus: 'match', label: 'sink: constantize' },
      { re: /\brender\b[^\n]*?\binline:[^\n]*/, focus: 'match', label: 'sink: render inline:' },
    ],
  },
  {
    id: 'aise.ruby.deserialize.tainted-load',
    languages: ['ruby'],
    mode: 'taint',
    cwe: [502],
    owasp: [INTEGRITY],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['ruby', 'psych', 'oj'],
    title: 'Untrusted data loaded in a way that can build any object',
    message: 'Untrusted data is loaded with Marshal or an unsafe YAML load, which builds arbitrary objects; a crafted payload runs code as the application.',
    remediation: 'Use JSON.parse, or YAML.safe_load with a list of permitted classes. Never Marshal.load data from outside.',
    sinks: [
      { re: /\bMarshal\s*\.\s*(?:load|restore)\s*\(/, focus: 0, label: 'sink: Marshal.load' },
      { re: /\b(?:YAML|Psych)\s*\.\s*(?:load|unsafe_load|load_documents|unsafe_load_file)\s*\(/, focus: 0, label: 'sink: YAML.load' },
      { re: /\bOj\s*\.\s*(?:load|object_load)\s*\(/, focus: 0, unless: /mode:\s*:(?:strict|compat|json|null)/, label: 'sink: Oj.load' },
    ],
  },
  {
    id: 'aise.ruby.xxe.entity-substitution',
    languages: ['ruby'],
    mode: 'pattern',
    cwe: [611],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['nokogiri'],
    title: 'XML parsed with entity substitution switched on',
    message: 'Nokogiri is told to substitute entities or load external DTDs, so a crafted document can read local files or make the server call other hosts.',
    remediation: 'Parse with the default options (no NOENT, no DTDLOAD). Nokogiri is safe by default; these flags turn that off.',
    sinks: [{ re: /\bnoent\b|\bNOENT\b|\bdtdload\b|\bDTDLOAD\b/, focus: 'match', label: 'sink: Nokogiri NOENT' }],
  },
  {
    id: 'aise.ruby.trust.tainted-session',
    languages: ['ruby'],
    mode: 'pattern',
    skipTests: true,
    cwe: [501],
    owasp: [DESIGN],
    severity: 'low',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['rails', 'sinatra'],
    title: 'Request data stored in the session as if it were trusted',
    message:
      'A value from the request is put into the session, where the rest of the application treats session values as trusted (checked, or set by the server). Mixing the two lets a user plant values the application relies on.',
    remediation:
      'Validate the value against what it should be before storing it in the session, and keep request data and server-decided values under separate, clearly named keys.',
    sinks: [
      {
        re: /\bsession\s*\[\s*[^\]]+\]\s*=\s*(?:params|request)\b/,
        focus: 'match',
        label: 'sink: session[key] = params',
      },
    ],
  },
  {
    id: 'aise.ruby.nosqli.tainted-filter',
    languages: ['ruby'],
    mode: 'pattern',
    skipTests: true,
    cwe: [943],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['mongo', 'mongoid'],
    title: 'NoSQL filter built from untrusted input',
    message:
      'Untrusted input is merged into a MongoDB query (often via JSON.parse or operator keys), so an attacker can change which documents match with operators such as $ne and $where.',
    remediation:
      'Build criteria with fixed keys and typed values. Never JSON.parse request bodies into find/where queries.',
    sinks: [
      {
        re: /\.(?:find|find_one|find_one_and_update|update_one|update_many|delete_one|delete_many)\s*\(\s*JSON\.parse\s*\(/,
        focus: 'match',
        requireInFile: /\bMongo::|Mongoid\b|\bMongo::Collection\b/,
        label: 'sink: Mongo find(JSON.parse)',
      },
      {
        re: /\.(?:where|find)\s*\(\s*(?::?\$where|["']\$where["'])\s*=>/,
        focus: 'match',
        label: 'sink: Mongo $where',
      },
    ],
  },
  {
    id: 'aise.ruby.ssti.tainted-template',
    languages: ['ruby'],
    mode: 'pattern',
    skipTests: true,
    cwe: [1336, 94],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['erb', 'liquid', 'slim', 'haml'],
    title: 'Template built from untrusted input',
    message:
      'The template text itself comes from the request, and ERB/Liquid can evaluate Ruby when not sandboxed, so an attacker can write a template that runs code on the server.',
    remediation:
      'Keep templates in files you ship and pass user data as locals. For user-editable templates use Liquid with a strict environment, never ERB.result on request bodies.',
    sinks: [
      {
        re: /\bERB\s*\.\s*new\s*\(\s*(?:params|request|body|template)\b/,
        focus: 'match',
        label: 'sink: ERB.new(params)',
      },
      {
        re: /\bERB\s*\.\s*new\s*\(\s*\$/,
        focus: 'match',
        label: 'sink: ERB.new($var)',
      },
      {
        re: /\bLiquid\s*::\s*Template\s*\.\s*parse\s*\(\s*(?:params|request|body)\b/,
        focus: 'match',
        label: 'sink: Liquid::Template.parse(params)',
      },
    ],
  },
  {
    id: 'aise.ruby.ldapi.tainted-filter',
    languages: ['ruby'],
    mode: 'pattern',
    skipTests: true,
    cwe: [90],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['net-ldap', 'ldap'],
    title: 'LDAP filter built from untrusted input',
    message:
      'Untrusted input is interpolated into an LDAP filter, so characters such as *, ( and ) change the query: finding every user, or logging in without the right password.',
    remediation:
      'Escape filter values (Net::LDAP::Filter.escape) or build filters with Filter.eq / Filter.construct from fixed attributes.',
    sinks: [
      {
        re: /\b(?:filter|Filter)\s*(?::|=)\s*(?:["'][^"']*#\{|%\{|%Q\{)/,
        focus: 'match',
        requireInFile: /\bNet::LDAP\b|\bLDAP\b|\.search\b/,
        label: 'sink: LDAP filter interpolate',
      },
      {
        re: /\.search\s*\([^\)]*filter:\s*["'][^"']*#\{/,
        focus: 'match',
        label: 'sink: LDAP search filter: interpolate',
      },
    ],
  },
  {
    id: 'aise.ruby.xpathi.tainted-expression',
    languages: ['ruby'],
    mode: 'pattern',
    skipTests: true,
    cwe: [643],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['nokogiri', 'rexml'],
    title: 'XPath expression built from untrusted input',
    message:
      'Untrusted input is interpolated into an XPath expression, so an attacker can change which nodes it selects and read data outside their own.',
    remediation:
      'Build the expression from fixed fragments and pass values as XPath variables, or reject anything but the characters you expect before interpolating.',
    sinks: [
      {
        re: /\.(?:xpath|at_xpath)\s*\([^)]*#\{/,
        focus: 'match',
        label: 'sink: xpath interpolate',
      },
      {
        re: /\.(?:xpath|at_xpath)\s*\(\s*%\{/,
        focus: 'match',
        label: 'sink: xpath %{}',
      },
    ],
  },
  {
    id: 'aise.ruby.redirect.tainted-url',
    languages: ['ruby'],
    mode: 'taint',
    strictNames: true,
    cwe: [601],
    owasp: [ACCESS],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['rails', 'sinatra'],
    title: 'Redirect to an address from untrusted input',
    message:
      'The redirect target comes from the request, so a link to this site can send users on to a lookalike page that asks for their password.',
    remediation:
      'Use redirect_to only with a path you choose, or allow only relative paths (start_with?("/")). Prefer redirect_to controller/action hashes over raw URLs.',
    sinks: [
      {
        re: /\bredirect_to(?:\s|\()/,
        focus: 'any',
        unless: /redirect_to\s+(?:\(?\s*)?(?:['"]\/(?!\/)|action:|controller:|root_path|root_url)/,
        unlessGuardedBy: /allowed_host|safe_url|start_with\?\s*\(\s*["']\//,
        label: 'sink: redirect_to',
      },
      {
        re: /\bredirect\s+(?:\(?\s*)?(?:params|request|url|uri|to)\b/,
        focus: 'any',
        unlessGuardedBy: /allowed_host|safe_url|start_with\?\s*\(\s*["']\//,
        label: 'sink: redirect params',
      },
    ],
  },
];
