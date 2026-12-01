/**
 * Our own rule pack (Phase 1, WP-1.2).
 *
 * Written here rather than taken from a public library: the well-known rule sets are licensed for
 * internal use only, and generic rules are tuned for recall across every codebase rather than for
 * precision on the frameworks our customers actually use. Each rule below is measured on the
 * benchmark corpus and has fixtures that must fire and fixtures that must not.
 */
import type { ScanRule } from './types';
import { JAVA_RULES } from './java';
import { CSHARP_RULES } from './csharp';
import { PHP_RULES } from './php';
import { GO_RULES } from './go';
import { RUBY_RULES } from './ruby';
import { GENERIC_RULES } from './generic';
import { SCRIPT_FRAMEWORK_RULES } from './script-frameworks';
import { CRYPTO_RULES } from './crypto';
import { WEB_CONFIG_RULES } from './web-config';
import { INJECTION_MORE_RULES } from './injection-more';
import { AI_SECURITY_RULES } from './aiSecurity';

const INJECTION = 'A05:2025 - Injection';
const ACCESS = 'A01:2025 - Broken Access Control';
const INTEGRITY = 'A08:2025 - Software and Data Integrity Failures';
const MISCONFIG = 'A02:2025 - Security Misconfiguration';
// OWASP Top 10:2025 folded SSRF into Broken Access Control (relabelled 29 Sep 2026).
const SSRF = 'A01:2025 - Broken Access Control';

export const PYTHON_RULES: readonly ScanRule[] = [
  {
    id: 'aise.python.sqli.tainted-sql-string',
    languages: ['python'],
    mode: 'taint',
    cwe: [89],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['flask', 'django', 'fastapi', 'sqlalchemy', 'dbapi'],
    title: 'SQL query built from untrusted input',
    message:
      'Untrusted input reaches a SQL query that is built with string operations, so an attacker can change what the query does.',
    remediation: 'Pass values as bound parameters: cursor.execute(sql, params), or text("... :name") with a parameters dict.',
    requiresConstruction: true,
    sinks: [
      { re: /\b[\w.]*\bexecute\s*\(/, focus: 0, label: 'sink: cursor.execute' },
      { re: /\b[\w.]*\bexecutemany\s*\(/, focus: 0, label: 'sink: cursor.executemany' },
      { re: /\b[\w.]*\bexecutescript\s*\(/, focus: 0, label: 'sink: cursor.executescript' },
      { re: /\bsqlalchemy\.text\s*\(|\btext\s*\(/, focus: 0, label: 'sink: sqlalchemy.text' },
      { re: /\b[\w.]*objects\.raw\s*\(/, focus: 0, label: 'sink: Model.objects.raw' },
      { re: /\.extra\s*\(/, focus: 'any', label: 'sink: QuerySet.extra' },
      { re: /\bRawSQL\s*\(/, focus: 0, label: 'sink: RawSQL' },
    ],
  },
  {
    id: 'aise.python.cmdi.tainted-command',
    languages: ['python'],
    mode: 'taint',
    cwe: [78],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['stdlib', 'subprocess'],
    title: 'Shell command built from untrusted input',
    message: 'Untrusted input reaches a shell command, so an attacker can run commands of their own on the server.',
    remediation: 'Pass an argument list instead of a command string, and leave shell=False; use shlex.quote if a shell is unavoidable.',
    sinks: [
      { re: /\bos\.system\s*\(/, focus: 0, label: 'sink: os.system' },
      { re: /\bos\.popen\s*\(/, focus: 0, label: 'sink: os.popen' },
      { re: /\bsubprocess\.(?:run|call|check_output|check_call|Popen)\s*\(/, focus: 0, require: /shell\s*=\s*True/, label: 'sink: subprocess with shell=True' },
      { re: /\bcommands\.getoutput\s*\(/, focus: 0, label: 'sink: commands.getoutput' },
    ],
  },
  {
    id: 'aise.python.path.tainted-path',
    languages: ['python'],
    mode: 'taint',
    cwe: [22],
    owasp: [ACCESS],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['flask', 'django', 'stdlib'],
    title: 'File path built from untrusted input',
    message: 'Untrusted input decides which file is opened, so an attacker can reach files outside the intended folder.',
    remediation: 'Resolve the path and check it is inside the intended folder, or look the file up by an identifier you control.',
    sinks: [
      { re: /\bopen\s*\(/, focus: 0, label: 'sink: open' },
      { re: /\bsend_file\s*\(/, focus: 0, label: 'sink: send_file' },
      { re: /\bos\.remove\s*\(/, focus: 0, label: 'sink: os.remove' },
      { re: /\bshutil\.(?:copy|move|rmtree)\s*\(/, focus: 0, label: 'sink: shutil' },
    ],
  },
  {
    id: 'aise.python.ssrf.tainted-url',
    languages: ['python'],
    mode: 'taint',
    cwe: [918],
    owasp: [SSRF],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['requests', 'httpx', 'urllib'],
    title: 'Outbound request to an address from untrusted input',
    message: 'Untrusted input decides which address the server calls, which reaches internal services a user cannot reach directly.',
    remediation: 'Accept an identifier rather than a URL, or check the resolved address against an allow list before the request.',
    sinks: [
      { re: /\brequests\.(?:get|post|put|patch|delete|head|request)\s*\(/, focus: 0, label: 'sink: requests' },
      { re: /\bhttpx\.(?:get|post|put|patch|delete|stream)\s*\(/, focus: 0, label: 'sink: httpx' },
      { re: /\burllib\.request\.urlopen\s*\(/, focus: 0, label: 'sink: urlopen' },
    ],
  },
  {
    id: 'aise.python.deserialize.unsafe-load',
    languages: ['python'],
    mode: 'pattern',
    cwe: [502],
    owasp: [INTEGRITY],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['stdlib', 'pyyaml'],
    title: 'Data loaded in a way that can run code',
    message: 'This way of loading data can build arbitrary objects, so a crafted payload runs code as the application.',
    remediation: 'Use yaml.safe_load, or a data format that cannot carry code, and never unpickle data that arrived from outside.',
    sinks: [
      { re: /\bpickle\.loads?\s*\(/, focus: 0, label: 'sink: pickle.load' },
      { re: /\bcPickle\.loads?\s*\(/, focus: 0, label: 'sink: cPickle.load' },
      { re: /\byaml\.load\s*\(/, focus: 0, unless: /Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe)Loader/, label: 'sink: yaml.load' },
      { re: /\bmarshal\.loads?\s*\(/, focus: 0, label: 'sink: marshal.load' },
    ],
  },
  {
    id: 'aise.python.ssti.tainted-template',
    strictNames: true,
    languages: ['python'],
    mode: 'taint',
    cwe: [1336],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['flask', 'jinja2', 'django', 'mako'],
    title: 'Template built from untrusted input',
    message:
      'Untrusted input becomes the template itself rather than a value in it, so an attacker can write template expressions that read secrets or run code on the server.',
    remediation: 'Keep templates fixed and pass input as a variable: render_template_string("Hello {{ name }}", name=name).',
    sinks: [
      { re: /\brender_template_string\s*\(/, focus: 0, label: 'sink: render_template_string' },
      { re: /(?<![\w.])(?:jinja2\.|mako\.template\.|django\.template\.)?Template\s*\(/, focus: 0, label: 'sink: Template' },
      { re: /\.from_string\s*\(/, focus: 0, label: 'sink: Environment.from_string' },
    ],
  },
  {
    id: 'aise.python.xss.unescaped-markup',
    strictNames: true,
    languages: ['python'],
    mode: 'taint',
    cwe: [79],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'high',
    likelihood: 'high',
    impact: 'medium',
    frameworks: ['django', 'flask', 'markupsafe'],
    title: 'Untrusted input marked as safe HTML',
    message:
      "Untrusted input is marked as trusted markup, so the template engine skips its escaping and an attacker can make the page run script in another user's browser.",
    remediation: 'Let the template escape it. When some HTML must be built, use format_html with the input as an argument, or escape() it first.',
    sanitisers: [/\bescape\s*\(/, /\bbleach\.clean\s*\(/, /\bformat_html\s*\(/],
    sinks: [
      { re: /\bmark_safe\s*\(/, focus: 0, label: 'sink: mark_safe' },
      { re: /(?<![\w.])(?:markupsafe\.)?Markup\s*\(/, focus: 0, label: 'sink: Markup' },
      { re: /(?<![\w.])SafeString\s*\(/, focus: 0, label: 'sink: SafeString' },
    ],
  },

  // ---------------------------------------------------------------- coverage wave 2 (29 Sep 2026)
  // Fixtures: test/fixtures/rules/python/wave2.py.
  {
    id: 'aise.python.codei.tainted-eval',
    languages: ['python'],
    mode: 'taint',
    strictNames: true,
    cwe: [95, 94],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['python'],
    title: 'Untrusted input run as Python code',
    message: 'eval, exec and compile run whatever text they are given as Python, so request data reaching them lets an attacker run any code as the application.',
    remediation: 'Parse the data instead of running it: ast.literal_eval for Python literals, json.loads for JSON, a small parser or a lookup table for expressions.',
    sanitisers: [/\bast\s*\.\s*literal_eval\s*\(/],
    sinks: [
      { re: /(?<![\w.])(?:eval|exec)\s*\(/, focus: 0, label: 'sink: eval' },
      { re: /(?<![\w.])compile\s*\(/, focus: 0, label: 'sink: compile' },
      { re: /(?<![\w.])__import__\s*\(|\bimportlib\s*\.\s*import_module\s*\(/, focus: 0, cwe: [470], label: 'sink: import by name' },
    ],
  },
  {
    id: 'aise.python.ldapi.tainted-filter',
    languages: ['python'],
    mode: 'taint',
    strictNames: true,
    requiresConstruction: true,
    cwe: [90],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['python-ldap', 'ldap3'],
    title: 'LDAP filter built from untrusted input',
    message: 'Untrusted input is joined into an LDAP filter, so characters such as *, ( and ) change the query: finding every user, or signing in without the right password.',
    remediation: 'Escape the value with ldap.filter.escape_filter_chars (python-ldap) or ldap3.utils.conv.escape_filter_chars before it is joined into the filter.',
    sanitisers: [/\bescape_filter_chars\s*\(/],
    sinks: [
      { re: /\.\s*search(?:_s|_st|_ext|_ext_s)?\s*\(/, focus: 2, requireInFile: /^\s*(?:import\s+ldap\b|from\s+ldap\b)/m, label: 'sink: ldap search filter' },
      { re: /\.\s*search\s*\(/, focus: 1, requireInFile: /\bldap3\b/, label: 'sink: ldap3 search filter' },
    ],
  },
  {
    id: 'aise.python.xpathi.tainted-expression',
    languages: ['python'],
    mode: 'taint',
    strictNames: true,
    requiresConstruction: true,
    cwe: [643],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['lxml'],
    title: 'XPath expression built from untrusted input',
    message: "Untrusted input is joined into an XPath expression, so a value such as ' or '1'='1 changes which nodes match and can read data the query was meant to hide.",
    remediation: 'Pass the value as an XPath variable: tree.xpath("//user[@name=$name]", name=value).',
    sinks: [
      { re: /\.\s*xpath\s*\(/, focus: 0, label: 'sink: lxml xpath' },
      { re: /\betree\s*\.\s*XPath\s*\(/, focus: 0, label: 'sink: etree.XPath' },
    ],
  },
  {
    id: 'aise.python.nosqli.tainted-filter',
    languages: ['python'],
    mode: 'taint',
    strictNames: true,
    requiresRawValue: true,
    cwe: [943],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['pymongo', 'motor', 'mongoengine'],
    title: 'Database filter taken straight from the request',
    message:
      'A request value that can still be a dictionary becomes the MongoDB filter, so a body such as {"password": {"$ne": ""}} matches every document, and $where runs JavaScript in the database.',
    remediation: 'Build the filter yourself from typed values (str(), int(), a pydantic model), and never pass request JSON or a $where string to the query.',
    sanitisers: [/(?<![\w.])(?:str|int|float|bool)\s*\(/],
    sinks: [
      {
        re: /\.\s*(?:find|find_one|find_one_and_update|find_one_and_delete|update_one|update_many|delete_one|delete_many|count_documents|replace_one)\s*\(/,
        focus: 0,
        requireInFile: /\bpymongo\b|\bmotor\b|\bMongoClient\b|\bmongoengine\b/,
        label: 'sink: pymongo filter',
      },
    ],
  },
  {
    id: 'aise.python.redirect.tainted-url',
    languages: ['python'],
    mode: 'taint',
    strictNames: true,
    cwe: [601],
    owasp: [ACCESS],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['flask', 'django', 'fastapi', 'starlette'],
    title: 'Redirect to an address from untrusted input',
    message: 'The redirect target comes from the request, so a link to this site can send users on to a lookalike page that asks for their password.',
    remediation: 'Redirect only to paths on this site: check with url_has_allowed_host_and_scheme (Django) or that the value starts with a single "/", or map a key to a known URL (url_for).',
    sanitisers: [/\burl_for\s*\(/, /\breverse\s*\(/],
    sinks: [
      { re: /(?<![\w.])redirect\s*\(/, focus: 0, unless: /redirect\s*\(\s*[fFrRuU]?["'](?:\/(?!\/)|[\w-]+\/)/, unlessGuardedBy: /url_has_allowed_host_and_scheme|is_safe_url|startswith\s*\(\s*["']\//, label: 'sink: redirect' },
      { re: /\b(?:HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse)\s*\(/, focus: 0, unlessGuardedBy: /url_has_allowed_host_and_scheme|is_safe_url|startswith\s*\(\s*["']\//, label: 'sink: HttpResponseRedirect' },
    ],
  },
  {
    id: 'aise.python.trust.tainted-session',
    languages: ['python'],
    mode: 'taint',
    strictNames: true,
    cwe: [501],
    owasp: ['A06:2025 - Insecure Design'],
    severity: 'low',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['flask', 'django'],
    title: 'Request data stored in the session as if it were trusted',
    message: 'A value from the request is put into the session, where the rest of the application treats session values as trusted (checked, or set by the server). Mixing the two lets a user plant values the application relies on.',
    remediation: 'Validate the value against what it should be before storing it in the session, and keep request data and server-decided values under separate, clearly named keys.',
    sinks: [{ re: /\b(?:session|request\s*\.\s*session)\s*\[[^\]]+\]\s*=(?!=)/, focus: 'rhs', label: 'sink: session[key] = value' }],
  },
  {
    id: 'aise.python.xxe.entity-resolution',
    languages: ['python'],
    mode: 'pattern',
    cwe: [611],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['lxml', 'xml.sax'],
    title: 'XML parsed with external entities switched on',
    message: 'The parser is told to resolve external entities, so an uploaded XML document can read files from the server or make it fetch internal addresses.',
    remediation: 'Leave entity resolution off (lxml XMLParser(resolve_entities=False, no_network=True)), or parse untrusted XML with defusedxml.',
    sinks: [
      { re: /\bXMLParser\s*\([^)]*\bresolve_entities\s*=\s*True\b/, focus: 'match', label: 'sink: XMLParser(resolve_entities=True)' },
      { re: /\.\s*setFeature\s*\(\s*(?:\w+\s*\.\s*)?feature_external_(?:ges|pes)\s*,\s*(?:True|1)\s*\)/, focus: 'match', label: 'sink: feature_external_ges on' },
    ],
  },
];

/** A module that runs processes: where a bare `exec(...)` is a shell command. */
const PROCESS_LIBRARY = /\bchild_process\b|['"]shelljs['"]|['"]execa['"]|['"]cross-spawn['"]/;

/** A path checked before use: refused if it holds a slash or `..`, or cut down to its base name. */
const PATH_GUARD = /!\s*[\w$.?]+\s*\.\s*includes\s*\(\s*['"`](?:\/|\.\.|\\\\)['"`]\s*\)|\.indexOf\s*\(\s*['"`]\.\.['"`]\s*\)\s*===?\s*-1|!\s*\/[^/]*\\\.\\\.[^/]*\/\s*\.test\s*\(|\bisPathInside\s*\(|\.startsWith\s*\(\s*(?:path\.resolve|root|base|dir)/;

export const SCRIPT_RULES: readonly ScanRule[] = [
  {
    id: 'aise.javascript.sqli.tainted-sql-string',
    languages: ['js', 'jsx', 'ts', 'tsx'],
    mode: 'taint',
    cwe: [89],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['express', 'nestjs', 'knex', 'sequelize', 'pg', 'mysql'],
    title: 'SQL query built from untrusted input',
    message: 'Untrusted input reaches a SQL query that is built by joining strings, so an attacker can change what the query does.',
    remediation: 'Pass values as parameters: db.query("... WHERE id = $1", [id]), or use the query builder rather than string building.',
    requiresConstruction: true,
    sinks: [
      { re: /\b[\w.]*\bquery\s*\(/, focus: 0, label: 'sink: db.query' },
      { re: /\b[\w.]*\bexecute\s*\(/, focus: 0, label: 'sink: execute' },
      { re: /\bsequelize\.query\s*\(/, focus: 0, label: 'sink: sequelize.query' },
      { re: /\bknex\.raw\s*\(/, focus: 0, label: 'sink: knex.raw' },
    ],
  },
  {
    id: 'aise.javascript.nosqli.tainted-filter',
    languages: ['js', 'jsx', 'ts', 'tsx'],
    mode: 'taint',
    cwe: [943],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['mongodb', 'mongoose', 'express'],
    title: 'Database filter taken straight from the request',
    message:
      'The whole filter comes from the request, so an attacker can send operators such as $ne or $gt and read records that are not theirs.',
    remediation: 'Build the filter in code and take only the values from the request, converting each to the type you expect.',
    requiresRawValue: true,
    sanitisers: [
      /\bString\s*\(/,
      /\bNumber\s*\(/,
      // The forms SPECTRA's own NoSQL fixes write (packages/fix-adapters strategies/nosql.ts): a helper
      // that drops or rejects $ keys and nested objects, or the same filter inline (approved 4 Oct 2026).
      /\bsanitizeMongoFilter\s*\(/,
      /\brejectMongoOperators\s*\(/,
      /\bObject\.fromEntries\s*\(\s*Object\.entries\s*\([^)]*\)\s*\.filter\s*\(\s*\(\s*\[\s*k\s*,\s*v\s*\]\s*\)\s*=>\s*!k\.startsWith\(\s*'\$'\s*\)/,
    ],
    sinks: [
      {
        re: /\b[\w.]*\b(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments)\s*\(/,
        focus: 0,
        // Not a MongoDB filter: Sequelize (`{ where: ..., include: [...] }`, which ignores `$` strings),
        // or Array.prototype.find with a callback. A `$where` string is the where-expression rule's.
        unless: /^[\w$.]*\(\s*\{\s*(?:where|include|attributes)\s*:|^[\w$.]*\(\s*(?:async\s+)?(?:\([^()]*\)|[\w$]+)\s*=>|^[\w$.]*\(\s*function\b|\$where\s*:/,
        label: 'sink: collection query',
      },
      {
        // MongoDB's `update(filter, change)`; one object (`user.update({ role })`) is an ORM saving values.
        re: /\b[\w.]*\bupdate\s*\(/,
        focus: 0,
        // Comments may sit between the arguments: `update( // note\n { _id: id }, // note\n { $set: ... })`.
        require: /^[\w$.]*\((?:\s|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*\{[\s\S]*?\}\s*,(?:\s|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*\{/,
        unless: /\{\s*where\s*:/,
        label: 'sink: collection update',
      },
    ],
  },
  {
    id: 'aise.javascript.cmdi.tainted-command',
    languages: ['js', 'jsx', 'ts', 'tsx'],
    mode: 'taint',
    cwe: [78],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['node', 'express'],
    title: 'Shell command built from untrusted input',
    message: 'Untrusted input reaches a shell command, so an attacker can run commands of their own on the server.',
    remediation: 'Use execFile or spawn with an argument array, and never pass user input through a shell string.',
    // `exec` is also a database helper and RegExp.prototype.exec: a shell command needs a process
    // library in the file.
    sinks: [
      { re: /(?<!\/[gimsuy]*\.)\b(?:child_process\.)?exec(?:Sync)?\s*\(/, focus: 0, requireInFile: PROCESS_LIBRARY, label: 'sink: exec' },
      { re: /\b(?:child_process\.)?spawn(?:Sync)?\s*\(/, focus: 0, require: /shell\s*:\s*true/, requireInFile: PROCESS_LIBRARY, label: 'sink: spawn with a shell' },
    ],
  },
  {
    id: 'aise.javascript.xss.tainted-html',
    languages: ['js', 'jsx', 'ts', 'tsx'],
    mode: 'taint',
    cwe: [79],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'high',
    likelihood: 'high',
    impact: 'medium',
    frameworks: ['react', 'angular', 'dom'],
    title: 'Untrusted HTML rendered as HTML',
    message: 'Untrusted input is rendered as markup rather than text, so an attacker can run script in another user\'s browser.',
    remediation: 'Render it as text, or sanitise it with a library such as DOMPurify before it becomes HTML.',
    sinks: [
      { re: /\.innerHTML\s*=(?!=)/, focus: 'rhs', label: 'sink: innerHTML' },
      { re: /\.outerHTML\s*=(?!=)/, focus: 'rhs', label: 'sink: outerHTML' },
      { re: /\bdocument\.write(?:ln)?\s*\(/, focus: 0, label: 'sink: document.write' },
    ],
  },
  {
    id: 'aise.javascript.xss.unsanitised-html-sink',
    languages: ['js', 'jsx', 'ts', 'tsx'],
    mode: 'pattern',
    cwe: [79],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['react', 'angular', 'dom'],
    title: 'Value rendered as HTML without sanitising it',
    message:
      'This renders a value as markup rather than text. Whatever reaches it, from a prop, a parameter or an API, becomes part of the page, so a script tag in that value runs.',
    remediation: 'Render the value as text, or sanitise it with a library such as DOMPurify at the point where it becomes HTML.',
    requiresDynamicValue: true,
    sinks: [
      { re: /dangerouslySetInnerHTML\s*=\s*\{/, focus: 'rhs', label: 'sink: dangerouslySetInnerHTML' },
      { re: /\bbypassSecurityTrustHtml\s*\(/, focus: 0, label: 'sink: bypassSecurityTrustHtml' },
      { re: /\.innerHTML\s*=(?!=)/, focus: 'rhs', label: 'sink: innerHTML' },
      { re: /\.outerHTML\s*=(?!=)/, focus: 'rhs', label: 'sink: outerHTML' },
      { re: /\bdocument\s*\.\s*write(?:ln)?\s*\(/, focus: 0, label: 'sink: document.write' },
      { re: /\.insertAdjacentHTML\s*\(/, focus: 1, label: 'sink: insertAdjacentHTML' },
    ],
  },
  {
    id: 'aise.javascript.path.tainted-path',
    languages: ['js', 'jsx', 'ts', 'tsx'],
    mode: 'taint',
    cwe: [22],
    owasp: [ACCESS],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['node', 'express'],
    title: 'File path built from untrusted input',
    message: 'Untrusted input decides which file is read or sent, so an attacker can reach files outside the intended folder.',
    remediation: 'Resolve the path and check it is inside the intended folder, or look the file up by an identifier you control.',
    sinks: [
      { re: /\bfs\.(?:readFile|readFileSync|createReadStream|unlink|unlinkSync|writeFile|writeFileSync)\s*\(/, focus: 0, unlessGuardedBy: PATH_GUARD, label: 'sink: fs' },
      { re: /\bres\.sendFile\s*\(/, focus: 0, unlessGuardedBy: PATH_GUARD, label: 'sink: res.sendFile' },
    ],
  },
  {
    id: 'aise.javascript.ssrf.tainted-url',
    languages: ['js', 'jsx', 'ts', 'tsx'],
    mode: 'taint',
    cwe: [918],
    owasp: [SSRF],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['node', 'axios', 'express'],
    title: 'Outbound request to an address from untrusted input',
    message: 'Untrusted input decides which address the server calls, which reaches internal services a user cannot reach directly.',
    remediation: 'Accept an identifier rather than a URL, or check the resolved address against an allow list before the request.',
    sinks: [
      { re: /\bfetch\s*\(/, focus: 0, label: 'sink: fetch' },
      { re: /\baxios\.(?:get|post|put|patch|delete|request)\s*\(/, focus: 0, label: 'sink: axios' },
      { re: /\bhttps?\.(?:get|request)\s*\(/, focus: 0, label: 'sink: http.request' },
    ],
  },
  {
    id: 'aise.javascript.eval.tainted-code',
    languages: ['js', 'jsx', 'ts', 'tsx'],
    mode: 'pattern',
    cwe: [95],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['node', 'browser'],
    title: 'Code built at runtime and run',
    message: 'This runs text as code, so anything that reaches it can run as the application.',
    remediation: 'Replace it with a lookup, a parser, or JSON.parse; there is almost always a way that does not run text as code.',
    sinks: [
      { re: /\beval\s*\(/, focus: 0, label: 'sink: eval' },
      { re: /\bnew Function\s*\(/, focus: 0, label: 'sink: new Function' },
      { re: /\bvm\.runInNewContext\s*\(/, focus: 0, label: 'sink: vm.runInNewContext' },
    ],
  },
];

/** Open redirects: added with the deeper JavaScript and TypeScript coverage in Phase 1b. */
export const SCRIPT_REDIRECT_RULE: ScanRule = {
  id: 'aise.javascript.redirect.tainted-url',
    strictNames: true,
  languages: ['js', 'jsx', 'ts', 'tsx'],
  mode: 'taint',
  cwe: [601],
  owasp: [ACCESS],
  severity: 'medium',
  confidence: 'medium',
  likelihood: 'medium',
  impact: 'medium',
  frameworks: ['express', 'koa', 'fastify', 'nestjs', 'dom'],
  title: 'Redirect to an address from untrusted input',
  message: 'Untrusted input decides where the user is sent, so a link on your domain can forward people to a phishing page that looks like yours.',
  remediation: 'Redirect to a path you choose, or check the target against an allow list of hosts, or only accept relative paths that start with a single slash.',
  // A fixed path in front (`'/login?next=' + x`) keeps the user on this site.
  sinks: [
    { re: /\b(?:res|response|reply)\.redirect\s*\(/, focus: 'any', unless: /redirect\s*\(\s*(?:\d+\s*,\s*)?['"`]\/(?!\/)/, label: 'sink: res.redirect' },
    { re: /\bctx\.redirect\s*\(/, focus: 0, unless: /redirect\s*\(\s*['"`]\/(?!\/)/, label: 'sink: ctx.redirect' },
    { re: /\b(?:window|document)\.location(?:\.href)?\s*=(?!=)|(?<![\w.])location\.href\s*=(?!=)/, focus: 'rhs', label: 'sink: location' },
    { re: /\blocation\.(?:assign|replace)\s*\(/, focus: 0, label: 'sink: location.assign' },
  ],
};

export const ALL_RULES: readonly ScanRule[] = [...PYTHON_RULES, ...SCRIPT_RULES, SCRIPT_REDIRECT_RULE, ...SCRIPT_FRAMEWORK_RULES, ...JAVA_RULES, ...CSHARP_RULES, ...PHP_RULES, ...GO_RULES, ...RUBY_RULES, ...GENERIC_RULES, ...CRYPTO_RULES, ...WEB_CONFIG_RULES, ...INJECTION_MORE_RULES, ...AI_SECURITY_RULES];

export function rulesFor(language: string): readonly ScanRule[] {
  return ALL_RULES.filter((rule) => (rule.languages as readonly string[]).includes(language));
}
