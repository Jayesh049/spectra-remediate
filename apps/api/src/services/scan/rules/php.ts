/**
 * PHP rules (Phase 1b, step 3): plain PHP, Laravel, Symfony and CodeIgniter.
 *
 * Several PHP sinks are statements rather than calls (`echo $x`, `include $page`, a backtick
 * command), so those sinks inspect the text they match. Blade templates (`{!! $x !!}` in
 * .blade.php) are page text to the tokeniser and are not read yet.
 *
 * Fixtures live under test/fixtures/rules/php.
 */
import type { ScanRule } from './types';

const INJECTION = 'A05:2025 - Injection';
const ACCESS = 'A01:2025 - Broken Access Control';
const INTEGRITY = 'A08:2025 - Software and Data Integrity Failures';
// OWASP Top 10:2025 folded SSRF into Broken Access Control (relabelled 29 Sep 2026).
const SSRF = 'A01:2025 - Broken Access Control';
const MISCONFIG = 'A02:2025 - Security Misconfiguration';
const DESIGN = 'A06:2025 - Insecure Design';

/** A plain function call: `system(`, not `$obj->system(` or `Foo::system(`. */
const fn = (names: string) => new RegExp(`(?<![\\w$>:\\\\])(?:${names})\\s*\\(`);

/** A URL whose scheme and host are fixed, with input only after the first slash. */
const FIXED_HOST = /\(\s*['"]https?:\/\/[^'"/$]+\/[^'"]*(?:['"]\s*\.|\$)/;

export const PHP_RULES: readonly ScanRule[] = [
  {
    id: 'aise.php.sqli.tainted-sql-string',
    languages: ['php'],
    mode: 'taint',
    cwe: [89],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['mysqli', 'pdo', 'laravel', 'pgsql'],
    title: 'SQL query built from untrusted input',
    message:
      'Untrusted input is joined or interpolated into SQL text before it runs, so an attacker can change what the query does and read or alter data.',
    remediation:
      'Use prepared statements with placeholders: $pdo->prepare("... WHERE id = ?")->execute([$id]), mysqli bind_param, or Laravel bindings (DB::select("... ?", [$id]), where()).',
    requiresConstruction: true,
    sanitisers: [/\bmysqli_real_escape_string\s*\(/, /->\s*real_escape_string\s*\(/, /->\s*quote\s*\(/, /\bpg_escape_string\s*\(/, /\baddslashes\s*\(/],
    // PDO::quote adds its own quotes; the escapers do not, so an unquoted `id = $id` stays injectable.
    quotedSanitisers: [/\bmysqli_real_escape_string\s*\(/, /->\s*real_escape_string\s*\(/, /\bpg_escape_string\s*\(/, /\baddslashes\s*\(/],
    sinks: [
      { re: fn('mysql_query|mysqli_query|mysqli_multi_query|mysqli_real_query|pg_query|pg_send_query|sqlite_query|sqlsrv_query|odbc_exec'), focus: 'any', label: 'sink: mysqli_query' },
      { re: /->\s*(?:query|exec|prepare|multi_query|real_query|unprepared)\s*\(/, focus: 0, label: 'sink: PDO/mysqli query' },
      { re: /\bDB\s*::\s*(?:select|insert|update|delete|statement|unprepared|raw)\s*\(/, focus: 0, label: 'sink: Laravel DB' },
      { re: /->\s*(?:whereRaw|orWhereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw)\s*\(/, focus: 0, label: 'sink: Laravel raw clause' },
    ],
  },
  {
    id: 'aise.php.cmdi.tainted-command',
    languages: ['php'],
    mode: 'taint',
    cwe: [78],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['php'],
    title: 'Shell command built from untrusted input',
    message: 'Untrusted input reaches a shell command, so an attacker can run commands of their own on the server.',
    remediation: 'Avoid the shell. If you must run a program, quote every argument with escapeshellarg and choose the program from a fixed list.',
    sanitisers: [/\bescapeshellarg\s*\(/, /\bescapeshellcmd\s*\(/],
    sinks: [
      { re: fn('system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec'), focus: 0, label: 'sink: system' },
      { re: /`[^`]*`/, focus: 'match', label: 'sink: backtick command' },
    ],
  },
  {
    id: 'aise.php.path.tainted-path',
    languages: ['php'],
    mode: 'taint',
    cwe: [22],
    owasp: [ACCESS],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['php'],
    title: 'File path or included file chosen by untrusted input',
    message:
      'Untrusted input decides which file is read, written or included. An attacker can reach files outside the intended folder, and an include can run a file as code.',
    remediation: 'Map the input to a fixed list of files, or take basename() of it and check the resolved path stays inside the intended folder.',
    sanitisers: [/\bbasename\s*\(/],
    sinks: [
      { re: /\b(?:include|include_once|require|require_once)\b[^;]*/, focus: 'match', label: 'sink: include' },
      {
        re: fn('file_get_contents|fopen|readfile|file|unlink|file_put_contents|opendir|scandir|is_file|file_exists|mkdir|rmdir|parse_ini_file|highlight_file|show_source'),
        focus: 0,
        unless: /php:\/\/input/, // reading the request body is a source, not a path problem
        label: 'sink: file access',
      },
      { re: fn('copy|rename|move_uploaded_file|symlink'), focus: 'any', label: 'sink: file move' },
    ],
  },
  {
    id: 'aise.php.ssrf.tainted-url',
    languages: ['php'],
    mode: 'taint',
    cwe: [918],
    owasp: [SSRF],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['curl', 'guzzle', 'laravel'],
    title: 'Outbound request to an address from untrusted input',
    message:
      'Untrusted input decides which address the server calls, which reaches internal services and cloud metadata a user cannot reach directly.',
    remediation: 'Accept an identifier rather than a URL, or parse it and check the host against an allow list before sending.',
    sinks: [
      { re: fn('curl_init|fsockopen'), focus: 0, unless: FIXED_HOST, label: 'sink: curl_init' },
      { re: fn('curl_setopt'), focus: 2, require: /CURLOPT_URL/, label: 'sink: curl_setopt(CURLOPT_URL)' },
      { re: /\bHttp\s*::\s*(?:get|post|put|patch|delete|head|send)\s*\(/, focus: 'any', unless: FIXED_HOST, label: 'sink: Laravel Http' },
      {
        re: /\$(?:client|http|guzzle|\w*[cC]lient)\s*->\s*(?:get|post|put|delete|patch|head|request|getAsync|postAsync|requestAsync)\s*\(/,
        focus: 'any',
        unless: FIXED_HOST,
        label: 'sink: Guzzle',
      },
      // Shelling out to curl with a URL argument (common lab / legacy PHP).
      {
        re: fn('shell_exec|system|exec|passthru'),
        focus: 0,
        require: /\bcurl\b/,
        label: 'sink: shell curl',
      },
    ],
  },
  {
    id: 'aise.php.xss.tainted-output',
    languages: ['php'],
    mode: 'taint',
    cwe: [79],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'high',
    likelihood: 'high',
    impact: 'medium',
    frameworks: ['php'],
    title: 'Untrusted input printed into the page',
    message: "Untrusted input is printed into the HTML without encoding, so an attacker can make the page run script in another user's browser.",
    remediation: 'Encode on output with htmlspecialchars($value, ENT_QUOTES, "UTF-8"), or render through a template engine that escapes by default (Blade {{ }}, Twig).',
    sanitisers: [
      /\bhtmlspecialchars\s*\(/,
      /\bhtmlentities\s*\(/,
      /\bstrip_tags\s*\(/,
      /(?<![\w$>])e\s*\(/,
      /\besc_(?:html|attr|url)\s*\(/,
      /\bjson_encode\s*\(/,
      // OWASP ESAPI for PHP and its look-alikes: $encoder->encodeForHTML($x)
      /->\s*encodeFor(?:HTML|HTMLAttribute|XML|XMLAttribute|JavaScript|CSS)\s*\(/,
    ],
    sinks: [
      // Mutillidae: sinks under `if ($lProtectAgainstCommandInjection)` / XSS already used the
      // encoded copy; the insecure `else` still carries the TPs.
      {
        re: /\b(?:echo|print)\b[^;]*/,
        focus: 'match',
        unlessGuardedBy: /\$lProtectAgainst(?:CommandInjection|XSS)\b/,
        label: 'sink: echo',
      },
      { re: /<\?=[\s\S]*/, focus: 'match', label: 'sink: <?=' },
      {
        re: fn('printf|vprintf|die|exit'),
        focus: 'any',
        unlessGuardedBy: /\$lProtectAgainst(?:CommandInjection|XSS)\b/,
        label: 'sink: printf',
      },
      // DVWA-style HTML buffer: vuln files append into `$html`, which index.php later prints.
      // Match the RHS only so a prior `$html .= …` does not keep the buffer name tainted forever.
      { re: /(?<=\$html\s*\.=\s*)[^;]+/, focus: 'match', label: 'sink: $html .=' },
    ],
  },
  {
    id: 'aise.php.codei.tainted-code',
    languages: ['php'],
    mode: 'taint',
    cwe: [94, 95, 470],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['php'],
    title: 'Code built from untrusted input and run',
    message: 'Untrusted input is run as PHP code or chooses the function that runs, so an attacker can run code as the application.',
    remediation: 'Do not evaluate input. Map it to a fixed list of functions or values instead.',
    sinks: [
      { re: fn('eval|assert|create_function'), focus: 0, label: 'sink: eval' },
      { re: fn('call_user_func|call_user_func_array'), focus: 0, label: 'sink: call_user_func' },
    ],
  },
  {
    id: 'aise.php.deserialize.tainted-unserialize',
    languages: ['php'],
    mode: 'taint',
    cwe: [502],
    owasp: [INTEGRITY],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['php'],
    title: 'Untrusted data passed to unserialize',
    message: 'Untrusted data is unserialised, so an attacker can build objects whose magic methods run code or change application state.',
    remediation: 'Use json_decode for data that crosses a trust boundary, or pass [\'allowed_classes\' => false] to unserialize.',
    sinks: [{ re: fn('unserialize'), focus: 0, unless: /allowed_classes['"]\s*=>\s*false/, label: 'sink: unserialize' }],
  },
  {
    id: 'aise.php.xxe.entity-loading',
    languages: ['php'],
    mode: 'pattern',
    cwe: [611],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['libxml'],
    title: 'XML parsed with external entities switched on',
    message: 'This parses XML with entity substitution or the entity loader switched on. A crafted document can read local files or make the server call other hosts.',
    remediation: 'Parse without LIBXML_NOENT, and on PHP before 8.0 keep libxml_disable_entity_loader(true).',
    sinks: [
      { re: /\bLIBXML_NOENT\b/, focus: 'match', label: 'sink: LIBXML_NOENT' },
      { re: /\blibxml_disable_entity_loader\s*\(\s*false\s*\)/, focus: 'match', label: 'sink: entity loader on' },
    ],
  },
  {
    id: 'aise.php.trust.tainted-session',
    languages: ['php'],
    mode: 'pattern',
    skipTests: true,
    cwe: [501],
    owasp: [DESIGN],
    severity: 'low',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['php', 'laravel', 'symfony'],
    title: 'Request data stored in the session as if it were trusted',
    message:
      'A value from the request is put into the session, where the rest of the application treats session values as trusted (checked, or set by the server). Mixing the two lets a user plant values the application relies on.',
    remediation:
      'Validate the value against what it should be before storing it in the session, and keep request data and server-decided values under separate, clearly named keys.',
    sinks: [
      {
        re: /\$_SESSION\s*\[[^\]]+\]\s*=\s*\$_(?:GET|POST|REQUEST|COOKIE)\b/,
        focus: 'match',
        label: 'sink: $_SESSION = $_GET/POST',
      },
      {
        re: /\bsession\s*\(\s*\)\s*->\s*put\s*\(\s*[^,]+,\s*\$request\b/,
        focus: 'match',
        label: 'sink: session()->put(request)',
      },
    ],
  },
  {
    id: 'aise.php.nosqli.tainted-filter',
    languages: ['php'],
    mode: 'pattern',
    skipTests: true,
    cwe: [943],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['mongodb', 'phongo'],
    title: 'NoSQL filter built from untrusted input',
    message:
      'Untrusted input is joined into a MongoDB query filter (often as JSON or array keys), so an attacker can change which documents match with operators such as $ne and $where.',
    remediation:
      'Build filters as typed arrays with fixed keys, cast values to the expected type, and never json_decode request bodies straight into the query.',
    sinks: [
      {
        re: /\b(?:->|::)\s*(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate)\s*\(\s*(?:json_decode\s*\(\s*\$|\$\w+\s*\?\?\s*json_decode)/,
        focus: 'match',
        requireInFile: /\bMongoDB\b|\bMongoClient\b|\bMongoCollection\b/,
        label: 'sink: Mongo find(json_decode)',
      },
      {
        re: /\b(?:->|::)\s*(?:find|findOne)\s*\(\s*\[\s*['"]\$where['"]\s*=>/,
        focus: 'match',
        label: 'sink: Mongo $where',
      },
    ],
  },
  {
    id: 'aise.php.ssti.tainted-template',
    languages: ['php'],
    mode: 'pattern',
    skipTests: true,
    cwe: [1336, 94],
    owasp: [INJECTION],
    severity: 'critical',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['twig', 'blade', 'smarty', 'mustache'],
    title: 'Template built from untrusted input',
    message:
      'The template text itself comes from the request, and Twig/Blade/Smarty can call PHP when sandboxing is off, so an attacker can write a template that runs code on the server.',
    remediation:
      'Keep templates in files you ship and pass user data as variables. For user-editable templates, enable Twig sandboxing and never compile request bodies as templates.',
    sinks: [
      {
        re: /\b(?:twig|Twig(?:_Environment|\\\\Environment)?)\s*->\s*(?:createTemplate|render)\s*\(\s*\$/,
        focus: 'match',
        label: 'sink: Twig createTemplate/render',
      },
      {
        re: /\bBlade\s*::\s*(?:render|compile)\s*\(\s*\$/,
        focus: 'match',
        label: 'sink: Blade::render',
      },
      {
        re: /\b(?:Smarty|smarty)\s*->\s*(?:display|fetch)\s*\(\s*['"]string:/,
        focus: 'match',
        label: 'sink: Smarty string: resource',
      },
    ],
  },
  {
    id: 'aise.php.ldapi.tainted-filter',
    languages: ['php'],
    mode: 'pattern',
    skipTests: true,
    cwe: [90],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['php', 'ldap'],
    title: 'LDAP filter built from untrusted input',
    message:
      'Untrusted input is joined into an LDAP filter, so characters such as *, ( and ) change the query: finding every user, or logging in without the right password.',
    remediation:
      'Escape the value for LDAP filters (ldap_escape with LDAP_ESCAPE_FILTER) or build the filter from fixed fragments with escaped values only.',
    sinks: [
      {
        // Filter argument built with string concat (`.` + `$var`) inside ldap_* call.
        re: /\bldap_(?:search|list|read)\s*\([^;]*["'][^"']*["']\s*\.\s*\$\w+/,
        focus: 'match',
        label: 'sink: ldap_search filter concat',
      },
    ],
  },
  {
    id: 'aise.php.xpathi.tainted-expression',
    languages: ['php'],
    mode: 'pattern',
    skipTests: true,
    cwe: [643],
    owasp: [INJECTION],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['dom', 'simplexml'],
    title: 'XPath expression built from untrusted input',
    message:
      'Untrusted input is joined into an XPath expression, so an attacker can change which nodes it selects and read data outside their own.',
    remediation:
      'Build the expression from fixed fragments and pass values through XPath variables, or reject anything but the characters you expect before joining.',
    sinks: [
      {
        re: /\$\w+\s*->\s*(?:xpath|query)\s*\([^;]*\.\s*\$/,
        focus: 'match',
        label: 'sink: ->xpath/query concat',
      },
      {
        re: /\bxpath\s*\(\s*["'][^"'$]*["']\s*\.\s*\$/i,
        focus: 'match',
        label: 'sink: xpath() concat',
      },
    ],
  },
  {
    id: 'aise.php.redirect.tainted-url',
    languages: ['php'],
    mode: 'pattern',
    skipTests: true,
    cwe: [601],
    owasp: [ACCESS],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['php', 'laravel', 'symfony'],
    title: 'Redirect to an address from untrusted input',
    message:
      'The redirect target comes from the request, so a link to this site can send users on to a lookalike page that asks for their password.',
    remediation:
      'Redirect only to a fixed path or a known named route. For a return URL, allow only relative paths that start with a single slash, or check the host against an allow list.',
    sinks: [
      {
        re: /\bheader\s*\(\s*["']Location:\s*["']\s*\.\s*\$/i,
        focus: 'match',
        label: 'sink: header Location concat',
      },
      {
        re: /\bheader\s*\(\s*["']Location:\s*\$/i,
        focus: 'match',
        label: 'sink: header Location interpolate',
      },
      {
        re: /\bRedirect(?:Response)?\s*::\s*(?:to|away|intended)\s*\(\s*\$/,
        focus: 'match',
        label: 'sink: Redirect::to/away',
      },
      {
        re: /\bredirect\s*\(\s*\)\s*->\s*(?:to|away)\s*\(\s*\$/,
        focus: 'match',
        label: 'sink: redirect()->to',
      },
    ],
  },
];
