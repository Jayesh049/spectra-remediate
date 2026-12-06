/**
 * Settings that switch a web application's own protection off (coverage wave 1, 28 Sep 2026; Java,
 * Kotlin and Python added in wave 2, 29 Sep 2026): plain-HTTP API addresses, JWT checks turned off,
 * CORS that trusts every site with the user's cookies, cookies script can read, CSRF protection
 * skipped, and error details sent to the caller.
 *
 * Pattern rules, because the setting is the bug whatever data later flows through it. Each sink
 * names the languages it is written for.
 *
 * Fixtures: test/fixtures/rules/web-config, one file per language.
 */
import type { ScanLanguage } from '../tokenize';
import type { ScanRule } from './types';
import { CS, GO, JS, JVM, PH, PY, RU, SHARED_LANGUAGES } from './crypto';

const MISCONFIG = 'A02:2025 - Security Misconfiguration';
const AUTH = 'A07:2025 - Authentication Failures';
const CRYPTO = 'A04:2025 - Cryptographic Failures';
const ACCESS = 'A01:2025 - Broken Access Control';
const EXCEPTIONS = 'A10:2025 - Mishandling of Exceptional Conditions';

/** An address on this machine: plain HTTP to it never crosses a network. */
const NOT_LOCAL = String.raw`(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|\[::1\])`;

/**
 * CSRF: a missing Express `csurf`/`csrf` middleware is not a line we can match.
 * Nest/Fastify config switches (`csrf: false`) and framework disable APIs still are.
 */
const CSRF_LANGUAGES: readonly ScanLanguage[] = [
  'csharp',
  'java',
  'kotlin',
  'python',
  'php',
  'ruby',
  'go',
  'js',
  'jsx',
  'ts',
  'tsx',
];

/** A Django settings module. */
const DJANGO_SETTINGS = /\bINSTALLED_APPS\b|\bALLOWED_HOSTS\b|\bROOT_URLCONF\b|\bMIDDLEWARE\b/;

export const WEB_CONFIG_RULES: readonly ScanRule[] = [
  {
    id: 'aise.generic.transport.cleartext-url',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    cwe: [319],
    owasp: [CRYPTO],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['angular', 'react', 'axios', 'fetch', 'httpclient', 'resttemplate', 'webclient', 'requests', 'httpx'],
    title: 'API called over plain HTTP',
    message:
      'The application talks to this server over http://, so logins, tokens and data travel unencrypted and anyone on the network path (public Wi-Fi, a proxy) can read or change them.',
    remediation: 'Use https:// for every address outside this machine, and have the server redirect HTTP to HTTPS and send Strict-Transport-Security.',
    sinks: [
      // Every language: `apiUrl: 'http://...'`, `const BASE_URL = "http://..."`, `API_URL = "http://..."`.
      {
        re: new RegExp(
          String.raw`(?<=\b[\w$]*(?:api|base|server|host|endpoint|backend|service|auth|login|socket|gateway)[\w$]*\s*(?::\s*(?:string|String|str)\s*)?[:=]\s*)[bBrRuUfF]?["'\x60](?:http|ws):\/\/${NOT_LOCAL}[^"'\x60\s]+["'\x60]`,
          'i'
        ),
        focus: 'match',
        label: 'sink: http:// address setting',
      },
      {
        re: new RegExp(String.raw`\b(?:fetch|axios(?:\s*\.\s*(?:get|post|put|patch|delete|request))?|(?:this\s*\.\s*)?http\s*\.\s*(?:get|post|put|patch|delete|request)|new\s+WebSocket)\s*\(\s*["'\x60](?:http|ws):\/\/${NOT_LOCAL}`),
        focus: 'match',
        languages: JS,
        label: 'sink: request to http://',
      },
      // C#
      { re: new RegExp(String.raw`\bnew\s+Uri\s*\(\s*@?"http:\/\/${NOT_LOCAL}`), focus: 'match', languages: CS, label: 'sink: new Uri("http://")' },
      { re: new RegExp(String.raw`\.\s*(?:Get|Post|Put|Delete|Patch|Send)\w*Async\s*\(\s*@?"http:\/\/${NOT_LOCAL}`), focus: 'match', languages: CS, label: 'sink: HttpClient http://' },
      // Java and Kotlin
      { re: new RegExp(String.raw`\b(?:new\s+)?(?:URL|URI)\s*\(\s*"http:\/\/${NOT_LOCAL}|\bURI\s*\.\s*create\s*\(\s*"http:\/\/${NOT_LOCAL}`), focus: 'match', languages: JVM, label: 'sink: URL("http://")' },
      {
        re: new RegExp(String.raw`\.\s*(?:getForObject|getForEntity|postForObject|postForEntity|exchange|uri|baseUrl)\s*\(\s*"http:\/\/${NOT_LOCAL}`),
        focus: 'match',
        languages: JVM,
        label: 'sink: RestTemplate/WebClient http://',
      },
      // Python
      {
        re: new RegExp(String.raw`\b(?:requests|httpx|session|client|urllib\s*\.\s*request)\s*\.\s*(?:get|post|put|patch|delete|request|head|urlopen)\s*\(\s*[fbru]?["']http:\/\/${NOT_LOCAL}`),
        focus: 'match',
        languages: PY,
        label: 'sink: requests to http://',
      },
      // PHP
      {
        re: new RegExp(String.raw`\b(?:file_get_contents|fopen|readfile|curl_exec)\s*\(\s*["']http:\/\/${NOT_LOCAL}`),
        focus: 'match',
        languages: PH,
        label: 'sink: PHP http:// fetch',
      },
      {
        re: new RegExp(String.raw`\b(?:GuzzleHttp|Http)\s*::\s*(?:get|post|put|patch|delete|send)\s*\(\s*["']http:\/\/${NOT_LOCAL}`),
        focus: 'match',
        languages: PH,
        label: 'sink: Laravel Http to http://',
      },
      // Go
      {
        re: new RegExp(String.raw`\bhttp\s*\.\s*(?:Get|Post|PostForm|Head)\s*\(\s*["']http:\/\/${NOT_LOCAL}`),
        focus: 'match',
        languages: GO,
        label: 'sink: http.Get to http://',
      },
      {
        re: new RegExp(String.raw`\bhttp\s*\.\s*NewRequest\s*\([^)]*["']http:\/\/${NOT_LOCAL}`),
        focus: 'match',
        languages: GO,
        label: 'sink: NewRequest to http://',
      },
      // Ruby
      {
        re: new RegExp(String.raw`\bNet::HTTP\s*\.\s*get\s*\(\s*URI\s*\(\s*["']http:\/\/${NOT_LOCAL}`),
        focus: 'match',
        languages: RU,
        label: 'sink: Net::HTTP to http://',
      },
      {
        re: new RegExp(String.raw`\b(?:HTTParty|RestClient|Faraday)\s*\.(?:get|post|put|patch|delete)\s*\(\s*["']http:\/\/${NOT_LOCAL}`),
        focus: 'match',
        languages: RU,
        label: 'sink: HTTParty to http://',
      },
    ],
  },
  {
    id: 'aise.generic.auth.jwt-validation-disabled',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    cwe: [347],
    owasp: [AUTH],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['jsonwebtoken', 'express-jwt', 'microsoft.identitymodel.tokens', 'asp.net-core', 'jjwt', 'java-jwt', 'pyjwt', 'python-jose'],
    title: 'Token checks switched off',
    message:
      'The token is accepted without checking its signature or its expiry, so anyone can write a token that names any user, or keep using one that should have run out.',
    remediation:
      'Keep signature and lifetime checks on: never allow the "none" algorithm, name the one algorithm you issue with, and verify before trusting a claim (jwt.verify, JWT.require(...).build().verify, parseClaimsJws, jwt.decode with a key and algorithms).',
    sinks: [
      // JavaScript and Python: the "none" algorithm, as an option or a keyword argument.
      { re: /\balgorithms?\s*[:=]\s*(?:\[[^\]]*)?["'`]none["'`]/i, focus: 'match', label: "sink: algorithm 'none'" },
      { re: /\bignoreExpiration\s*:\s*true\b/, focus: 'match', languages: JS, label: 'sink: ignoreExpiration' },
      // C#
      { re: /\b(?:ValidateIssuerSigningKey|ValidateLifetime|RequireSignedTokens|RequireExpirationTime)\s*=\s*false\b/, focus: 'match', languages: CS, label: 'sink: token validation off' },
      { re: /\bSignatureValidator\s*=(?![=>])/, focus: 'match', languages: CS, label: 'sink: SignatureValidator replaced' },
      // Java and Kotlin: jjwt's unsigned parse, and java-jwt's decode in a file that never verifies.
      { re: /\.\s*parse(?:ClaimsJwt|UnsecuredClaims|UnsecuredContent)\s*\(/, focus: 'match', languages: JVM, label: 'sink: parseClaimsJwt (unsigned)' },
      { re: /\bJWT\s*\.\s*decode\s*\(/, focus: 'match', languages: JVM, unlessInFile: /\bJWT\s*\.\s*require\s*\(|\.\s*verify\s*\(/, label: 'sink: JWT.decode without verify' },
      // Python: PyJWT with verification switched off, python-jose's unverified claims.
      { re: /["']verify_(?:signature|exp)["']\s*:\s*False\b/, focus: 'match', languages: PY, label: 'sink: verify_signature False' },
      { re: /\bjwt\s*\.\s*decode\s*\([^)]*\bverify\s*=\s*False\b/, focus: 'match', languages: PY, label: 'sink: jwt.decode(verify=False)' },
      { re: /\bget_unverified_claims\s*\(/, focus: 'match', languages: PY, label: 'sink: get_unverified_claims' },
      // PHP: firebase/php-jwt decode without a key line in the file.
      {
        re: /\bJWT::decode\s*\(/,
        focus: 'match',
        languages: PH,
        unlessInFile: /\bJWT\s*\:\s*encode\b|\bopenssl_verify\b|\bhash_hmac\b/,
        label: 'sink: JWT::decode without verify',
      },
      // Go: golang-jwt parsing with validation switched off.
      { re: /\bjwt\s*\.\s*Parse(?:Unverified|WithClaims)?\s*\(/, focus: 'match', languages: GO, label: 'sink: jwt.Parse unverified' },
      { re: /\bjwt\s*\.\s*WithoutClaimsValidation\s*\(/, focus: 'match', languages: GO, label: 'sink: WithoutClaimsValidation' },
      // Ruby
      { re: /\bJWT\s*\.\s*decode\s*\([^)]*\bverify\s*=>\s*false\b/, focus: 'match', languages: RU, label: 'sink: JWT.decode(verify: false)' },
      { re: /\bJWT\s*\.\s*decode\s*\(\s*\w+\s*,\s*nil\s*,\s*false\s*\)/, focus: 'match', languages: RU, label: 'sink: JWT.decode(nil, false)' },
    ],
  },
  {
    id: 'aise.generic.config.cors-any-origin-credentials',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    cwe: [942, 346],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['cors', 'express', 'asp.net-core', 'spring', 'flask-cors', 'django-cors-headers', 'fastapi'],
    title: "Any website may call this API with the user's cookies",
    message:
      'CORS accepts every origin and allows credentials, so a page on any website the user visits can call this API as the user and read the answers.',
    remediation: 'List the origins that may call the API (origin: ["https://app.example.com"], WithOrigins(...), allowedOrigins("https://app.example.com")). Never combine a wildcard or a reflected origin with credentials.',
    sinks: [
      // JavaScript: cors({ origin: true | '*' | (o, cb) => cb(null, true), credentials: true })
      {
        re: /\bcors\s*\(\s*\{/,
        focus: 'call',
        languages: JS,
        require: /^(?=[\s\S]*\borigin\s*:\s*(?:true\b|["'`]\*["'`]|\(?\s*\w*\s*,\s*\w+\s*\)?\s*=>\s*\w+\s*\(\s*null\s*,\s*true\s*\)))(?=[\s\S]*\bcredentials\s*:\s*true\b)/,
        label: 'sink: cors({ origin: any, credentials: true })',
      },
      // JavaScript, by hand: the caller's Origin header written back, with credentials allowed.
      {
        re: /\b(?:setHeader|header|set)\s*\(\s*["'`]Access-Control-Allow-Origin["'`]\s*,\s*(?:req|request)\s*\.\s*(?:headers\s*(?:\.\s*origin|\[\s*["'`]origin["'`]\s*\])|get\s*\(\s*["'`]origin["'`]\s*\)|header\s*\(\s*["'`]origin["'`]\s*\))/i,
        focus: 'match',
        languages: JS,
        requireInFile: /Access-Control-Allow-Credentials["'`]\s*,\s*["'`]?true/i,
        label: 'sink: Origin reflected with credentials',
      },
      // C#
      { re: /\bSetIsOriginAllowed\s*\(\s*\(?\s*_?\w*\s*\)?\s*=>\s*true\s*\)/, focus: 'match', languages: CS, requireInFile: /\bAllowCredentials\s*\(/, label: 'sink: SetIsOriginAllowed(_ => true)' },
      { re: /\bAllowAnyOrigin\s*\(\s*\)/, focus: 'match', languages: CS, requireInFile: /\bAllowCredentials\s*\(/, label: 'sink: AllowAnyOrigin with AllowCredentials' },
      { re: /\[\s*EnableCors\s*\([^)\]]*origins\s*:\s*"\*"[^)\]]*SupportsCredentials\s*=\s*true/, focus: 'match', languages: CS, label: 'sink: EnableCors("*", credentials)' },
      // Java and Kotlin: Spring's annotation, CorsConfiguration and CorsRegistry, and a reflected Origin.
      {
        re: /@CrossOrigin\s*\((?=[^)]*\borigins\s*=\s*(?:\{\s*)?"\*")(?=[^)]*\ballowCredentials\s*=\s*"true")[^)]*\)/,
        focus: 'match',
        languages: JVM,
        label: '@CrossOrigin(origins = "*", allowCredentials = "true")',
      },
      {
        re: /\.\s*(?:addAllowedOrigin|addAllowedOriginPattern|allowedOrigins|allowedOriginPatterns|setAllowedOrigins|setAllowedOriginPatterns)\s*\(\s*(?:(?:List|Arrays)\s*\.\s*(?:of|asList)\s*\(\s*|listOf\s*\(\s*)?"\*"/,
        focus: 'match',
        languages: JVM,
        requireInFile: /\b(?:setAllowCredentials|allowCredentials)\s*\(\s*true\s*\)|\ballowCredentials\s*=\s*true\b/,
        label: 'sink: allowed origin "*" with credentials',
      },
      {
        re: /\bsetHeader\s*\(\s*"Access-Control-Allow-Origin"\s*,\s*\w*[rR]equest\s*\.\s*getHeader\s*\(\s*"Origin"\s*\)/,
        focus: 'match',
        languages: JVM,
        requireInFile: /Access-Control-Allow-Credentials"\s*,\s*"true"/,
        label: 'sink: Origin reflected with credentials',
      },
      // Python: Flask-CORS, django-cors-headers, FastAPI and Starlette.
      { re: /\bCORS\s*\(/, focus: 'call', languages: PY, require: /\bsupports_credentials\s*=\s*True\b/, unless: /\borigins\s*=\s*\[?\s*["']https?:/, label: 'sink: CORS(supports_credentials=True)' },
      { re: /\bCORS_(?:ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\s*=\s*True\b/, focus: 'match', languages: PY, requireInFile: /\bCORS_ALLOW_CREDENTIALS\s*=\s*True\b/, label: 'sink: CORS_ALLOW_ALL_ORIGINS with credentials' },
      {
        re: /\badd_middleware\s*\(\s*CORSMiddleware\b/,
        focus: 'call',
        languages: PY,
        require: /^(?=[\s\S]*\ballow_origins\s*=\s*\[\s*["']\*["']\s*\])(?=[\s\S]*\ballow_credentials\s*=\s*True\b)/,
        label: 'sink: CORSMiddleware("*", credentials)',
      },
      // PHP: manual headers or Laravel/Symfony CORS config.
      {
        re: /\bheader\s*\(\s*['"]Access-Control-Allow-Origin:\s*\*['"]/i,
        focus: 'match',
        languages: PH,
        requireInFile: /Access-Control-Allow-Credentials:\s*true/i,
        label: 'sink: ACAO * with credentials',
      },
      {
        re: /['"]supports_credentials['"]\s*=>\s*true\b/,
        focus: 'match',
        languages: PH,
        requireInFile: /['"]allowed_origins['"]\s*=>\s*\[\s*['"]\*['"]\s*\]/,
        label: 'sink: Laravel cors credentials + *',
      },
      // Go: gin-contrib/cors and rs/cors.
      {
        re: /\bAllowAllOrigins\s*:\s*true\b/,
        focus: 'match',
        languages: GO,
        requireInFile: /\bAllowCredentials\s*:\s*true\b/,
        label: 'sink: AllowAllOrigins with credentials',
      },
      // Ruby: rack-cors.
      {
        re: /\borigins\s+['"]\*['"]/,
        focus: 'match',
        languages: RU,
        requireInFile: /credentials\s*:\s*true\b/,
        label: 'sink: rack-cors * with credentials',
      },
    ],
  },
  {
    id: 'aise.generic.config.insecure-cookie',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    cwe: [1004, 614],
    owasp: [MISCONFIG],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['express', 'express-session', 'cookie-session', 'asp.net-core', 'servlet', 'spring', 'flask', 'django'],
    title: 'Session cookie readable by script or sent over HTTP',
    message:
      'A session or token cookie is set without HttpOnly or Secure, so a single XSS bug can read it, or it travels in clear text on a plain-HTTP request, either way handing the session to someone else.',
    remediation:
      'Set HttpOnly and Secure on every session and token cookie (and SameSite=Lax or Strict): res.cookie(name, value, { httpOnly: true, secure: true, sameSite: "lax" }), cookie.setHttpOnly(true) and setSecure(true), set_cookie(..., httponly=True, secure=True).',
    sinks: [
      // JavaScript and TypeScript
      { re: /\bhttpOnly\s*:\s*false\b/, focus: 'match', languages: JS, label: 'sink: httpOnly: false' },
      { re: /\bcookie\s*:\s*\{[^}]*\bsecure\s*:\s*false\b/, focus: 'match', languages: JS, cwe: [614], label: 'sink: cookie secure: false' },
      {
        re: /\b(?:res|response)\s*\.\s*cookie\s*\(\s*["'`][^"'`]*(?:token|session|sid|auth|jwt|remember)[^"'`]*["'`]/i,
        focus: 'call',
        languages: JS,
        unless: /\bhttpOnly\s*:\s*true\b/,
        label: 'sink: res.cookie without httpOnly',
      },
      // C#
      { re: /\bHttpOnly\s*=\s*false\b/, focus: 'match', languages: CS, label: 'sink: HttpOnly = false' },
      { re: /\bSecure\s*=\s*false\b/, focus: 'match', languages: CS, cwe: [614], requireInFile: /\bCookie/, label: 'sink: Secure = false' },
      { re: /\bCookieSecurePolicy\s*\.\s*None\b/, focus: 'match', languages: CS, cwe: [614], label: 'sink: CookieSecurePolicy.None' },
      { re: /\bHttpOnlyPolicy\s*\.\s*None\b/, focus: 'match', languages: CS, label: 'sink: HttpOnlyPolicy.None' },
      {
        re: /\bCookies\s*\.\s*Append\s*\(\s*"[^"]*(?:token|session|auth|jwt)[^"]*"/i,
        focus: 'call',
        languages: CS,
        unless: /\bHttpOnly\s*=\s*true\b|,\s*\w*[oO]ptions\w*\s*\)$/,
        label: 'sink: Cookies.Append without options',
      },
      // Java and Kotlin: the servlet Cookie, and Kotlin's property form.
      { re: /\.\s*setHttpOnly\s*\(\s*false\s*\)|\.\s*isHttpOnly\s*=\s*false\b/, focus: 'match', languages: JVM, label: 'sink: setHttpOnly(false)' },
      { re: /\.\s*setSecure\s*\(\s*false\s*\)|\.\s*secure\s*=\s*false\b/, focus: 'match', languages: JVM, cwe: [614], label: 'sink: setSecure(false)' },
      // Python: Flask and Django settings, and set_cookie.
      { re: /\b(?:SESSION|CSRF|REMEMBER)_COOKIE_HTTPONLY["']?\s*\]?\s*=\s*False\b/, focus: 'match', languages: PY, label: 'sink: *_COOKIE_HTTPONLY = False' },
      { re: /\b(?:SESSION|CSRF|REMEMBER)_COOKIE_SECURE["']?\s*\]?\s*=\s*False\b/, focus: 'match', languages: PY, cwe: [614], label: 'sink: *_COOKIE_SECURE = False' },
      {
        re: /\.\s*set_cookie\s*\(\s*(?:key\s*=\s*)?["'][^"']*(?:session|token|auth|jwt|remember)[^"']*["']/i,
        focus: 'call',
        languages: PY,
        unless: /\bhttponly\s*=\s*True\b|,\s*(?:None|["']{2})\s*[,)]/i,
        label: 'sink: set_cookie without httponly',
      },
      { re: /\.\s*set_cookie\s*\([^)]*\bsecure\s*=\s*False\b/, focus: 'match', languages: PY, cwe: [614], label: 'sink: set_cookie(secure=False)' },
      // PHP
      { re: /\bsetcookie\s*\(\s*["'][^"']*(?:token|session|sid|auth|jwt|remember)[^"']*["']/i, focus: 'call', languages: PH, unless: /\bhttponly\s*=>\s*true\b/i, label: 'sink: setcookie without httponly' },
      { re: /\bsession_set_cookie_params\s*\([^)]*\bhttponly\b[^)]*,\s*0\b/i, focus: 'match', languages: PH, label: 'sink: session httponly off' },
      // Go
      { re: /\bHttpOnly\s*:\s*false\b/, focus: 'match', languages: GO, label: 'sink: HttpOnly false' },
      { re: /\bSecure\s*:\s*false\b/, focus: 'match', languages: GO, cwe: [614], requireInFile: /\bhttp\.Cookie\b|\bSetCookie\b/, label: 'sink: cookie Secure false' },
      // Ruby
      // cookies[:session_token] = … or cookies['session_token'] = …
      {
        re: /\bcookies\s*\[\s*:?["']?(?:token|session|sid|auth|jwt|remember)[\w"']*\s*\]\s*=/i,
        focus: 'match',
        languages: RU,
        unless: /\bhttponly\s*:\s*true\b/,
        label: 'sink: cookies[] without httponly',
      },
      { re: /\bcookie\s*\[\s*:secure\s*\]\s*=\s*false\b/, focus: 'match', languages: RU, cwe: [614], label: 'sink: cookie secure false' },
    ],
  },
  {
    id: 'aise.generic.config.csrf-disabled',
    languages: CSRF_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    cwe: [352],
    owasp: [ACCESS],
    severity: 'medium',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['asp.net-core', 'asp.net-mvc', 'spring-security', 'django', 'flask-wtf', 'nestjs', 'fastify', 'express'],
    title: 'Cross-site request forgery protection switched off',
    message:
      "Anti-forgery checks are skipped here, so a page on another website can make a signed-in user's browser submit this form or call this action without the user knowing.",
    remediation:
      'Remove the exemption and keep the framework\'s CSRF protection on. An API that only accepts bearer tokens, not cookies, does not need it; say so in a comment next to the exemption.',
    sinks: [
      // C#
      { re: /\[\s*IgnoreAntiforgeryToken\b/, focus: 'match', languages: CS, label: 'sink: [IgnoreAntiforgeryToken]' },
      { re: /\bnew\s+IgnoreAntiforgeryTokenAttribute\s*\(/, focus: 'match', languages: CS, label: 'sink: IgnoreAntiforgeryTokenAttribute' },
      { re: /\.\s*DisableAntiforgery\s*\(\s*\)/, focus: 'match', languages: CS, label: 'sink: DisableAntiforgery()' },
      // Java and Kotlin: Spring Security, old and new configuration styles and the Kotlin DSL.
      {
        re: /\.\s*csrf\s*\(\s*\)\s*\.\s*disable\s*\(\s*\)|\.\s*csrf\s*\(\s*(?:\w+\s*->\s*\w+\s*\.\s*disable\s*\(\s*\)|AbstractHttpConfigurer\s*::\s*disable|\{\s*(?:it\s*\.\s*)?disable\s*\(\s*\)\s*\})\s*\)|\bcsrf\s*\{\s*(?:it\s*\.\s*)?disable\s*\(\s*\)\s*\}/,
        focus: 'match',
        languages: JVM,
        label: 'sink: csrf().disable()',
      },
      { re: /(?<![\w.])disable\s*\(\s*\)/, focus: 'match', languages: ['kotlin'], requireGuardedBy: /\bcsrf\s*\{/, label: 'sink: csrf { disable() }' },
      // Python: Django and Flask-WTF.
      { re: /@csrf_exempt\b|\bcsrf\s*\.\s*exempt\b/, focus: 'match', languages: PY, label: 'sink: csrf_exempt' },
      { re: /\bWTF_CSRF_(?:ENABLED|CHECK_DEFAULT)\s*=\s*False\b/, focus: 'match', languages: PY, label: 'sink: WTF_CSRF_ENABLED = False' },
      // PHP: Laravel VerifyCsrfToken exceptions.
      { re: /\$except\s*=\s*\[\s*['"]\*['"]\s*\]/, focus: 'match', languages: PH, requireInFile: /\bVerifyCsrfToken\b/, label: 'sink: VerifyCsrfToken $except *' },
      // Ruby: Rails forgery protection off or skipped.
      { re: /\bskip_before_action\s+:verify_authenticity_token\b/, focus: 'match', languages: RU, label: 'sink: skip verify_authenticity_token' },
      { re: /\ballow_forgery_protection\s*=\s*false\b/, focus: 'match', languages: RU, label: 'sink: allow_forgery_protection false' },
      // JavaScript / TypeScript: Nest/Fastify config switches (missing Express middleware still cannot be matched).
      { re: /\bcsrf\s*:\s*false\b/, focus: 'match', languages: JS, label: 'sink: csrf: false' },
      // Go: gorilla/csrf explicit skip (absence of Protect still cannot be matched).
      { re: /\bcsrf\.UnsafeSkipCheck\s*\(/, focus: 'match', languages: GO, label: 'sink: csrf.UnsafeSkipCheck' },
    ],
  },
  {
    id: 'aise.generic.config.error-details-exposed',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    skipTests: true,
    cwe: [209, 489],
    owasp: [EXCEPTIONS, MISCONFIG],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'high',
    impact: 'low',
    frameworks: ['express', 'errorhandler', 'asp.net-core', 'servlet', 'flask', 'django'],
    title: 'Error details sent to the caller',
    message:
      'Stack traces and exception text are sent to whoever made the request, or a debug mode is on that shows them. They reveal file paths, library versions, queries and sometimes data: a map for the next attack.',
    remediation:
      'Log the details on the server and send a short message with a reference id. Keep debug pages (errorhandler(), the developer exception page, Flask debug, Django DEBUG) for development only.',
    sinks: [
      // JavaScript and TypeScript
      {
        // The match starts at `send(` so the call read is that one, after `res.` or `res.status(500).`.
        re: /(?<=\b(?:res|response)\s*(?:\.\s*status\s*\([^)]*\)\s*)?\.\s*)(?:send|json|write|end|render)\s*\(/,
        focus: 'call',
        languages: JS,
        require: /\b(?:err|error|e|ex|exception)\s*\.\s*stack\b/,
        label: 'sink: err.stack in the response',
      },
      { re: /\berrorhandler\s*\(\s*\)/, focus: 'match', languages: JS, unlessGuardedBy: /development/i, label: 'sink: errorhandler()' },
      // C#
      {
        re: /(?<!IsDevelopment\s*\(\s*\)\s*\)\s*\w+\s*\.\s*)\bUseDeveloperExceptionPage\s*\(\s*\)/,
        focus: 'match',
        languages: CS,
        unlessGuardedBy: /IsDevelopment\s*\(/,
        label: 'sink: UseDeveloperExceptionPage outside development',
      },
      { re: /\b(?:DetailedErrors|IncludeExceptionDetailInFaults|EnableDetailedErrors)\s*=\s*true\b/, focus: 'match', languages: CS, unlessGuardedBy: /IsDevelopment\s*\(/, label: 'sink: detailed errors on' },
      {
        re: /\b(?:Problem|BadRequest|StatusCode|Ok|Content|Json|ObjectResult)\s*\([^;]*\b(?:ex|e|exception|err|error)\s*\.\s*(?:StackTrace\b|ToString\s*\(\s*\))/,
        focus: 'match',
        languages: CS,
        label: 'sink: exception returned to the caller',
      },
      // Java and Kotlin: a stack trace written to the response.
      { re: /\.\s*printStackTrace\s*\([^)]*\b\w*[rR]esponse\s*\.\s*get(?:Writer|OutputStream)\s*\(/, focus: 'match', languages: JVM, label: 'sink: printStackTrace(response.getWriter())' },
      {
        re: /\b\w*[rR]esponse\s*\.\s*getWriter\s*\(\s*\)\s*\.\s*(?:print|println|write|append)\s*\(/,
        focus: 'call',
        languages: JVM,
        require: /\b(?:e|ex|exc|exception|t|th|err|error)\s*\.\s*(?:toString|getStackTrace|stackTraceToString)\s*\(|ExceptionUtils\s*\.\s*getStackTrace\s*\(/,
        label: 'sink: exception written to the response',
      },
      // Python: Flask debug mode, Django DEBUG in a settings module, a traceback returned.
      { re: /\.\s*run\s*\([^)]*\bdebug\s*=\s*True\b/, focus: 'match', languages: PY, unlessGuardedBy: /\benviron\b|\bgetenv\s*\(/, label: 'sink: app.run(debug=True)' },
      { re: /\b(?:app|application)\s*\.\s*debug\s*=\s*True\b|\bapp\s*\.\s*config\s*\[\s*["']DEBUG["']\s*\]\s*=\s*True\b/, focus: 'match', languages: PY, label: 'sink: app.debug = True' },
      { re: /^\s*DEBUG\s*=\s*True\b/m, focus: 'match', languages: PY, requireInFile: DJANGO_SETTINGS, label: 'sink: DEBUG = True' },
      {
        re: /\b(?:return|jsonify|JsonResponse|HttpResponse|Response|make_response)\b[^\n]*\btraceback\s*\.\s*format_exc\s*\(/,
        focus: 'match',
        languages: PY,
        label: 'sink: traceback returned to the caller',
      },
      // PHP
      { re: /\bini_set\s*\(\s*['"]display_errors['"]\s*,\s*['"]?1['"]?\s*\)/, focus: 'match', languages: PH, label: 'sink: display_errors on' },
      { re: /\b['"]debug['"]\s*=>\s*true\b/, focus: 'match', languages: PH, requireInFile: /\bAPP_DEBUG\b|\bAPP_ENV\b/, label: 'sink: APP_DEBUG true' },
      // Go
      { re: /\bgin\s*\.\s*SetMode\s*\(\s*gin\s*\.\s*DebugMode\s*\)/, focus: 'match', languages: GO, unlessGuardedBy: /\b(?:IsDevelopment|Development|DEBUG)\b/, label: 'sink: gin.DebugMode' },
      {
        re: /\b(?:String|WriteString|Write|Fprintf)\s*\([^)]*\b(?:debug\.Stack|runtime\.Stack)\s*\(/,
        focus: 'match',
        languages: GO,
        requireInFile: /\b(?:w|writer|ResponseWriter)\b/i,
        label: 'sink: stack trace in response',
      },
      // Ruby
      { re: /\bconsider_all_requests_local\s*=\s*true\b/, focus: 'match', languages: RU, label: 'sink: consider_all_requests_local' },
      { re: /\brender\s+(?:plain|json|text):\s*\w+\s*\.\s*backtrace\b/, focus: 'match', languages: RU, label: 'sink: backtrace rendered' },
    ],
  },
];
