# Coverage waves: every vulnerability, for every technology in your projects

Started 28 Sep 2026. You asked how many vulnerability types SPECTRA is "trained" for, and asked for all of them,
for every technology in your projects.

## First, what "trained" means here

Nothing in the scanner is trained the way a machine-learning model is. Each check is a rule written by hand. It is
proved on small files written to trigger it or not, and scored against real, deliberately vulnerable
applications whose weaknesses are known.

The one model in the product (`apps/ml-python`, a random forest and a logistic regression) only estimates
whether a finding is real or a false alarm. It is bootstrapped on synthetic data, and it cannot learn a new kind
of vulnerability.

## "Every vulnerability", made measurable

No scanner finds everything. So "everything" is a list we can check off:

- **OWASP Top 10:2025**, all ten categories;
- **CWE Top 25 (2024 edition)**, all twenty-five weaknesses.

These are measured for each of the 8 languages, for SQL scripts, and for the configuration and infrastructure
files a repository carries. Each item on the list is in one of three states:

| State | Meaning |
|---|---|
| **Covered** | A rule exists, with fixtures and a score. |
| **Planned** | A rule is coming, in a named wave. |
| **Not decidable from code** | Says where it is handled instead. |

The third state covers three kinds of item:

- Memory-safety bugs do not occur in these languages.
- Access control depends on who is asking. Phase 2 maps which routes reach which data; Phase 3 watches real
  requests.
- Business logic is not visible in any one line.

The console shows this list live: Security page, **What we check**. It is served by `GET /security/rules`, which
builds it from the rules on each request, so no count is typed by hand.

## The waves

| Wave | Technologies | What arrives |
|---|---|---|
| **1 (done)** | JavaScript/TypeScript (Angular, React, Express), .NET, SQL scripts | See below. |
| **2 (done)** | Java/Kotlin, Python | The same groups of checks in these languages, and each language's own gaps. See "Wave 2 in detail". |
| **3 (done)** | PHP, Go, Ruby | The same groups of checks, completing the 8 languages. |
| **4 (done)** | Dockerfile, docker-compose, Kubernetes, Terraform, GitHub Actions, appsettings, web.config, nginx, IIS | Misconfig rules in `infra.ts` with annotated fixtures under `test/fixtures/infra/` (fixture corpus = wave-4 score bar). |
| **5 (done)** | All | Parity packs + catalogue honesty (`CURRENT_WAVE = 5`, 0 planned technology gaps). Real-app `bench:corpora` re-scored 2026-12-05 — all language floors ok (java XSS FPs from XPath cleared; PHP include-scope LFI + `$html .=` / `$_SESSION` / DOM textContent; php recall 100%). NodeGoat `$where` + pygoat CMDI cross-file closed by Phase 2 JS/Python MVPs. Residual: Express CSRF absence; stored SSTI/XSS by design (pygoat e8, juice j18/j20). |

What wave 1 added, in groups:

- **Browser and client:** tokens in web storage, secrets bundled into the front end, plain-HTTP API addresses,
  window messages, jQuery and Renderer2 HTML.
- **Auth and configuration:** JWT checks switched off, CORS, cookies, CSRF, error details.
- **More injection:** ReDoS, log injection, mass assignment, uploads, zip slip, LDAP and XPath, template
  injection, NoSQL in .NET, and dynamic SQL in stored procedures.
- **Cryptography:** hard-coded keys, fixed IVs, broken ciphers, weak randomness, short keys.
- **Remediate page:** it lists every scan finding. The ones it cannot fix are marked "report only".

## What exists now (after wave 2)

These counts come from the catalogue. After wave 1 they were 99 code rules and 37 kinds of weakness.

| Check | Count |
|---|---|
| Code rules | 112: 109 in the rule packs, 2 template rules, 1 SQL rule |
| Kinds of weakness | 40, counting a rule's main CWE once, plus leaked secrets and vulnerable libraries |
| Secret detectors | 24, run on every text file |
| Dependency files | 23 lockfile and manifest formats, 8 ecosystems, 320,398 advisories read offline |
| Fixed automatically on the Remediate page | 10 kinds: SQL and NoSQL injection, XSS in React, Angular, the DOM and Razor |

| Technology | Checks | Kinds | After wave 1 |
|---|---|---|---|
| JavaScript / TypeScript | 45 | 35 | 44 |
| Java / Kotlin | 34 | 33 | 12 |
| C# / .NET | 34 | 31 | 33 |
| Python | 33 | 32 | 9 |
| PHP | 10 | 10 | 10 |
| Ruby | 10 | 10 | 10 |
| Go | 7 | 7 | 7 |
| SQL scripts | 1 | 1 | 1 |

Correction to what I told you before this wave: the dependency scanner reads **23** file formats, not 24. The
catalogue counts them from the code.

## Wave 1 in detail

### New checks

Shared rules, written once with sinks for each language; wave 1 has JavaScript/TypeScript and C#.

**Cryptography** (`scan/rules/crypto.ts`):

- **Hard-coded key** (CWE-321, 798). It follows a key through variables, fields and Angular `environment.*`
  values, which ship to every browser. It covers CryptoJS, `createCipheriv` and `createHmac`, JWT signing,
  `cookieParser` and session secrets, settings named like secrets, `SymmetricSecurityKey`, `Aes.Key` and
  `CreateEncryptor`.
- **Fixed IV** (CWE-329): including an IV equal to the key, and a zero-filled one.
- **Broken cipher or mode** (CWE-327): DES, 3DES, RC2, RC4, ECB, and `createCipher`.
- **Guessable random for a secret** (CWE-338): `Math.random` or `System.Random` used for a token, code,
  password or nonce.
- **RSA key of 1024 bits or fewer** (CWE-326).

**Settings** (`scan/rules/web-config.ts`):

- **API called over `http://`** (CWE-319).
- **JWT checks switched off** (CWE-347): the `none` algorithm, `ignoreExpiration`,
  `ValidateIssuerSigningKey`/`ValidateLifetime = false`, a replaced `SignatureValidator`.
- **CORS** (CWE-942): any origin with credentials, the origin reflected by hand, or
  `SetIsOriginAllowed(_ => true)` with `AllowCredentials`.
- **Cookies** (CWE-1004, 614): session and token cookies without HttpOnly or Secure.
- **CSRF protection switched off** (CWE-352), in .NET.
- **Error details sent to the caller** (CWE-209, 489): `err.stack`, `errorhandler()`, or the developer
  exception page outside development.

**More injection** (`scan/rules/injection-more.ts`):

- **Regular expression built from the request** (CWE-1333).
- **Log line built from the request** (CWE-117).
- **Whole request body saved into a record** (CWE-915).
- **Upload saved under the client's file name** (CWE-434).
- **Zip slip** (CWE-22).

**JavaScript/TypeScript** (`script-frameworks.ts`):

- Token or password in `localStorage`/`sessionStorage` (CWE-922).
- A window message accepted from any origin (CWE-346), and `postMessage(..., '*')` (CWE-201).
- URL or request data inserted through jQuery `.html()`/`.append()` or `Renderer2.setProperty('innerHTML')`
  (CWE-79).
- `jwt.decode` trusted on a server (CWE-347).
- LDAP and XPath injection (CWE-90, 643).
- XXE through `noent: true` (CWE-611).
- `node-serialize` and similar (CWE-502).
- Template injection in EJS, Pug, Handlebars, Nunjucks, lodash and doT (CWE-1336).

**C#** (`csharp.ts`):

- LDAP and XPath injection.
- Code chosen by the request: C# scripting, Dynamic LINQ, `Type.GetType` for `Activator` (CWE-94, 470).
- MongoDB filters parsed from the request (CWE-943).
- Template injection in RazorEngine, Scriban and DotLiquid (CWE-1336).

**SQL scripts** (`scan/sqlScripts.ts`, new): a stored procedure or function that joins its own parameters into
SQL and runs it. This covers T-SQL `EXEC(@sql)` and `sp_executesql`, MySQL `PREPARE ... FROM`, and PostgreSQL
and Oracle `EXECUTE`. Parameters typed as numbers, dates or GUIDs are ignored, and so are values made safe by
`QUOTENAME`, `quote_ident`, or `format`'s `%I` and `%L`.

### Changes to how the engine behaves

- **Commented-out code is never reported, in any language.** Before, a pattern that sat in a comment could be
  reported. In the corpora this removed 9 findings, all duplicates on commented-out lines in OWASP Benchmark test
  files; each file's real finding is still reported. The Python analysis is unchanged: the snapshot shows no
  difference.
- **Rules about values and settings skip test code** (`*.spec.ts`, `*.test.ts`, `test/`, `e2e/`, `*.Tests/`).
  A test that signs with a fixed key or stores a fake token is exercising the code, not shipping the weakness.
- **Analyze on the Remediate page also runs the full Security scan.** The review lists everything it cannot fix
  as **Also found, report only**, and counts the known vulnerabilities in the project's libraries. The six stages
  and the fix adapters are unchanged. The scan call moved from `routes/security.ts` into
  `scan/projectScan.ts`, so both pages run the same scan.

### How it was proved

- **Tests:**
  - every new rule has a vulnerable and a safe fixture (`test/fixtures/rules/crypto`, `web-config`,
    `injection-more`, new JavaScript and C# files);
  - `test/sqlScripts.test.ts` (6) covers T-SQL, MySQL and PostgreSQL;
  - `test/catalogue.test.ts` (7) checks that every CWE a rule reports belongs to an OWASP category, that every
    target claimed as covered has a check behind it, and that test files are skipped;
  - the workflow test now checks that report-only findings never repeat a fixable one.

  337 API tests pass.
- **Corpora:**
  - After the fixes below, the new rules found 14 things in the vulnerable apps, and all 14 are real (checked by
    reading the code):
    - Juice Shop: tokens in localStorage (5), its token cookie without HttpOnly (2), `errorhandler()` in
      production, its hard-coded HMAC key, RSA key and `cookieParser('kekse')` secret, and a JWT secret made
      from `Math.random()`;
    - NodeGoat: its hard-coded session secret;
    - dvcsharp: its hard-coded JWT key, and CORS reflecting any origin with credentials on .NET Core 2.0;
    - Mutillidae: an auth token in session storage.
  - Juice Shop and dvcsharp were also searched by hand for the same patterns. No real instance was missed.
  - Labels were added for these classes (`benchmarks/corpora/*.labels.json`, marked `w1-`).
  - JavaScript went from 88.9% to 92.7% precision and from 85.7% to 90.5% recall. Every language stays above its
    floor.
- **Two false-alarm sources found and fixed on the way:**
  - The jQuery rule first fired on any value, which flagged third-party widgets. It now needs data from the URL
    or the request.
  - Test files used fixed keys and URLs on purpose; they are now skipped.
- **Playwright:** 17 of 17, including a new check that the **What we check** count equals the API's.

### Your project, before and after

`Unify 1.zip` on the Security page. The ZIP holds the app twice (`Unify 1` and a copy in `src/eBegin 2`), so most
findings appear in both copies.

| | Before wave 1 | After |
|---|---|---|
| Code findings | 8 (XSS through `innerHTML` and `bypassSecurityTrust`) | 26 |
| Secret | 1 (a Google API key) | 1 |
| Library vulnerabilities | 595, including 2 packages flagged as malicious and 37 critical | 595 |

The 18 new code findings are:

- **Hard-coded keys (12).** The encryption key the app uses for request payloads is defined in
  `environment.ts` and `environment.prod.ts` (`encKeyDev`, `encKeyProd`). Those files are compiled into the
  JavaScript every visitor downloads, so the key is public.
- **Fixed IV (4).** The same key is also used as the IV.
- **Plain-HTTP API address (2).**

Before this wave, the Remediate page showed only the 8 XSS findings. It now also shows the other 19 (the 18 new
code findings and the Google key) as report only, and states the 595 library vulnerabilities.

## Wave 2 in detail

Done 29 Sep 2026.

### New checks

**The wave 1 shared rules now cover Java/Kotlin and Python.** They are in `crypto.ts`, `web-config.ts` and
`injection-more.ts`:

| Rule | Java / Kotlin | Python |
|---|---|---|
| hard-coded keys | `SecretKeySpec`, `Algorithm.HMAC256`, jjwt `signWith` and `setSigningKey`, `PBEKeySpec` | `jwt.encode`, `Fernet`, `AES.new`, `app.secret_key`, `app.config["SECRET_KEY"]`, Django `SECRET_KEY` |
| fixed IVs | `IvParameterSpec`, `GCMParameterSpec` | `AES.new(..., iv)`, `iv=` and `nonce=`, `modes.CBC(...)` |
| broken ciphers | `Cipher.getInstance` with DES, 3DES, RC2, RC4, Blowfish, ECB, or bare `"AES"` (ECB by default), followed through variables and `.properties` files | `DES.new`, `ARC4.new`, `AES.MODE_ECB`, `algorithms.TripleDES`, `modes.ECB()` |
| weak randomness | `java.util.Random`, `Math.random`, `RandomStringUtils` in code that makes cookies, session values or secrets | `random.*` for a value named like a secret |
| short RSA keys | `KeyPairGenerator.initialize(1024)` | `key_size=1024`, `RSA.generate(1024)` |
| plain-HTTP addresses | `new URL`, `URI.create`, RestTemplate and WebClient | `requests` and `httpx`, settings named like URLs |
| token checks off | jjwt `parseClaimsJwt`, auth0 `JWT.decode` without `verify` | `verify_signature: False`, `verify=False`, `algorithms=["none"]`, `get_unverified_claims` |
| CORS | `@CrossOrigin("*", allowCredentials)`, a `*` origin with credentials, a reflected Origin | Flask-CORS, django-cors-headers, FastAPI |
| cookies | `setHttpOnly(false)`, `setSecure(false)`, Kotlin `isHttpOnly = false` | `set_cookie` without `httponly`, `secure=False`, `SESSION_COOKIE_*` settings |
| CSRF switched off | Spring `csrf().disable()`, lambda and Kotlin DSL forms | `@csrf_exempt`, `csrf.exempt`, `WTF_CSRF_ENABLED = False` |
| error details | `printStackTrace(response.getWriter())`, exception text in the response | `app.run(debug=True)`, `DEBUG = True`, `traceback.format_exc()` returned |
| ReDoS, log injection, mass assignment, uploads, zip slip | `Pattern.compile`, slf4j and log4j, `BeanUtils.populate`, `getOriginalFilename()`, `ZipEntry.getName()` | `re.*`, `logging`, `**request.json` and `fields = "__all__"`, `file.filename`, `tarfile.extractall` without a filter |

**New in every language: weak hash (CWE-328), low severity.** MD5 or SHA-1 used as a hash anywhere. Where the
value is a password, the stronger weak-password-hash finding is kept and this one is not repeated.

**New rules per language:**

- **Java/Kotlin:**
  - NoSQL injection;
  - template injection (Velocity, FreeMarker, Pebble);
  - open redirect;
  - class chosen by the request (`Class.forName`, CWE-470);
  - request data stored in the session (CWE-501).
- **Python:**
  - `eval`, `exec` and `compile` (CWE-95), and a module imported by a name from the request (CWE-470);
  - LDAP injection;
  - XPath injection;
  - NoSQL injection;
  - open redirect;
  - XXE;
  - request data stored in the session.

The SSRF rules are relabelled from "A10:2025 - Server-Side Request Forgery" to "A01:2025 - Broken Access
Control", as you approved. OWASP 2025 folded SSRF into A01. Ids, CWE-918 and fingerprints are unchanged.

### Changes to how the engine works

All of these are additions:

- **A sink names its language** when a rule is shared, so JavaScript's `path.join(` never fires on Python's
  `os.path.join(`.
- **A sink can report a narrower CWE:** `setSecure(false)` is CWE-614 and `setHttpOnly(false)` is CWE-1004.
- **A sink can require a value, followed through assignments** (`requireValue`). This is how
  `Cipher.getInstance(algorithm)` sees what `algorithm` holds.
- **`.properties` and config YAML are read.** When Java code calls `getProperty("cryptoAlg1", "DES/ECB/...")`, the
  value configured in the project's `.properties` or `application.yml` (and the same-shaped config YAML) is what
  runs, not the default in the code; `.properties` wins on the same key. This is how a Spring app picks its algorithms.
- **A sink can require an enclosing block** (`requireGuardedBy`), for Kotlin's `csrf { disable() }`.
- **Other fixes:**
  - a buffer filled by a random generator after it is made (`new byte[16]` then `nextBytes`) is not a fixed IV;
  - Java and Python test files are recognised (`src/test/`, `*Test.java`, `test_*.py`, `conftest.py`).
- **The corpus runner reads every text file, as the product does,** rather than only code files. That matches
  what an upload gets and includes `.properties`, templates and SQL scripts.

### How it was proved

- **Tests:** every rule has vulnerable and safe fixtures:
  - `crypto/Crypto.java`, `crypto/crypto.py`;
  - `web-config/WebConfig.java`, `SecurityConfig.kt`, `web_config.py`, `settings.py`;
  - `injection-more/*.java`, `*.py`;
  - `java/Wave2Controller.java`, `python/wave2.py`;
  - `.properties` and `application.yml` tests that check the configured value wins in both directions.

  348 API tests pass, and Playwright passes 17 of 17.
- **OWASP Benchmark (Java), scored against its official answer key.** Five more categories are now scored,
  roughly 1,200 more test cases, and none of the labels were written by us:

  | Category | Found | False alarms |
  |---|---|---|
  | Weak randomness | 218 of 218 | 0 |
  | Crypto (weak cipher) | 130 of 130 | 0 |
  | Hash | 129 of 129 | 0 |
  | Trust boundary | 83 of 83 | 0 |
  | Secure cookie | 36 of 36 | 0 |

  Java overall went from 98.2% to **99.0% precision**, at 100% recall. Before `.properties` files were read,
  crypto had 27 false alarms and hash missed 40: in both, the code's default algorithm differs from the one
  `benchmark.properties` configures.
- **pygoat (Python):**
  - Every new finding was read. The application was also searched by hand for the same patterns (eval, keys, debug,
    cookies, logging, XML, redirects, MD5).
  - That search found three things the rules missed, and the rules were fixed:
    - `set_cookie(key="token")`;
    - `secure=False` on any cookie;
    - a 6-character secret, since the minimum was 8.
  - Two false alarms were also fixed:
    - `redirect("login")`: the new Python rules now match variables by token;
    - `set_cookie(name, None)`, which clears a cookie.
  - 27 findings were labelled (`w2-` ids in `pygoat.labels.json`). Python went from 88.9% to **97.2% precision**,
    and from 66.7% to **89.7% recall**.
  - The 25 `@csrf_exempt` views are reported but not scored. Whether each one is exploitable depends on how that
    view authenticates, which was not reviewed one by one.
- **dvcsharp:** one label changed, with the reason recorded. The password-reset key is `MD5(email)`, which is a
  weak hash for a security value and fully predictable. It had been labelled "weak, but not a password hash".
- **Every language stays above its floor.** C# is 100%/100%, JavaScript is unchanged at 92.7%/90.5%, and PHP,
  Go and Ruby are unchanged.

### What the catalogue shows now

`CURRENT_WAVE = 5`: every CODE technology has the CWEs the finished stacks cover (0 planned technology gaps in the catalogue assert). Residual hygiene is absence-class checks (Express CSRF middleware never present as a line) and real-app corpus re-score (`npm run bench:corpora`).

"What we check" marks Java/Kotlin and Python "Done in wave 2"; waves 3–5 closed PHP/Go/Ruby shared packs, infra, and language parity.

## Known limits

- Wave 3 shared packs (`crypto.ts`, `web-config.ts`, `injection-more.ts`) list PHP, Go and Ruby in `SHARED_LANGUAGES` with language-specific sinks and fixtures under `test/fixtures/rules/{crypto,web-config,injection-more}/`.
- Wave 4 infra pack (`infra.ts`) covers Docker/K8s/GHA/Terraform/ASP.NET config/nginx/IIS with fixtures.
- Wave 5 language parity + catalogue honesty: `CURRENT_WAVE = 5`, 0 planned technology gaps. Missing Express CSRF middleware remains hard (absence is not a line). Go has no gadget deserialiser / XXE class (by language design; catalogue `NOT_IN_LANGUAGE`).
- Real-app `bench:corpora` (2026-12-05 continued): all language floors ok. PHP **100%/100%**; JS **100%/92.9%** after opaque `shell_exec` returns, `is_numeric` rebuilds, `$lProtectAgainst*` XSS guards, FormatError e30/e31 labels, eval→taint, DomSanitizer captcha/challenge `unless`, and Phase-2 JS/Python ProjectIndex MVPs (seed/return/class/object/require/import/re-export). Residual FNs are stored-data by design (pygoat e8, juice j18/j19/j20). Express CSRF middleware absence remains hygiene (not a line).
- Config YAML is limited to `application*.yml`, `bootstrap*.yml`, and YAML under `config/` or `resources/`, not every `.yml` in the repo.
- A key read through a qualified name in another file (`Models.User.TokenSecret`) is reported where it is
  defined, not where it is used.
