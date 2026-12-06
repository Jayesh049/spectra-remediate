# Phase 1b: every common web stack

**Decided on 27 September 2026.** The source document limits Phase 1 to Python and JavaScript or TypeScript.
You chose to go further: a customer uploads a whole project as a ZIP, and the scan has to understand whatever it
is built in. Phase 1 is not complete until this lands.

**Status, 28 September 2026: built.** All eight steps are done and every language is above its floor on real
vulnerable applications (step 7). What follows the plan below is the record of how it was built and measured.

| In the uploaded ZIP | After Phase 1b |
|---|---|
| JavaScript, TypeScript, Python | 23 rules (was 13): Express, React and Angular rules added on 28 Sep, see "Framework coverage" below |
| Java, Kotlin, C#, PHP, Go, Ruby | 40 rules, with data followed across functions, files and packages; ASP.NET Core minimal APIs and open redirects |
| Server-side templates | EJS, Pug, Handlebars, Nunjucks and Razor/Blazor: values written out unescaped |
| Every language | TLS verification turned off; MD5 or SHA-1 on a password |
| Every text file | 24 credential detectors, including `key = value` in configuration files |
| Dependencies | 24 lockfile and manifest formats in 8 ecosystems, against 320,398 OSV advisories |
| Anything not analysed | Named in the coverage panel, with the reason |

## Where we started

| In the uploaded ZIP | Before |
|---|---|
| JavaScript and TypeScript code | 8 rules: SQL and NoSQL injection, command injection, XSS (two rules), path traversal, SSRF, eval |
| Python code | 5 rules: SQL injection, command injection, path traversal, SSRF, unsafe loading |
| Java, Kotlin, C#, PHP, Go, Ruby | **Skipped without a word.** A Java project scans as "no findings" |
| Config files: `application.properties`, `appsettings.json`, YAML, Dockerfiles, shell scripts | **Never read**, so a password in them is never found |
| Dependencies | npm and Python lockfiles only |

The 100% benchmark score is 21 labelled lines in two languages. It proves the rules we have are precise on those
examples. It says nothing about real projects in other stacks. The scanner is a set of written rules, not a trained
model, and that is deliberate: every finding can be explained, and every rule can be proven by a test.

## What done means

> Upload a ZIP built on JS/TS, Python, Java, Kotlin, C#, PHP, Go or Ruby. The scan finds the injection-class
> vulnerabilities in the code, every credential in every text file, and every known-vulnerable library in every
> lockfile. It also says plainly which files it could not analyse and why. Each language is measured at 80%
> precision or better and 60% recall or better on labelled, real-world vulnerable applications.

## The coverage we are building

### Code: sources, sinks and frameworks per language

A rule fires when something an attacker controls (a **source**) reaches a dangerous call (a **sink**) without
passing through something that makes it safe (a **sanitiser**). Each language needs its own lists.

| Language | Frameworks | Untrusted input (sources) | Dangerous calls (sinks) |
|---|---|---|---|
| Java, Kotlin | Spring MVC, Servlet, JAX-RS | `getParameter`, `@RequestParam`, `@PathVariable`, `@RequestBody`, headers, cookies | JDBC `Statement.execute*`, JPA `createQuery`/`createNativeQuery`, `JdbcTemplate` with concatenation, `Runtime.exec`, `ProcessBuilder`, `new File`, `Paths.get`, `RestTemplate`, `URL.openConnection`, `ObjectInputStream.readObject`, XML parsers without XXE protection, `ScriptEngine.eval` |
| C# | ASP.NET Core, MVC, Web API | `Request.Query`, `Request.Form`, headers, cookies, `[FromQuery]`, `[FromBody]` | `SqlCommand` with concatenation, EF `FromSqlRaw`, `ExecuteSqlRaw`, `Process.Start`, `File.*`, `Path.Combine`, `HttpClient`, `BinaryFormatter`, `XmlDocument` with DTDs, `Html.Raw` |
| PHP | Laravel, WordPress, plain PHP | `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$request->input()` | `mysqli_query`, `PDO::query` with concatenation, `DB::raw`, `whereRaw`, `system`, `exec`, `shell_exec`, backticks, `include` or `require` of a variable, `file_get_contents`, `unserialize`, `echo` of raw input, `eval` |
| Go | net/http, Gin, Echo | `URL.Query().Get`, `FormValue`, Gin `c.Query`, `c.Param`, Echo `c.QueryParam` | `db.Query` or `Exec` with `fmt.Sprintf`, `exec.Command` through a shell, `os.Open`, `filepath.Join`, `http.Get`, `template.HTML` |
| Ruby | Rails, Sinatra | `params[...]`, `cookies[...]`, `request.params` | `where` or `find_by_sql` with interpolation, `system`, backticks, `IO.popen`, `File.open`, `send_file`, `open-uri`, `YAML.load`, `Marshal.load`, `html_safe`, `raw`, `eval`, `constantize` |
| JS, TS (deeper) | NestJS, Koa, Fastify added to Express | `@Query`, `@Param`, `@Body`, `ctx.query`, `request.query` | as today, plus open redirect and template injection |
| Python (deeper) | Django ORM and templates, Jinja2 added | `request.GET` in class-based views | `.extra()`, `RawSQL`, `render_template_string`, `mark_safe`, `redirect(request.args...)` |

Two checks apply to every language because they need no data flow: **TLS verification turned off** (`verify=False`,
`rejectUnauthorized: false`, `InsecureSkipVerify: true`, trust-all certificate handlers) and **weak password
hashing** (MD5 or SHA-1 applied to a password).

### Secrets: every text file

- The scan reads every text file in the ZIP, not only code. Binary files are recognised by content and skipped.
  Vendored folders (`node_modules`, `vendor`, `target`, `bin`, `obj`, `dist`, `build`, `.git`) are skipped and
  counted.
- Config formats are understood as `key=value` and `key: value`, not only quoted strings in code, so
  `spring.datasource.password=...` in a properties file is found.
- New detectors: database connection strings with passwords, JDBC URLs with credentials, Azure storage keys,
  Google service-account keys, SendGrid, Twilio, npm and PyPI tokens.
- The rule that matters most stays: the value is never stored, only its hash and a masked preview.

### Dependencies: every lockfile

New formats: Maven `pom.xml`, Gradle `gradle.lockfile` and `build.gradle`, NuGet `packages.lock.json` and
`.csproj`, Go `go.sum`, Cargo `Cargo.lock`, Composer `composer.lock`, Bundler `Gemfile.lock`, pnpm
`pnpm-lock.yaml`. Each is matched against the OSV advisories for its ecosystem. A manifest with declared ranges
but no lockfile stays a hygiene finding, as it is for npm today.

### Coverage report: never silent again

Every scan returns what it looked at: files analysed per language, and files skipped with the reason
(unsupported language, too large, binary, vendored). The Security page shows it, for example "14 files in
languages we do not analyse yet: Swift 9, Scala 5". A project in an unsupported stack can no longer look clean.

## How it fits the existing system

All of it lives inside the scan pipeline box on the architecture diagram. The tokeniser gains language modes, the
taint engine gains per-language source and sink tables, the rule catalogue gains one pack per language, and the
lockfile reader gains parsers. The findings store, fingerprints, lifecycle, API, tenancy and audit trail do not
change. The one existing behaviour that changes on purpose: the scan route reads every text file instead of only
code files and known manifests, which is exactly what "secrets in every file" means.

## How we prove it works

**Rule tests.** Every new rule gets vulnerable and safe fixtures, picked up automatically by the existing
`T-P1-RUL` runner. Every language gets tokeniser and fingerprint tests. Every lockfile format gets a parser test.

**Real-world corpora.** Well-known intentionally vulnerable apps, one or more per stack. Candidates: OWASP
Benchmark for Java, which ships its own answer key; Juice Shop (JS/TS); WebGoat (Java); DVWA (PHP); RailsGoat
(Ruby); pygoat (Python); a vulnerable .NET app and a vulnerable Go app. Each download is listed with its source and
size and asked about first. Source code only, pinned to an exact commit with a checksum, and kept outside the repo.
Where an app has no answer key, a sample of its files is labelled by reading the code, never by copying what the
scanner reported.

**Per-language gates.** The scorer reports precision and recall per language, and CI fails any language below 80%
precision or 60% recall.

**Playwright.** A mixed-stack ZIP (one small vulnerable file per language, a properties file holding a password,
a `pom.xml` with a known-vulnerable library) is uploaded and scanned in the browser. The Security page must show
findings from all seven languages, and the coverage panel must list what was skipped.

## Limits we are keeping in view

- In Java, Kotlin, C#, Go, PHP and Ruby, data is followed across functions, files and packages (step 7).
  JavaScript and Python still follow data inside one file; Phase 2 brings them the same reach. A call through
  an interface or a dependency-injected service is resolved only when one implementation matches by name.
- The engine reads tokens, not a full parse tree. Heavily metaprogrammed code, such as Ruby DSLs and Kotlin
  extension functions, will be approximated. The corpora measure how much that costs.
- C, C++, Rust, Swift, Scala and others are reported in the coverage panel as not analysed. They are not silently
  treated as clean.

## Order of work

1. File inventory and coverage report, and reading every text file. This fixes the silent skipping first.
2. Tokeniser and statement support for the new languages: the C family (Java, Kotlin, C#, Go, PHP), then Ruby.
3. Rule packs, one language at a time, each with fixtures: Java and Kotlin, then C#, PHP, Go, Ruby, then the
   deeper JS/TS and Python frameworks.
4. The two cross-language checks.
5. Secrets in config formats, and the new detectors.
6. The eight new lockfile formats, with OSV data for their ecosystems (a download, asked about first).
7. External corpora (asked about first), per-language scoring and CI floors.
8. The console: the redesign, the Scan a project control and the coverage panel. Then Playwright for Phase 0
   and Phase 1, including the mixed-stack flow. Then documentation and the redrawn architecture.

## Progress

### Step 1: file inventory and coverage report (done, 27 Sep)

- New `apps/api/src/services/scan/inventory.ts`. Every file in an upload is sorted into code (by language),
  lockfile, manifest, config or text, or skipped with a reason: vendored, binary, too large, over the read
  budget, unreadable. Vendored folders (`node_modules`, `vendor`, `target`, `bin/Debug`, `dist`...) are one record
  each, not ten thousand.
- Both scan entry points (the console's Scan button and the webhook worker) now read every text file through
  `readRepository`, so a password in `application.properties` or `appsettings.json` is searched. Lockfiles get
  their own size ceiling (30 MB), because a `package-lock.json` over 1 MB used to be dropped without a word.
- The scan result carries `coverage` (also stored in `scans.stats`): what was analysed per language, what was
  only searched for secrets, what was skipped and why, with example paths, and a plain sentence for the audit log.
- Tests: `test/inventory.test.ts` (8). The performance test now reads the skipped bundle from the coverage report.

### Step 2: reading six more languages (done, 27 Sep)

- New `scan/lexers.ts`: tokenisers for Java, Kotlin, C#, Go, PHP and Ruby. Every string form each language
  allows is read whole, including code embedded in interpolated strings: C# verbatim, interpolated and raw
  strings; Kotlin templates and raw strings; Java text blocks; Go raw strings; PHP page text, heredocs and
  nowdocs; Ruby heredocs, `%w[]` literals, symbols and regular expressions.
- New `scan/structure.ts`: statements, blocks and scopes for those languages. Semicolon languages end a
  statement at `;`; Go, Kotlin and Ruby at a line break unless the line clearly continues. A literal brace (a Go
  struct literal, a C# object initialiser, a Java array) stays inside its statement. Ruby blocks close at `end`.
  Scopes nest, so a query inside `try { }` still sees the request parameter read above it.
- The same file answers the taint engine's questions for these languages: what an assignment assigns (per
  language declaration rules), which variables an expression reads (including inside `"${...}"`, `$"{...}"`,
  `"$var"` and `"#{...}"`), whether a string is built (joined, formatted, interpolated, appended to a builder),
  and a call's arguments read from tokens.
- Finding identity: qualified names such as `UserController.search`, `Server.handle`, `<callback V::get('/users')>`
  and `<callback get('/users/:id')>`, and PHP `->`/`::` and Ruby `&.` handled as member access. A finding keeps its
  fingerprint when code moves or a variable is renamed, as in JavaScript and Python.
- A language counts as analysed only when rules exist for it, so until step 3 the coverage report still says
  "Not analysed yet: Java" rather than implying a clean result.
- JavaScript and Python are unchanged. A snapshot of tokens, statements, taint, findings and fingerprints for
  all 154 JavaScript, TypeScript and Python files in the repository was taken before the change; afterwards the
  149 files whose text did not change are identical, and the 5 that differ are the engine files edited in this
  step. The benchmark is unchanged (rules: 21 of 21, precision and recall 100%).
- Tests: `test/languages.test.ts` (22).

### Step 3: rule packs for every language (done, 27 Sep)

54 rules now, up from 13 (Python 7, JavaScript and TypeScript 9, Java and Kotlin 10, C# 7, PHP 8, Go 5, Ruby 8). Each has fixtures that must fire and must not, and passes the rule lint.

| Language | Rules | Sources it knows | Fixture findings |
| --- | --- | --- | --- |
| Java and Kotlin | SQL, command, path, SSRF, XSS, LDAP, XPath, code (ScriptEngine, SpEL, Groovy), XXE, deserialisation | servlet getters, Spring and JAX-RS parameters (by annotation and by mapping), WebFlux, Ktor | 23 |
| C# | SQL (ADO.NET, EF raw SQL, Dapper), command, path, SSRF, XSS, deserialisation (BinaryFormatter, TypeNameHandling), XXE | Request.Query/Form/Headers/Cookies, controller action parameters, [FromQuery] and friends | 14 |
| PHP | SQL (mysqli, PDO, Laravel DB and raw clauses), command (incl. backticks), path and include, SSRF (curl, Guzzle, Http), XSS (echo, <?=), eval, unserialize, XXE | superglobals, Laravel, Symfony, CodeIgniter, controller and route-closure parameters | 18 |
| Go | SQL (database/sql, sqlx, GORM), command, path, SSRF, XSS (Fprintf to the writer, template.HTML) | net/http, gorilla/mux, chi, Gin, Echo, Fiber, bodies decoded into a struct | 13 |
| Ruby | SQL (ActiveRecord, connection.execute), command (incl. backticks, %x), path, SSRF, XSS (html_safe, raw), code (eval, send, constantize, render inline), deserialisation, XXE | params, request, cookies (Rails and Sinatra) | 16 |
| JavaScript, TypeScript (added) | open redirect | Koa ctx.params, NestJS @Query/@Param/@Body parameters | 5 in the new fixture |
| Python (added) | template injection, mark_safe/Markup, Django .extra and RawSQL | Flask and FastAPI route parameters | 7 in the new fixture |

What the engine learned for this step:

- A reassignment updates the variable where it was declared, so `param = request.getHeader(...)` inside an `if`
  is still tainted after it. PHP and Ruby variables belong to the function around them.
- Parameters a framework fills from the request are sources; numbers, dates and injected services are not.
- Loop variables carry what their collection carried (`for (Cookie c : request.getCookies())`,
  `params[:ids].each do |id|`, `for _, v := range ...`).
- A value appended to a builder or list, or assigned to a property of a local object, is carried by that object.
- A string built earlier into a variable still counts as built at the sink: `stmt.executeQuery(sql)`.
- An encoder only clears the kind of sink it is for: `encodeForHTML` makes a value safe for the page, not for SQL.
- Sinks can inspect every argument, the whole call, or the matched text (for `echo`, `include`, backticks), and can
  stand down when the same file hardens the object (an XML parser with DTDs off).
- A URL whose scheme and host are fixed text is not reported as SSRF.

JavaScript and Python: the existing 13 rules behave exactly as before on every file in the repository (the
snapshot check shows no change in any finding outside the engine files and one test file whose text I edited).
The additions are new sources, new rules and two new sinks; the three new JavaScript and Python rules match
variables by token, so a name that only appears inside a string does not count.

Known limits, measured in step 7: data is followed inside one function; C# minimal-API lambdas and Kotlin
expression lambdas are not yet treated as handlers.

> **STALE (2026-12-05):** Earlier step-7 text said Razor / ERB / Blade “are not read.” They are scanned via
> `templates.ts` (`aise.*.xss.{razor,blade,erb}-raw`).

Tests: 242 in the suite, all passing. `test/rules.test.ts` runs every fixture; `test/languages.test.ts` (27)
covers reading, statements, scopes, assignments, parameters, loops and identity in the six new languages.

### Step 4: two checks in every language (done, 27 Sep)

- `aise.generic.tls.verification-disabled` (CWE-295): `verify=False`, `ssl.CERT_NONE`, `rejectUnauthorized: false`,
  `NODE_TLS_REJECT_UNAUTHORIZED=0`, `InsecureSkipVerify: true`, trust-all hostname verifiers and an empty
  `checkServerTrusted`, certificate callbacks that return true and `DangerousAcceptAnyServerCertificateValidator`,
  `CURLOPT_SSL_VERIFYPEER` false and Guzzle `'verify' => false`, Ruby `VERIFY_NONE`.
- `aise.generic.crypto.weak-password-hash` (CWE-916): MD5 or SHA-1 applied to a value named like a password or
  secret, in each language's usual form (hashlib, createHash, MessageDigest and DigestUtils, MD5.HashData, md5.Sum,
  md5(), Digest::MD5). A checksum of a file or an ETag is not reported.
- Fixtures in `test/fixtures/rules/generic`, one file per language: 20 findings, every safe case silent. Neither
  rule reports anything new elsewhere in this repository.

### Step 5: credentials in configuration, and more formats (done, 27 Sep)

- Configuration files (properties, YAML, .env, INI, TOML, JSON such as appsettings.json, XML and web.config,
  Dockerfile, docker-compose, shell scripts, .npmrc) are read as `key = value` pairs, quoted or not. Whether a
  value is a credential is decided by the words in its key (`spring.datasource.password`, `DB_PASSWORD`,
  `clientSecret`), and settings about a credential are left alone (`password_min_length`, `token_expiry`,
  `api_key_header`, `password_file`). References (`${DB_PASSWORD}`, `$VAR`, `ENC(...)`, `vault:`), ERB tags and
  local defaults (`postgres`, `root`, `admin`) are not reported.
- New detectors: database and broker addresses with a password, JDBC URLs, .NET connection strings, Azure storage
  keys, Google Cloud service-account keys, SendGrid, Twilio, npm and .npmrc tokens, PyPI, GitLab, Slack webhooks,
  OpenAI and Anthropic keys.
- A value is one finding per line: the most specific detector to recognise it wins.
- Fixed while here: the evidence line kept for a finding masked only the first copy of a secret. A key written twice
  on one line kept its second copy in clear text. Every copy is masked now, and a test holds it.
- Tests: 7 new in `test/secrets.test.ts` (16 in the file). Every fixture credential is generated at run time, so
  no token-shaped string sits in the repository.

### Step 6: lockfiles for every stack, and real advisory data (done, 27 Sep)

- New parsers: `pom.xml` (with `${property}` versions resolved; versions a parent manages are not guessed),
  `build.gradle(.kts)`, `gradle.lockfile`, NuGet `packages.lock.json`, `.csproj`/`packages.config`, `go.sum` with
  `go.mod` saying what is direct, `Cargo.lock`, `composer.lock`, `Gemfile.lock` (platform suffixes removed),
  `pnpm-lock.yaml` (versions 5 to 9) and `uv.lock`. Where a manifest and its lockfile both exist, the lockfile wins.
- Ecosystems use OSV's names (Maven, NuGet, Go, crates.io, Packagist, RubyGems) and each registry's name rules;
  versions compare the way semver does, so Go pseudo-versions and pre-releases order correctly.
- A vulnerability published under two ids (a GHSA and a RUSTSEC or GO entry for one CVE) is one finding.
- `npm run osv:refresh` (new, `scripts/osv-refresh.mjs`) downloads OSV's exports and builds the snapshot, with its
  own ZIP reader and CVSS 3 calculator (no new dependency). `--sizes` reports download sizes without downloading.
  Data lives in `%LOCALAPPDATA%\spectra\osv`, outside OneDrive; the 10-advisory seed in `data/osv/snapshot.json`
  remains the fallback, and the test run is pinned to the seed so expected findings never drift.
- Refreshed on 27 Sep with your approval: 281.7 MB from osv-vulnerabilities.storage.googleapis.com, 289,072
  records, 320,398 advisories, a 74.3 MB snapshot. It loads in 0.8 s once per process and is indexed once.
  Checked against it: SnakeYAML CVE-2022-1471, Log4Shell CVE-2021-44228 in log4j-core 2.14.1, Newtonsoft.Json,
  Nokogiri, Guzzle, Rust regex, Go x/net, lodash and Jinja2 all match.
- Tests: 9 new in `test/dependencies.test.ts`, 3 in the new `test/osv-refresh.test.ts` (ZIP reading, CVSS against
  the specification examples, OSV records into advisories). 268 in the suite, all passing.

### Step 7: real vulnerable apps, scored per language (done, 28 Sep)

Nine intentionally vulnerable applications, each downloaded with your approval, source only, pinned to a commit
with a SHA-256 in `benchmarks/corpora.lock.json`, and kept in `%LOCALAPPDATA%\spectra\corpora`, outside the repo.
Only apps whose licence allows running tools over them are used (two Go apps with no licence were left out).
`node --import tsx benchmarks/fetch-corpora.mjs` fetches them; `npm run bench:corpora` scans each one the way the
product scans an upload (the whole project at once) and scores it.

Labels: OWASP Benchmark ships its own answer key (`expectedresults-1.2.csv`), which is used as it is. The other
apps were labelled by reading their code and documentation before the scanner was run on them
(`benchmarks/corpora/*.labels.json`), with the reason for every expected finding written down. A labelled file
counts every finding in it: a finding with no matching label is a false positive. Findings in files nobody
labelled are listed as unlabelled and not scored either way.

| App | Language | Licence | True | False | Missed | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| OWASP Benchmark 1.2 | Java | GPL-2.0 | 819 | 15 | 0 | 98.2% | 100% |
| NodeGoat | JavaScript | Apache-2.0 | 4 | 0 | 2 | 100% | 66.7% |
| DVWA | PHP | GPL-3.0 | 16 | 2 | 12 | 88.9% | 57.1% |
| Mutillidae | PHP | GPL-3.0 | 20 | 5 | 2 | 80.0% | 90.9% |
| RailsGoat | Ruby | MIT | 12 | 0 | 1 | 100% | 92.3% |
| pygoat | Python | MIT | 8 | 1 | 4 | 88.9% | 66.7% |
| dvcsharp-api | C# | MIT | 4 | 0 | 0 | 100% | 100% |
| go-test-bench | Go | MIT | 11 | 0 | 0 | 100% | 100% |
| go-dvwa | Go | MIT | 2 | 0 | 0 | 100% | 100% |

Per language, against the floors of 80% precision and 60% recall (`benchmarks/corpora-thresholds.json`):

| Language | Precision | Recall | |
| --- | --- | --- | --- |
| C# | 100% | 100% | passes |
| Go | 100% | 100% | passes |
| Java | 98.2% | 100% | passes |
| JavaScript | 100% | 66.7% | passes |
| PHP | 83.7% | 72.0% | passes |
| Python | 88.9% | 66.7% | passes |
| Ruby | 100% | 92.3% | passes |

How the engine got there. The first run had Java at 42.5% recall. Each fix below came from reading a
missed or wrong finding, and each has a fixture or test holding it:

- **Declarations with a qualified type** (`java.lang.String param = ...`) were read as writes to a field, so the
  variable never became tainted. Java recall went from 42.5% to 80.5% on this alone.
- **Order matters.** Taint is now followed statement by statement: a variable that is clean when the query runs
  and tainted later is not reported, and one that is tainted when the query runs is reported even if it is
  cleaned afterwards.
- **Code that cannot run** is skipped: the dead branch of `if (constant)`, of a ternary, and the cases of a
  `switch` on a constant that do not match. A value only counts as constant when its function assigns it once.
- **Lists and maps** are followed by position and literal key, so `map.put("safe", "x"); map.get("safe")` is clean
  while `map.get("keyB")` holding the request is not.
- **Functions in the same file** are summarised once (which parameters reach the return value), so data passed
  through a helper is still followed.
- **Calls into other files and packages** (Java, Kotlin, C#, Go, PHP, Ruby). A new project index knows every
  function in the upload. When a call hands untrusted data to a function elsewhere, that function is analysed with
  that parameter tainted, and a sink it reaches is reported where it is, with a trace that starts at the caller.
  Answers are computed only when data actually arrives and are remembered, so a large project pays only for the
  paths its data takes. A call is resolved only when the answer is clear: the same file, then the named package or
  class, then a name that exists once. `os.Open` or `File.ReadAllText` never resolves to a project function that
  happens to share the name.
- **Go handlers registered in struct fields** (`Sink{Handler: execHandler}`, `s.Handler = common.GenericHandler(s)`)
  are followed through `s.Handler(mode, in, w)` to every function stored in a field of that name, including the
  closure a factory function returns. This took Go recall from 38.5% to 100%.
- **A variable declared in one case of a Go `switch`** is a new variable: the parameterised query in the safe case
  no longer inherits the tainted query from the unsafe case above it.
- **A conversion on one piece of a string clears only that piece.** In `"cp #{path} bak#{Time.now.to_i}"` the
  `.to_i` makes the timestamp safe, not the path. JavaScript and Python keep their Phase 1 behaviour here.
- **A one-line branch assigns, it does not declare.** `if (values != null) param = values[0];` was read as a new
  `param` living inside the `if`, so the outer one stayed clean. This single fix took OWASP Benchmark recall
  from 87.9% to 98.4%: path, command, SQL, LDAP and XPath injection all reached 100%.
- **An encoder inside a helper counts at the caller.** A function summary now carries what the value went
  through on its way out (`return HtmlUtils.htmlEscape(param)`), so the page sink sees the encoding while a SQL
  sink fed the same value is still reported. With two different returns nothing is assumed.
- **A number cannot carry an injection.** A variable declared as a number, boolean, date or UUID
  (`Long total = jdbc.queryForObject(sql, Long.class)`) is clean whatever it was computed from.
- **A match made by name alone never makes a value safe.** `headers.nextElement()` or `sb.append(x).toString()`
  may be matched to the one project method of that name. That match may still follow data into the method, but
  its "returns nothing tainted" answer, and any encoder inside it, are ignored. A call on the result of another
  call is now known to have a receiver, rather than being read as a bare call to the project's own `toString()`.
- **Rule corrections:** PHP escaping functions only count inside quotes (`mysqli_real_escape_string` does nothing for
  `WHERE id = $id`); C# `XmlTextReader` is no longer reported by itself, EF `FromSql` with a built string is, and
  `XmlSerializer` over a type named by the request is; a weak hash is reported only when the value hashed is the
  password itself; Ruby `File.exist?` is not a path sink (it reads and writes nothing); `encodeForHTML` counts as
  an HTML encoder whatever it is called on, ESAPI's or a project helper of the same name.

What is still wrong, from the lists above:

- OWASP Benchmark, 15 false: all fifteen print the result of an XPath query whose expression was built from the
  request. The result is the content of the server's XML file, not the request, so the answer key is right. The
  engine does not yet know that a query's result is stored data rather than the input that chose it.
- DVWA, 12 missed (57.1% on its own; PHP passes as a language with Mutillidae): 6 are values the SQL injection
  exercises echo into the page (on the high level the value comes back from the session), 2 are second-order
  SQL injection through the session, 1 is an `include` of a variable set in another file that the index page
  includes, and 3 are reflected XSS through `$_GET`, two of them behind filters that can be bypassed. 2 false:
  the "impossible" command level checks each octet with `is_numeric` and rebuilds the address, which the engine
  does not recognise as validation.
- Mutillidae residual: user XML echoed raw (and FP noise on protected security-level branches). Curl SSRF is
  covered (PHP shell-curl sink, 2026-12-05).
- NodeGoat e4 (`$where` from `req.query.threshold` into the DAO) closed by Phase 2 JS cross-file MVP
  (2026-12-05): index `this.method = (…) => {}`, re-analyse callee with the param seeded. Follow-ups: class
  methods. Phase 2 MVPs now include return-taint, class-method indexing, object-shape seed for
  `requiresRawValue`, JS require-graph path preference for `require`/`import`, Python
  `from … import` / `import … as` module-path preference, and one-hop JS/Python barrel re-exports
  (`export { x } from` / `module.exports = require(...)` / package `__init__` `from .mod import`),
  plus same-file `const mod = './x'; require(mod)`, `require('./lib/' + name)` when
  `name` is a string constant, `await import('./x')`, multi-hop barrels (up to 3), and
  Python `from .mod import` / `from ..mod import`.
  `needle.get` SSRF is covered (JS needle sink, 2026-12-05).
- pygoat: same-function `sql_query = "…"+name+…` → `.raw(sql_query)` is covered (Phase-1 constructed taint,
  2026-12-05). Remaining misses stay design limits: stored blog→template SSTI, and `Popen(..., shell=True)`
  whose callers are in another file (Phase 2).

Scan time for a whole upload: 81 s for the 2,770-file OWASP Benchmark (about 29 ms a file), 18 s for Mutillidae's
184 large PHP pages, under 3 s for every other app. Worth watching as projects grow; it is well inside the
analysis limits in `limits.ts`.

JavaScript and Python are unchanged. The snapshot of every JavaScript, TypeScript and Python file in the
repository shows no change in findings except one test file whose line numbers moved. The built-in benchmark is
unchanged: 21 of 21, precision and recall 100%.

Tests: `test/project.test.ts` (7, new) covers a Go package call, the standard-library name clash, a Ruby model
reached from a controller, a handler stored in a field, a closure from a factory, case-local variables, and a
name-only match that must not clear a value. `test/languages.test.ts` gains the one-line branch, the number
declaration and the encoder inside a helper. 278 in the suite, all passing.

### Step 8: the console, and proof in the browser (done, 28 Sep)

The console redesign is finished for the three screens a person lands on first. The API did not change: the
console calls routes that already existed.

- **The frame** (`components/Shell.tsx`): a rail on the left, grouped by what you are doing (Overview, Detect,
  Fix, Connect, Govern), the page you are on marked, and the workspace named at the foot. Below 1000px it folds
  into a bar across the top.
- **Posture** (`app/page.tsx`): the four headline numbers, and two severity mixes side by side: the scanner's
  findings still waiting for a decision (new, read from `/security/findings`) and the remediation workflow's.
  Each project row links to its security findings.
- **Security** (`app/security/page.tsx`):
  - *Scan project*: pick a project, scan it, and see how many findings it produced and how many are new.
  - *Scan coverage*: what the last scan analysed per language, what it searched for secrets, which lockfiles it
    read, and what it left out and why (a Swift file, a vendored folder). An empty list is never mistaken for a
    clean one.
  - *The list*: risk as a number with a bar, severity, what it is, where, and the decision so far. A dependency
    row names its CVE and the version that fixes it, because four advisories against one library share a title.
  - *The drawer*: the finding's message, what to do, how the data got to the sink (the trace, including calls
    into other files), the code, its rule, weakness and risk, and the decision. Dismissing or accepting still
    needs a reason. Escape closes it; focus moves into it when it opens.
- Everything from a scan is rendered as text, never as markup, as before.

**Playwright** (`e2e/`, `npm run e2e`). The run is a world of its own: it creates database `spectra_e2e` on the
local PostgreSQL, migrates and seeds it, builds the console into `apps/web/.next-e2e` (only when its source
changed) and starts it on :3100 against an API on :4100, drives the installed Chrome, and stops only what it
started. The developer's `.env`, database and running servers are never touched; `next build`'s edit to
`tsconfig.json` is put back. Sign-in details are read from the seed file, never copied into the tests.

- `e2e/phase0.e2e.mjs`: a page opened without signing in goes to sign-in; a wrong password is refused and no
  session starts; signing in lands on Posture inside the frame with the workspace named; the rail marks the page
  you are on; one workspace never sees the other's projects; signing out ends the session.
- `e2e/phase1.e2e.mjs`: a project with one flaw in each of Java, C#, Go, PHP, Ruby, Python and JavaScript, a
  database password in `application.properties` (generated on every run), `log4j-core` 2.14.1 in `pom.xml`,
  `lodash` 4.17.15 in `package-lock.json`, a vendored folder and a Swift file is uploaded from the Upload page and
  scanned from the Security page. The run checks a finding in every one of those files, Log4Shell among the
  log4j-core advisories, the password shown only masked, the coverage panel naming all seven languages, Swift as
  not analysed and the vendored folder as skipped, a finding's trace and code in the drawer, a dismissal that
  needs a reason and then sticks, and Posture counting what is still open.
- Both specs fail on any error in the page or its console, and Phase 0 checks the Posture and Security pages at
  phone width (390px): the rail folds into a bar, and nothing scrolls sideways.

What the browser runs caught, and what was fixed:

- A library with several advisories showed identical rows (four for lodash, nine for log4j-core). Each row now
  names its CVE and the version that fixes it.
- At phone width the Security page was 971px wide: the page's grid column grew to the table's natural width.
  The column is now capped at the page, and the table scrolls inside its panel. The severity chips wrap.
- The rail's links sat indented, centred by an old rule for the top bar; the folded bar on a phone stacked the
  links one per line beside the brand. Both fixed in `console.css`.
- `next build` rewrote `tsconfig.json` and `next-env.d.ts` to point at the test build; the run now restores
  both.

Architecture, redrawn from the code: `AISecurity-engineering/phase-1b/scan-pipeline-built.png` (the scan
pipeline as built) and `architecture-after-1b.png` (the whole system after this phase). Screenshots from the
last run are in `.tmp/e2e/screens`.

### Framework coverage: Express, React, .NET and Angular (added 28 Sep)

You asked how well the four stacks you use most are covered. A small realistic app for each, labelled line by
line before the scanner ran, showed the gaps:

| Stack | Before | After |
|---|---|---|
| Express | 6 of 9: missed reflected XSS through `res.send`/`res.write` (the most common Express flaw) and prototype pollution | 9 of 9, no false alarms |
| React | 5 of 6 | 5 of 6: `<a href={user.website}>` from props stays out of reach (props are not request data); a URL from the address bar or React Router is caught |
| .NET | 5 of 9: minimal APIs, open redirects and Razor views not covered | 9 of 9 |
| Angular | 2 of 4: only `bypassSecurityTrustHtml`; `ActivatedRoute` not a source | 4 of 4 |

What was added:

- **Express:** `res.send`/`res.write`/`res.end` with request data (`aise.javascript.xss.reflected-response`);
  a MongoDB `$where` built from the request (`nosqli.where-expression`); `_.merge`, `$.extend(true, …)` and
  path setters fed from the request (`proto.tainted-merge`, CWE-1321); `res.render(view, req.body)` or
  `{ ...req.body }` (`path.render-options`); request data run through the `vm` module (`codei.tainted-vm`);
  handlers written as `({ query, body }: Request) => …`; MongoDB's two-argument `update`.
- **React:** `useSearchParams`, `useParams`, `useLocation` and the Next.js router query as sources; `href`,
  `src`, `action` and `window.open` with an address from the URL (`xss.tainted-url-attribute`); `document.write`
  and `insertAdjacentHTML` in the unsanitised-HTML rule.
- **Angular:** `ActivatedRoute` parameters and query parameters (snapshot or observable) as sources; every
  `bypassSecurityTrust…` call on a variable (`xss.angular-trust-bypass`).
- **.NET:** minimal API handlers (`app.MapGet(…, (string id, AppDb db) => …)`: simple types bound from the
  request, container services left out; an `HttpRequest request` read through `request.Query[…]`); open
  redirects (`Redirect`, `Response.Redirect`, `Results.Redirect`; `LocalRedirect` and a check with
  `Url.IsLocalUrl` are safe).
- **Templates** (new `scan/templates.ts`): EJS `<%- %>`, Pug `!{ }` and `!=`, Handlebars `{{{ }}}`, Nunjucks
  `| safe`, Razor `@Html.Raw(…)` and `HtmlString`, Blazor `(MarkupString)`. A literal, a partial or a layout's
  `body` is not reported. Template files now count as analysed in the coverage panel, under their own names.
- **Guards:** a sink inside a block entered only under a check (`if (!file.includes('/'))`,
  `if (Url.IsLocalUrl(returnUrl))`) is not reported.

**The JavaScript/TypeScript engine was changed, with your approval.** Phase 1 had kept it frozen, but three
reading faults hid most flows in TypeScript code: every `{` sealed a scope, so a value read at the top of a
handler was invisible inside any `try` or `if` below it; an object literal inside a call split the statement
(`findOne({ _id: id })` lost its argument); and a type annotation hid an assignment (`let q: any = req.query.q`).
Fixing them exposed old false alarms, which were fixed at the same time: sinks written inside strings, names
matched as words (`{ email: other }` counted `email`), Sequelize queries read as MongoDB, `Array.find(fn)`,
`exec` meaning a database helper or `RegExp.exec`, ternary conditions carrying taint, string methods that
cannot return an object, route parameters and headers (always strings), and lookups such as
`sessions.get(req.cookies.token)` that return stored data. Python is untouched: its golden snapshot shows no
difference at all.

Every changed JavaScript/TypeScript finding across this repository, NodeGoat and Juice Shop is listed in
`benchmarks/out/js-engine-change-2026-09-28.txt`: 130 before, 122 after, 53 added and 61 gone. The ones gone
are old false alarms (14 Sequelize queries in Juice Shop read as MongoDB, TLS rules firing on this repository's
own rule definitions, test files that embed code in strings). The ones added are real flows in Juice Shop, the
deliberately vulnerable samples, and the new fixtures. NodeGoat's findings did not change.

**Juice Shop** (Angular and Express, MIT licence, downloaded with your approval: 16.5 MB, pinned at commit
1618a611) was labelled from its own `vuln-code-snippet` tags and by reading every route and component we claim
a weakness for. One label (`dataErasure.ts:123`, the same request spread into `res.render` in the other branch)
was added on review after the first scan pointed at it, and confirmed by reading the code.

| Juice Shop | Precision | Recall |
|---|---|---|
| Before (this morning) | 60.0% | 28.6% |
| After | 87.0% | 90.9% |

JavaScript as a language is now at 88.9% precision and 85.7% recall (NodeGoat and Juice Shop together).

Still missed or wrong in Juice Shop, and why: a subtitle file and a stored username written into HTML and into a
Pug template (stored data, which a request-based model does not follow); `eval` of arithmetic the server
generated; and two `bypassSecurityTrustHtml` calls on data the application ships itself (a pattern rule cannot
tell those from user data).

**Speed.** Juice Shop ships a copy of three.js (853 KB). File-level checks ("does this file import
`child_process`?") were being asked once per statement, which on that file took 207 seconds. They are now
asked once per file: 0.4 seconds. The same fix speeds up every language, because the Phase 1b weak-hash check
had the same shape. Juice Shop now scans in 9 seconds.

Known limits added to the list: data a user stored earlier (a database row, a file) is not treated as
untrusted; a React prop is not a source; a path cleaned with `.replace(/\.\./g, '')` is still reported (flagged
once in this repository's `routes/index.ts:445`); a database row fetched with a request value is treated as
untrusted (`routes/index.ts:540`). Vue `v-html` is not covered yet.

Tests: `test/templates.test.ts` (7, new) with fixtures under `test/fixtures/templates`; new rule fixtures
`express_frameworks.ts`, `react_links.tsx`, `angular_bypass.ts`, `MinimalApi.cs` and `AccountController.cs`.
290 in the suite, all passing; the built-in benchmark 21 of 21; the Playwright run 15 of 15, with an Angular
component, a React component, an EJS view and a Razor view added to its mixed-stack project.

### Uploads up to 10 GB (added 28 Sep)

A 497 MB project was refused on the Remediate page with "Payload Too Large". The API had a 50 MB limit
and read every upload into memory, and the console showed the HTTP status text instead of the reason.

Uploads now stream to disk up to 10 GB. ZIPs are read from disk, including ZIP64, by a hardened extractor
that follows the same rules as the tarball one. Vendored folders are never unpacked; they are recorded, so the
coverage panel still names them. The same project now uploads and is analyzed in 34 seconds.

Details, limits and settings: [docs/architecture/uploads.md](../architecture/uploads.md). Tests:
`test/uploads.test.ts` (21, new). 311 in the suite, all passing; the Playwright run is 16 of 16, including a
new check that the rail stays one column on a short window.
