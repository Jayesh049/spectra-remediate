/**
 * More injection and file-handling checks shared by every language (coverage wave 1, 28 Sep 2026;
 * Java, Kotlin and Python added in wave 2, 29 Sep 2026): a regular expression built from the request,
 * log lines built from it, a whole request body saved into a model, an uploaded file saved under the
 * name the client chose, and archive entries written wherever their names point (zip slip).
 *
 * Each sink names the languages it is written for.
 * Fixtures: test/fixtures/rules/injection-more, one file per language.
 */
import type { ScanRule } from './types';
import { CS, GO, JS, JVM, PH, PY, RU, SHARED_LANGUAGES } from './crypto';

const INJECTION = 'A05:2025 - Injection';
const ACCESS = 'A01:2025 - Broken Access Control';
const DESIGN = 'A06:2025 - Insecure Design';
const INTEGRITY = 'A08:2025 - Software and Data Integrity Failures';
const LOGGING = 'A09:2025 - Logging and Alerting Failures';

/** Archive libraries: a file that uses one is unpacking entries whose names it did not choose. */
const ARCHIVE_IN_FILE =
  /adm-zip|unzipper|yauzl|jszip|tar-stream|node-tar|decompress|\bZipArchive\b|\bZipFile\b|ExtractToFile|\bTarEntry\b|IArchiveEntry|SharpCompress|\bZipEntry\b|\bZipInputStream\b|\bJarEntry\b|\bTarArchiveEntry\b|\bArchiveEntry\b|\bzipfile\b|\btarfile\b|archive\/zip|\bzip\.NewReader\b|Zip::File|Rubyzip/;

/** A containment check before writing: `startsWith(root)`, a canonical path, Python's commonpath. */
const CONTAINMENT_IN_FILE =
  /\.\s*startsWith\s*\(|\.\s*StartsWith\s*\(|\bgetCanonicalPath\s*\(|\.\s*startswith\s*\(|\bis_relative_to\s*\(|\bcommonpath\s*\(|\brealpath\s*\([^)]*\)\s*\.\s*startswith|strings\s*\.\s*HasPrefix\s*\(|\bfilepath\s*\.\s*Clean\b.*strings\s*\.\s*HasPrefix/;

/** Python upload objects: Flask/Werkzeug, Django, FastAPI and Starlette. */
const PY_UPLOAD_IN_FILE = /\brequest\s*\.\s*files\b|\brequest\s*\.\s*FILES\b|\bFileStorage\b|\bUploadFile\b|\bUploadedFile\b/;

export const INJECTION_MORE_RULES: readonly ScanRule[] = [
  {
    id: 'aise.generic.redos.tainted-regex',
    languages: SHARED_LANGUAGES,
    mode: 'taint',
    strictNames: true,
    cwe: [1333, 400],
    owasp: [INJECTION],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['node', 'express', '.net', 'java.util.regex', 'kotlin', 'python-re'],
    title: 'Regular expression built from untrusted input',
    message:
      'The request supplies the pattern, so an attacker can send one that takes seconds or minutes to match (catastrophic backtracking) and tie up the server, or one that matches far more than intended.',
    remediation:
      'Escape the input before it becomes part of a pattern (escape-string-regexp, _.escapeRegExp, Regex.Escape, Pattern.quote, re.escape), or match it as plain text (includes, IndexOf, contains, in). In .NET, pass a match timeout.',
    sanitisers: [
      /\bescapeStringRegexp\s*\(/,
      /\b(?:_|lodash)\s*\.\s*escapeRegExp\s*\(/,
      /\bescapeRegExp\s*\(/,
      /\bRegex\s*\.\s*(?:Escape|escape)\s*\(/,
      /\bPattern\s*\.\s*quote\s*\(/,
      /\bre\s*\.\s*escape\s*\(/,
      /\.replace\s*\(\s*\/\[[^\]]*\\\^[^\]]*\]\/g/,
      /\bpreg_quote\s*\(/,
      /\bregexp\s*\.\s*QuoteMeta\s*\(/,
      /\bRegexp\s*\.\s*escape\s*\(/,
    ],
    sinks: [
      { re: /\bnew\s+RegExp\s*\(/, focus: 0, languages: JS, label: 'sink: new RegExp' },
      { re: /(?<!\bnew\s+)(?<![\w$.])RegExp\s*\(/, focus: 0, languages: JS, label: 'sink: RegExp()' },
      { re: /\bnew\s+Regex\s*\(/, focus: 0, languages: CS, unless: /\bTimeSpan\b|matchTimeout/, label: 'sink: new Regex' },
      { re: /\bRegex\s*\.\s*(?:IsMatch|Match|Matches|Replace|Split)\s*\(/, focus: 1, languages: CS, unless: /\bTimeSpan\b|matchTimeout/, label: 'sink: Regex.IsMatch pattern' },
      // Java and Kotlin: Pattern.compile, and String methods that take a regular expression.
      { re: /\bPattern\s*\.\s*(?:compile|matches)\s*\(/, focus: 0, languages: JVM, label: 'sink: Pattern.compile' },
      { re: /\.\s*(?:matches|replaceAll|replaceFirst|split)\s*\(/, focus: 0, languages: ['java'], label: 'sink: String.matches' },
      { re: /(?<![\w.])Regex\s*\(|\.\s*toRegex\s*\(/, focus: 0, languages: ['kotlin'], label: 'sink: Regex()' },
      // Python
      { re: /\bre\s*\.\s*(?:compile|search|match|fullmatch|findall|finditer|sub|subn|split)\s*\(/, focus: 0, languages: PY, label: 'sink: re.compile' },
      // PHP
      { re: /\bpreg_(?:match|match_all|replace|filter|grep|split)\s*\(/, focus: 0, languages: PH, label: 'sink: preg_match pattern' },
      // Go
      { re: /\bregexp\s*\.\s*(?:MustCompile|Compile|CompilePOSIX)\s*\(/, focus: 0, languages: GO, label: 'sink: regexp.Compile' },
      // Ruby
      { re: /\bRegexp\s*\.\s*(?:new|compile)\s*\(/, focus: 0, languages: RU, label: 'sink: Regexp.new' },
      { re: /%r\{\s*#\{/, focus: 'match', languages: RU, label: 'sink: interpolated regex' },
    ],
  },
  {
    id: 'aise.generic.logi.tainted-log',
    languages: SHARED_LANGUAGES,
    mode: 'taint',
    strictNames: true,
    requiresConstruction: true,
    cwe: [117],
    owasp: [LOGGING],
    severity: 'low',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'low',
    frameworks: ['console', 'winston', 'pino', 'bunyan', 'microsoft.extensions.logging', 'serilog', 'slf4j', 'log4j', 'python-logging'],
    title: 'Log line built from untrusted input',
    message:
      'Request data is written into a log line as text, so a value with a line break can add fake entries to the log (a login that never happened, an alert that hides a real one) and mislead whoever reads it.',
    remediation:
      'Pass the value as a separate structured field (logger.info({ user }, "login"), LogInformation("Login {User}", user), log.info("Login {}", user)) or strip CR and LF from it before it is logged.',
    sanitisers: [
      /\.replace\s*\(\s*\/[^/]*\\[rn][^/]*\/g?\s*,/,
      /\.replace(?:All)?\s*\(\s*["'][^"']*\\[rn][^"']*["']/,
      /\bJSON\s*\.\s*stringify\s*\(/,
      /\bencodeURIComponent\s*\(/,
      /\bStringEscapeUtils\s*\.\s*escape\w*\s*\(/,
      /\bEncode\s*\.\s*forJava\s*\(/,
    ],
    sinks: [
      { re: /\bconsole\s*\.\s*(?:log|info|warn|error|debug)\s*\(/, focus: 'any', languages: JS, label: 'sink: console.log' },
      { re: /\b(?:logger|log|winston|pino|bunyan)\s*\.\s*(?:info|warn|error|debug|trace|fatal|log)\s*\(/, focus: 'any', languages: JS, label: 'sink: logger' },
      { re: /\b\w*[lL]ogger\w*\s*\.\s*Log(?:Information|Warning|Error|Debug|Trace|Critical)?\s*\(/, focus: 'any', languages: CS, label: 'sink: ILogger' },
      { re: /\b(?:log|logger|LOG|LOGGER|Log|Logger|log4j|slf4jLogger)\s*\.\s*(?:info|warn|error|debug|trace|fatal|severe|warning|fine)\s*\(/, focus: 'any', languages: JVM, label: 'sink: logger' },
      { re: /\b(?:logging|logger|log|LOG|_logger|_log|self\s*\.\s*logger|self\s*\.\s*log)\s*\.\s*(?:info|warning|warn|error|debug|critical|exception)\s*\(/, focus: 'any', languages: PY, label: 'sink: logging' },
      // PHP
      { re: /\berror_log\s*\(/, focus: 'any', languages: PH, label: 'sink: error_log' },
      { re: /\bLog\s*::\s*(?:channel\s*\([^)]*\)\s*->)?(?:info|warning|error|debug|alert|critical)\s*\(/, focus: 'any', languages: PH, label: 'sink: Log::info' },
      // Go
      { re: /\b(?:log|slog)\s*\.\s*(?:Print|Printf|Println|Info|Warn|Error|Debug)(?:f|Context|ln)?\s*\(/, focus: 'any', languages: GO, label: 'sink: log.Printf' },
      // Ruby
      { re: /\b(?:Rails\s*\.\s*logger|logger)\s*\.\s*(?:info|warn|error|debug|fatal)\s*\(/, focus: 'any', languages: RU, label: 'sink: Rails.logger' },
    ],
  },
  {
    id: 'aise.generic.massassign.whole-request',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    cwe: [915],
    owasp: [INTEGRITY],
    severity: 'medium',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['mongoose', 'sequelize', 'typeorm', 'prisma', 'express', 'asp.net-mvc', 'commons-beanutils', 'django', 'django-rest-framework', 'sqlalchemy', 'flask'],
    title: 'Whole request body saved into a record',
    message:
      'Every field the caller sends is written to the record, including ones the form never shows, so a user can set fields such as role, isAdmin, balance or ownerId on themselves.',
    remediation:
      'Copy the fields you expect one by one (or pick them with a schema such as zod, Joi, pydantic or a DTO), or list them explicitly (TryUpdateModelAsync(model, "", m => m.Name), fields = ["name", "email"]).',
    sinks: [
      {
        re: /\b(?:create|insertMany|insertOne|insert|update|updateOne|updateMany|findByIdAndUpdate|findOneAndUpdate|build|upsert|save|assign)\s*\(/,
        focus: 'call',
        languages: JS,
        require: /[(,]\s*(?:\.\.\.\s*)?(?:req|request)\s*\.\s*body\s*[,)]/,
        label: 'sink: model saved from req.body',
      },
      { re: /\bnew\s+[A-Z]\w*\s*\(\s*(?:req|request)\s*\.\s*body\s*\)/, focus: 'match', languages: JS, unless: /\bnew\s+(?:URLSearchParams|Error|Map|Set|Date|Buffer|Blob)\b/, label: 'sink: new Model(req.body)' },
      { re: /(?<=\bdata\s*:\s*)(?:\.\.\.\s*)?(?:req|request)\s*\.\s*body\b(?!\s*\.)/, focus: 'match', languages: JS, requireInFile: /prisma/i, label: 'sink: prisma data: req.body' },
      // C#: the one-argument overload binds every property the request names.
      { re: /\bTryUpdateModel(?:Async)?\s*\(\s*\w+\s*\)/, focus: 'match', languages: CS, label: 'sink: TryUpdateModel(entity)' },
      // Java and Kotlin: every request parameter copied onto a bean.
      { re: /\bBeanUtils\s*\.\s*populate\s*\(/, focus: 'call', languages: JVM, require: /\bgetParameterMap\s*\(/, label: 'sink: BeanUtils.populate(request parameters)' },
      // Python: the whole request unpacked into a model, and forms or serializers that take every field.
      {
        re: /\*\*\s*request\s*\.\s*(?:json|form|args|values|data|POST|GET|get_json\s*\(\s*\))(?:\s*\.\s*(?:dict|to_dict)\s*\(\s*\))?/,
        focus: 'match',
        languages: PY,
        label: 'sink: **request.json',
      },
      { re: /\bfields\s*=\s*["']__all__["']/, focus: 'match', languages: PY, requireInFile: /\bModelForm\b|\bModelSerializer\b/, label: "sink: fields = '__all__'" },
      // PHP: Laravel/Symfony mass assignment from the whole request.
      {
        re: /\b(?:create|update|fill|forceFill)\s*\(\s*\$request\s*->\s*all\s*\(\s*\)\s*\)/,
        focus: 'match',
        languages: PH,
        label: 'sink: create($request->all())',
      },
      // Ruby: strong-params bypass.
      {
        re: /\b(?:update|update!|update_attributes|assign_attributes)\s*\(\s*params\s*\)/,
        focus: 'match',
        languages: RU,
        unless: /\bpermit\s*\(/,
        label: 'sink: update(params)',
      },
    ],
  },
  {
    id: 'aise.generic.upload.client-file-name',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    cwe: [434, 22],
    owasp: [DESIGN],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['multer', 'express-fileupload', 'asp.net-core', 'asp.net', 'spring-web', 'servlet', 'flask', 'django', 'fastapi'],
    title: 'Uploaded file saved under the name the client chose',
    message:
      'The file is written using the name sent with the upload. A name such as ../../wwwroot/shell.aspx or ../app.py writes outside the upload folder, and a script with a server extension can then be run.',
    remediation:
      'Generate the stored name yourself (a UUID plus an extension from an allow list), keep uploads outside the web root, and check the type and size before saving. If the name must be kept, reduce it to its last part first (path.basename, Path.GetFileName, FilenameUtils.getName, secure_filename).',
    sinks: [
      // JavaScript: multer diskStorage filename callback, path.join with originalname, express-fileupload mv.
      { re: /\b(?:cb|callback|done)\s*\(\s*null\s*,/, focus: 'call', languages: JS, require: /\bfile\s*\.\s*originalname\b/, requireInFile: /multer/, label: 'sink: multer filename from originalname' },
      {
        re: /\bpath\s*\.\s*(?:join|resolve)\s*\(/,
        focus: 'call',
        languages: JS,
        require: /\.\s*originalname\b|\breq\s*\.\s*files?\s*\.\s*\w+\s*\.\s*name\b/,
        unless: /\bpath\s*\.\s*basename\s*\(/,
        label: 'sink: path built from the upload name',
      },
      { re: /\.\s*mv\s*\(/, focus: 0, languages: JS, require: /\.\s*name\b/, requireInFile: /express-fileupload|req\s*\.\s*files/, unless: /\bpath\s*\.\s*basename\s*\(/, label: 'sink: file.mv to the upload name' },
      // C#: IFormFile.FileName and HttpPostedFile.FileName.
      {
        re: /\bPath\s*\.\s*Combine\s*\(/,
        focus: 'call',
        languages: CS,
        require: /\.\s*FileName\b/,
        requireInFile: /\bIFormFile\b|\bHttpPostedFile\w*\b|\bIFormFileCollection\b/,
        unless: /\bPath\s*\.\s*GetFileName\s*\(|\bGetRandomFileName\b|\bGuid\s*\.\s*NewGuid\b/,
        label: 'sink: Path.Combine with the upload name',
      },
      {
        re: /\.\s*SaveAs\s*\(/,
        focus: 'call',
        languages: CS,
        require: /\.\s*FileName\b/,
        unless: /\bPath\s*\.\s*GetFileName\s*\(|\bGetRandomFileName\b|\bGuid\s*\.\s*NewGuid\b/,
        label: 'sink: SaveAs the upload name',
      },
      // Java and Kotlin: MultipartFile.getOriginalFilename() and Part.getSubmittedFileName().
      {
        re: /\b(?:new\s+File|File|Paths\s*\.\s*get|Path\s*\.\s*of)\s*\(|\.\s*resolve\s*\(/,
        focus: 'call',
        languages: JVM,
        require: /\b(?:getOriginalFilename|getSubmittedFileName)\s*\(\s*\)|\.\s*(?:originalFilename|submittedFileName)\b/,
        unless: /\bFilenameUtils\s*\.\s*getName\s*\(|\.\s*getFileName\s*\(\s*\)|\bUUID\s*\.\s*randomUUID\s*\(/,
        label: 'sink: path built from getOriginalFilename()',
      },
      // Python: Flask/Werkzeug file.filename, Django UploadedFile.name.
      {
        re: /\bos\s*\.\s*path\s*\.\s*join\s*\(|\.\s*save\s*\(/,
        focus: 'call',
        languages: PY,
        require: /\.\s*filename\b|\bFILES\s*\[[^\]]+\]\s*\.\s*name\b/,
        requireInFile: PY_UPLOAD_IN_FILE,
        unless: /\bsecure_filename\s*\(|\bos\s*\.\s*path\s*\.\s*basename\s*\(|\buuid\d?\s*\(/,
        label: 'sink: path built from the upload name',
      },
      // PHP
      {
        re: /\bmove_uploaded_file\s*\(/,
        focus: 'call',
        languages: PH,
        require: /\$_FILES\b|\$request\s*->\s*file\s*\(/,
        unless: /\bbasename\s*\(/,
        label: 'sink: move_uploaded_file client name',
      },
      {
        re: /\bstoreAs\s*\(/,
        focus: 'call',
        languages: PH,
        require: /\bgetClientOriginalName\s*\(\s*\)/,
        unless: /\bbasename\s*\(/,
        label: 'sink: storeAs client name',
      },
      // Go
      {
        re: /\b(?:os|ioutil)\s*\.\s*(?:WriteFile|Create|OpenFile)\s*\(/,
        focus: 'call',
        languages: GO,
        require: /\b(?:Filename|filename|OriginalFilename)\b/,
        requireInFile: /\bmultipart\b|\bFormFile\b|\bFileHeader\b/,
        unless: /\bfilepath\s*\.\s*Base\s*\(|\buuid\b/,
        label: 'sink: WriteFile with upload name',
      },
      // Ruby
      {
        re: /\bFile\s*\.\s*(?:open|write)\s*\(/,
        focus: 'call',
        languages: RU,
        require: /\boriginal_filename\b|\bparams\s*\[\s*:?file\s*\]/,
        unless: /\bFile\.basename\b|\buuid\b|SecureRandom/,
        label: 'sink: File.open upload name',
      },
    ],
  },
  {
    id: 'aise.generic.path.zip-slip',
    languages: SHARED_LANGUAGES,
    mode: 'pattern',
    cwe: [22],
    owasp: [ACCESS],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['adm-zip', 'unzipper', 'yauzl', 'jszip', 'tar-stream', 'system.io.compression', 'sharpcompress', 'java.util.zip', 'commons-compress', 'zipfile', 'tarfile'],
    title: 'Archive entry written wherever its name points (zip slip)',
    message:
      'Each entry of the archive is written to a path built from the name inside the archive. A name such as ../../app/server.js writes outside the target folder and can replace code or configuration.',
    remediation:
      'Resolve the full target path and check it is still inside the destination before writing (path.resolve(dest, name).startsWith(dest + path.sep), Path.GetFullPath(...).StartsWith(dest), getCanonicalPath().startsWith(dest), os.path.commonpath), or use an extractor that refuses such names (tarfile filter="data").',
    sinks: [
      {
        re: /\bpath\s*\.\s*(?:join|resolve)\s*\(/,
        focus: 'call',
        languages: JS,
        require: /\.\s*(?:entryName|fileName)\b|\bentry\s*\.\s*(?:path|name)\b|\bheader\s*\.\s*name\b/,
        requireInFile: ARCHIVE_IN_FILE,
        unlessInFile: CONTAINMENT_IN_FILE,
        label: 'sink: path built from an archive entry',
      },
      {
        re: /\bPath\s*\.\s*Combine\s*\(/,
        focus: 'call',
        languages: CS,
        require: /\.\s*FullName\b|\bentry\s*\.\s*(?:Key|Name)\b/,
        requireInFile: ARCHIVE_IN_FILE,
        unlessInFile: CONTAINMENT_IN_FILE,
        label: 'sink: Path.Combine with an archive entry',
      },
      // Java and Kotlin: ZipEntry.getName() in a path.
      {
        re: /\b(?:new\s+File|File|Paths\s*\.\s*get|Path\s*\.\s*of)\s*\(|\.\s*resolve\s*\(/,
        focus: 'call',
        languages: JVM,
        require: /\.\s*getName\s*\(\s*\)|\bentry\s*\.\s*name\b/,
        requireInFile: ARCHIVE_IN_FILE,
        unlessInFile: CONTAINMENT_IN_FILE,
        label: 'sink: path built from ZipEntry.getName()',
      },
      // Python: tarfile.extractall with no filter (every Python before 3.14 follows ../ and links), and
      // a member name joined into a path.
      { re: /\.\s*extractall\s*\(/, focus: 'call', languages: PY, requireInFile: /\btarfile\b/, unless: /\bfilter\s*=/, label: 'sink: tarfile.extractall without a filter' },
      {
        re: /\bos\s*\.\s*path\s*\.\s*join\s*\(/,
        focus: 'call',
        languages: PY,
        require: /\.\s*(?:filename|name)\b/,
        requireInFile: /\.\s*(?:infolist|getmembers|namelist|getnames)\s*\(/,
        unlessInFile: CONTAINMENT_IN_FILE,
        label: 'sink: path built from an archive member',
      },
      // PHP: ZipArchive::extractTo without containment.
      {
        re: /\bextractTo\s*\(/,
        focus: 'call',
        languages: PH,
        requireInFile: /\bZipArchive\b/,
        unlessInFile: CONTAINMENT_IN_FILE,
        label: 'sink: ZipArchive::extractTo',
      },
      // Go: archive/zip entry path.
      {
        re: /\bfilepath\s*\.\s*Join\s*\(/,
        focus: 'call',
        languages: GO,
        require: /\b(?:Name|FileHeader)\b/,
        requireInFile: ARCHIVE_IN_FILE,
        unlessInFile: CONTAINMENT_IN_FILE,
        label: 'sink: filepath.Join with zip entry',
      },
      // Ruby: zip entry extract.
      {
        re: /\bentry\s*\.\s*extract\s*\(/,
        focus: 'call',
        languages: RU,
        requireInFile: ARCHIVE_IN_FILE,
        unlessInFile: CONTAINMENT_IN_FILE,
        label: 'sink: zip entry.extract',
      },
    ],
  },
];
