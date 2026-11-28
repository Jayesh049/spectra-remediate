"""The signal families, read from a candidate's body text, per sink class.

Five families, as the blueprint names them:
  known calls        a library sanitizer or encoder for the class is called on the input
  validation shape   an anchored pattern, an allow-list, a numeric parse, a character strip, a
                     length or charset check; URL and path checks count for their own classes
  naming             the function's name says what it does; generic words count half
  consistent use     the result is used right before sinks of one class (counted by the ledger
                     over the whole project; this module only recognises the sinks)
  negative           the input is concatenated into a string of the class inside the body

The patterns for known calls come from the scanner's own lists (taint.ts SANITISERS and the rule
sanitisers per class) and the common libraries beside them. They are matched on text, so a call's
arguments must mention the input or one of its aliases for the signal to count.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from spectra_analysis.sanitizers.model import CLASSES

_I = re.IGNORECASE

# ---- known sanitizer calls per class -----------------------------------------------------------

KNOWN_CALLS: dict[str, list[re.Pattern]] = {
    "xss": [
        re.compile(p)
        for p in (
            r"\bescapeHtml\s*\(", r"\bhe\s*\.\s*(?:encode|escape)\s*\(", r"\bentities\s*\.\s*encode\w*\s*\(", r"\bvalidator\s*\.\s*escape\s*\(",
            r"\bsanitizeHtml\s*\(", r"\bDOMPurify\s*\.\s*sanitize\s*\(", r"(?<![\w.])xss\s*\(", r"\bsanitizer\s*\.\s*sanitize\s*\(",
            r"\bhtml\s*\.\s*escape\s*\(", r"\bmarkupsafe\s*\.\s*escape\s*\(", r"\bbleach\s*\.\s*clean\s*\(", r"\bformat_html\s*\(",
            r"(?<![\w$])encodeForHTML(?:Attribute)?\s*\(", r"\bEncode\s*\.\s*forHtml(?:Content|Attribute)?\s*\(", r"\bStringEscapeUtils\s*\.\s*escapeHtml[34]?\s*\(",
            r"\bHtmlUtils\s*\.\s*htmlEscape\s*\(", r"\bHtmlEncoder\s*\.\s*Default\s*\.\s*Encode\s*\(", r"\b(?:WebUtility|HttpUtility|AntiXssEncoder)\s*\.\s*HtmlEncode\s*\(",
            r"\bhtmlspecialchars\s*\(", r"\bhtmlentities\s*\(", r"\bstrip_tags\s*\(", r"\besc_(?:html|attr)\s*\(", r"->\s*encodeFor(?:HTML|HTMLAttribute)\s*\(",
            r"\bhtml\s*\.\s*EscapeString\s*\(", r"\btemplate\s*\.\s*HTMLEscapeString\s*\(",
            # the entity table written by hand
            r"&lt;|&gt;|&amp;|&quot;|&#x27;|&#39;",
        )
    ],
    "sqli": [re.compile(p) for p in (r"\bencodeForSQL\s*\(", r"\bmysqli_real_escape_string\s*\(", r"->\s*real_escape_string\s*\(", r"->\s*quote\s*\(", r"\bpg_escape_(?:string|literal|identifier)\s*\(", r"\bmysql\s*\.\s*escape(?:Id)?\s*\(", r"\bsqlstring\s*\.\s*escape\s*\(", r"\bconnection\s*\.\s*quote\s*\(", r"\bquote_string\s*\(", r"\bsanitize_sql(?:_array|_like)?\b", r"\bescapeId\s*\(")],
    "nosqli": [re.compile(p) for p in (r"\bsanitizeMongoFilter\s*\(", r"\brejectMongoOperators\s*\(", r"\bmongoSanitize\s*\(", r"\bmongo-sanitize\b", r"\bsanitize\s*\(\s*req\b", r"\$\s*\.\s*(?:startsWith|indexOf)\s*\(")],
    "path": [re.compile(p) for p in (r"\bpath\s*\.\s*basename\s*\(", r"\bos\s*\.\s*path\s*\.\s*basename\s*\(", r"\bsecure_filename\s*\(", r"\bFilenameUtils\s*\.\s*getName\s*\(", r"\.getFileName\s*\(\s*\)", r"\bPath\s*\.\s*GetFileName\s*\(", r"(?<![\w.])basename\s*\(", r"\bfilepath\s*\.\s*(?:Base|Clean)\s*\(", r"\bpath\s*\.\s*(?:Base|Clean)\s*\(", r"\bFile\s*\.\s*basename\s*\(", r"\bsanitize-filename\b", r"\bsanitizeFilename\s*\(")],
    "cmdi": [re.compile(p) for p in (r"\bshlex\s*\.\s*quote\s*\(", r"\bencodeForOS\s*\(", r"\bescapeshellarg\s*\(", r"\bescapeshellcmd\s*\(", r"\bShellwords\s*\.\s*(?:escape|shellescape)\s*\(", r"\bshell-quote\b", r"\bshellQuote\s*\(", r"\bquote\s*\(\s*\w+\s*\)")],
    "ssrf": [re.compile(p) for p in (r"\bisSafeUrl\s*\(", r"\bsanitizeUrl\s*\(", r"\bssrf-req-filter\b", r"\bisPrivate\s*\(", r"\bip\s*\.\s*isPrivate\s*\(", r"\bipaddress\s*\.\s*ip_address\s*\(", r"\bIsPrivate\s*\(\s*\)", r"\bnet\s*\.\s*ParseIP\s*\(")],
    "redirect": [re.compile(p) for p in (r"\burl_for\s*\(", r"\breverse\s*\(", r"\bisSafeUrl\s*\(", r"\bsanitizeUrl\s*\(", r"\burl_has_allowed_host_and_scheme\s*\(", r"\bUrl\s*\.\s*IsLocalUrl\s*\(")],
    "ldapi": [re.compile(p) for p in (r"\bescape_filter_chars\s*\(", r"\bldapEscape\b", r"\bescapeLdap\w*\s*\(", r"\bencodeForLDAP\s*\(", r"\bLdapEncoder\s*\.\s*filterEncode\s*\(", r"\bLdapFilterEncode\s*\(", r"\bEscapeLdap\w*\s*\(")],
    "xpathi": [re.compile(p) for p in (r"\bencodeForXPath\s*\(", r"\bescapeXPath\w*\s*\(")],
    "ssti": [re.compile(p) for p in (r"\bMarkup\s*\.\s*escape\s*\(", r"\bautoescape\b", r"\bSandboxedEnvironment\s*\(")],
    "codei": [re.compile(p) for p in (r"\bast\s*\.\s*literal_eval\s*\(", r"\bJSON\s*\.\s*parse\s*\(", r"\bjson\s*\.\s*loads\s*\(")],
    "deserialize": [re.compile(p) for p in (r"\byaml\s*\.\s*safe_load\s*\(", r"\bJSON\s*\.\s*parse\s*\(", r"\bjson\s*\.\s*loads\s*\(", r"\bObjectInputFilter\b", r"\bTypeNameHandling\s*\.\s*None\b")],
    "logi": [re.compile(p) for p in (r"\.replace\s*\(\s*/[^/]*\\[rn][^/]*/g?\s*,", r"\.replace(?:All)?\s*\(\s*[\"'][^\"']*\\[rn][^\"']*[\"']", r"\bStringEscapeUtils\s*\.\s*escapeJava\s*\(", r"\bEncode\s*\.\s*forJava\s*\(", r"\bencodeURIComponent\s*\(")],
    "redos": [re.compile(p) for p in (r"\bescapeStringRegexp\s*\(", r"\b(?:_|lodash)\s*\.\s*escapeRegExp\s*\(", r"\bescapeRegExp\s*\(", r"\bRegex\s*\.\s*Escape\s*\(", r"\bPattern\s*\.\s*quote\s*\(", r"\bre\s*\.\s*escape\s*\(", r"\bregexp\s*\.\s*QuoteMeta\s*\(", r"\bpreg_quote\s*\(")],
}

# Conversions that leave nothing an attacker can use in any context (the scanner's own engine list):
# a number, a boolean, a UUID. They count as a known call for every class.
KNOWN_GENERIC: list[re.Pattern] = [
    re.compile(p)
    for p in (
        r"\b(?:parseInt|parseFloat|Number|Boolean)\s*\(", r"(?<![\w.])(?:int|float|bool)\s*\(", r"\buuid\s*\.\s*UUID\s*\(",
        r"\bInteger\s*\.\s*(?:parseInt|valueOf)\s*\(", r"\bLong\s*\.\s*(?:parseLong|valueOf)\s*\(", r"\b(?:Double|Float|Short|Byte)\s*\.\s*parse\w+\s*\(",
        r"\bBoolean\s*\.\s*parseBoolean\s*\(", r"\bUUID\s*\.\s*fromString\s*\(", r"\.to(?:Int|Long|Double|Float|Boolean)(?:OrNull)?\s*\(\s*\)",
        r"\b(?:int|long|short|byte|uint|ulong|decimal|double|float|bool|Int32|Int64|Int16|Decimal|Double|Boolean|Guid|DateTime)\s*\.\s*(?:Parse|TryParse|ParseExact)\s*\(",
        r"\bConvert\s*\.\s*To(?:Int16|Int32|Int64|UInt32|UInt64|Decimal|Double|Single|Boolean|DateTime|Byte)\s*\(",
        r"\bstrconv\s*\.\s*(?:Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)\s*\(", r"\buuid\s*\.\s*(?:Parse|MustParse)\s*\(",
        r"\b(?:intval|floatval|boolval)\s*\(", r"\(\s*(?:int|integer|float|double|bool|boolean)\s*\)\s*\$", r"\bfilter_var\s*\([^)]*FILTER_VALIDATE_(?:INT|FLOAT|BOOLEAN|BOOL)\b",
        r"\.to_(?:i|f|r|c)\b", r"(?<![\w.])(?:Integer|Float|Rational)\s*\(",
    )
]

# ---- validation shapes ---------------------------------------------------------------------------

_GENERIC = tuple(CLASSES)
VALIDATION_SHAPES: list[tuple[str, re.Pattern, tuple]] = [
    ("anchored pattern", re.compile(r"(?:/\^[^/\n]*\$/|r?[\"']\^[^\"'\n]*\$[\"']|\\A[^\"'\n]*\\[zZ]|re\.fullmatch\s*\(|\.matches\s*\(|Regex\.IsMatch\s*\(|regexp\.MustCompile\s*\(\s*`\^|preg_match\s*\(\s*[\"']/\^)"), _GENERIC),
    ("allow-list membership", re.compile(r"(?:\b(?:ALLOWED|ALLOW_?LIST|WHITELIST|allowed|allowlist|whitelist|permitted|valid\w*)\b[^\n]{0,40}\.(?:includes|has|indexOf|contains|Contains)\s*\(|\bin_array\s*\(|\b(?:in|not in)\s+(?:ALLOWED|allowed|VALID|valid|\[|\()|\bslices\.Contains\s*\()", _I), _GENERIC),
    ("numeric parse", re.compile(r"(?:\b(?:parseInt|parseFloat|Number|int|float|intval|floatval|strconv\.(?:Atoi|ParseInt|ParseFloat)|Integer\.parseInt|Long\.parseLong|(?:int|long|decimal|double|Int32|Int64|Guid)\.(?:Parse|TryParse)|Convert\.ToInt32|Number\.isInteger|Number\.isFinite|is_numeric|is_int|isdigit|ctype_digit|ctype_alnum|isalnum|isdecimal)\s*\(|\(\s*int\s*\)|!isNaN\s*\()"), _GENERIC),
    ("character strip", re.compile(r"(?:\.replace(?:All)?\s*\(\s*/\[\^[^\]]+\]/g|re\.sub\s*\(\s*r?[\"']\[\^[^\]]+\][\"']|preg_replace\s*\(\s*[\"']/\[\^[^\]]+\]/|Regex\.Replace\s*\([^,]+,\s*@?\"\[\^[^\]]+\]\"|strings\.Map\s*\(|\.replaceAll\s*\(\s*\"\[\^[^\]]+\]\")"), _GENERIC),
    ("length or charset check", re.compile(r"(?:\.length\s*[<>=!]|\blen\s*\([^)]*\)\s*[<>=!]|\.Length\s*[<>=!]|\bstrlen\s*\([^)]*\)\s*[<>=!]|\bmb_strlen\s*\(|\.test\s*\(|\bre\.(?:match|search)\s*\(|\bpreg_match\s*\(|\bRegex\.IsMatch\s*\(|\bmatches\s*\(|\.Match(?:es|String)?\s*\()"), _GENERIC),
    ("URL check", re.compile(r"(?:\bnew\s+URL\s*\(|\burlparse\s*\(|\burllib\.parse\.urlparse\s*\(|\bparse_url\s*\(|\burl\.Parse\s*\(|\bnew\s+Uri\s*\(|\bUri\.TryCreate\s*\(|\.(?:hostname|host|protocol|scheme)\b[^\n]{0,30}(?:===?|!==?|in |\.includes|\.endsWith|==)|\.startsWith\s*\(\s*[\"']/[\"']|\bstartswith\s*\(\s*[\"']/[\"'])"), ("ssrf", "redirect")),
    ("path check", re.compile(r"(?:\bpath\.(?:normalize|resolve|join)\s*\([^\n]*\n?[^\n]*\.startsWith\s*\(|\bos\.path\.(?:realpath|abspath|normpath|basename)\s*\(|\brealpath\s*\(|(?<![\w.])basename\s*\(|\bpath\.basename\s*\(|\bfilepath\.(?:Clean|Abs|Rel|Base)\s*\(|\bPath\.(?:GetFullPath|GetFileName)\s*\(|\.getCanonicalPath\s*\(|\.getFileName\s*\(\s*\)|\bFilenameUtils\.getName\s*\(|\.includes\s*\(\s*[\"']\.\.[\"']|\bcontains\s*\(\s*[\"']\.\.[\"']|\bstrpos\s*\([^,]+,\s*[\"']\.\.[\"']|\bstrings\.Contains\s*\([^,]+,\s*\"\.\.\")"), ("path",)),
]

# ---- naming --------------------------------------------------------------------------------------

CLASS_WORDS: dict[str, tuple] = {
    "xss": ("escape", "esc", "encode", "html", "sanitize", "sanitise", "clean", "strip", "purify", "entities", "entity", "markup"),
    "sqli": ("quote", "escape", "sql", "sanitize", "sanitise"),
    "nosqli": ("mongo", "nosql", "operator", "filter", "sanitize", "sanitise"),
    "path": ("basename", "path", "filename", "normalize", "normalise", "safepath", "resolve", "dir", "file"),
    "cmdi": ("shell", "arg", "quote", "escape", "command", "cmd"),
    "ssrf": ("url", "host", "allowlist", "whitelist", "allowed", "safeurl", "validateurl", "private", "internal", "target"),
    "redirect": ("redirect", "url", "safe", "allowed", "relative", "return", "next"),
    "ldapi": ("ldap", "escape", "filter"),
    "xpathi": ("xpath", "escape"),
    "ssti": ("template", "escape", "render"),
    "codei": ("literal", "parse", "safe"),
    "deserialize": ("parse", "validate", "schema", "deserialize", "load"),
    "logi": ("log", "sanitize", "sanitise", "strip", "newline", "crlf"),
    "redos": ("regex", "regexp", "pattern", "escape", "quote"),
}
GENERIC_WORDS = ("validate", "validator", "assert", "check", "verify", "ensure", "is", "clean", "sanitize", "sanitise", "normalize", "normalise", "safe", "guard", "require", "filter")

# ---- sinks per class, for the consistent-use signal ----------------------------------------------

SINKS: dict[str, re.Pattern] = {
    "sqli": re.compile(r"\b(?:query|execute|exec|prepare|rawQuery|raw)\s*\(|\b(?:SELECT|INSERT|UPDATE|DELETE)\b", _I),
    "nosqli": re.compile(r"\.(?:find|findOne|findById|updateOne|updateMany|deleteOne|deleteMany|aggregate|countDocuments)\s*\(|\$where", _I),
    "xss": re.compile(r"innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write|res\.(?:send|write|end)\s*\(|\becho\b|\bprint\s*\(|HttpResponse\s*\(|Response\s*\(|getWriter\s*\(\)|\.html\s*\(|render_template_string|Html\.Raw|@Html\.Raw|\bv-html\b", _I),
    "path": re.compile(r"\b(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|open|fopen|file_get_contents|include|require|require_once|include_once|sendFile|os\.Open|ioutil\.ReadFile|os\.ReadFile|File\.ReadAll\w*|new\s+File|Paths\.get|path\.join|os\.path\.join|filepath\.Join)\s*\(", _I),
    "cmdi": re.compile(r"\b(?:exec|execSync|spawn|spawnSync|system|popen|passthru|shell_exec|proc_open|subprocess\.\w+|os\.system|Runtime\.getRuntime|ProcessBuilder|Process\.Start|exec\.Command)\s*\(", _I),
    "ssrf": re.compile(r"\b(?:fetch|axios(?:\.\w+)?|got|request|http\.get|https\.get|requests\.\w+|urlopen|urllib\.request\.\w+|curl_init|curl_setopt|file_get_contents|http\.Get|http\.NewRequest|HttpClient|WebClient|RestTemplate|URL)\s*\(", _I),
    "redirect": re.compile(r"\b(?:redirect|res\.redirect|res\.location|header\s*\(\s*[\"']Location|sendRedirect|RedirectToAction|Redirect|http\.Redirect|redirect_to)\s*\(|Location:", _I),
    "ldapi": re.compile(r"\bldap\w*\.\w+\s*\(|\.search\s*\(\s*[\"']", _I),
    "xpathi": re.compile(r"\bxpath|\.evaluate\s*\(|\.compile\s*\(|selectNodes|SelectSingleNode", _I),
    "ssti": re.compile(r"render_template_string|Template\s*\(|\.compile\s*\(|\brender\s*\(", _I),
    "codei": re.compile(r"\b(?:eval|exec|Function|setTimeout|setInterval|vm\.run\w*|execfile|compile)\s*\(", _I),
    "deserialize": re.compile(r"\b(?:unserialize|pickle\.loads?|yaml\.load|readObject|JsonConvert\.DeserializeObject|BinaryFormatter|ObjectInputStream|JSON\.parse)\s*\(", _I),
    "logi": re.compile(r"\b(?:console\.\w+|logger\.\w+|log\.\w+|logging\.\w+|Log\.\w+|error_log|syslog)\s*\(", _I),
    "redos": re.compile(r"\bnew\s+RegExp\s*\(|\bre\.compile\s*\(|\bRegex\s*\(|\bregexp\.(?:MustCompile|Compile)\s*\(|\bpreg_\w+\s*\(", _I),
}

# ---- negative: concatenation into a string of the class -------------------------------------------

NEGATIVE: dict[str, re.Pattern] = {
    "sqli": re.compile(r"[\"'][^\"'\n]*\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|VALUES)\b[^\"'\n]*[\"']\s*(?:\+|\.|,)|\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\n]*(?:\$\{|%s|\{\})", _I),
    "xss": re.compile(r"[\"']<[a-z][^\"'\n]*[\"']\s*(?:\+|\.)|<[a-z][^\n]*(?:\$\{|%s|\{\})[^\n]*>", _I),
    "cmdi": re.compile(r"[\"'](?:sh -c|bash -c|cmd /c|rm |ls |cat |curl |wget |ping )[^\"'\n]*[\"']\s*(?:\+|\.)", _I),
    "path": re.compile(r"[\"'](?:/|\.\./|[A-Za-z]:\\)[^\"'\n]*[\"']\s*(?:\+|\.)\s*\$?\w", _I),
    "ssrf": re.compile(r"[\"']https?://[^\"'\n]*[\"']\s*(?:\+|\.)", _I),
    "redirect": re.compile(r"[\"']https?://[^\"'\n]*[\"']\s*(?:\+|\.)", _I),
}


@dataclass
class Signals:
    known_calls: dict[str, list[str]] = field(default_factory=dict)
    # A coercion that holds for every class (a numeric parse, a type cast): weaker than a known
    # call for one class, since every number parser in a project would otherwise be a sanitizer.
    generic_calls: list[str] = field(default_factory=list)
    validation: list[tuple[str, tuple]] = field(default_factory=list)
    naming: dict[str, str] = field(default_factory=dict)
    negative: dict[str, str] = field(default_factory=dict)


def _words(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [w.lower() for w in re.split(r"[\s._\-$]+", spaced) if w]


def mention(name: str) -> re.Pattern:
    """The name as a whole word, with or without PHP's `$`."""
    return re.compile(rf"(?<![\w])\$?{re.escape(name)}(?![\w])")


def _mentions(args_text: str, names: set[str]) -> bool:
    return any(mention(n).search(args_text) for n in names)


_PATTERN_TEST = re.compile(r"(?:\b(\w+)\s*\.\s*(?:MatchString|Match|match|fullmatch|search|test|IsMatch|matcher|matches)\s*\(|\bpreg_match\s*\(\s*\$?(\w+))")
_VALIDATION_WORDS = re.compile(
    r"(?:\.(?:test|match|matches|fullmatch|search|MatchString|IsMatch|includes|has|contains|Contains|indexOf|startsWith|endsWith|isdigit|isalnum|isalpha|isnumeric|isdecimal)\s*\("
    r"|\b(?:in_array|preg_match|ctype_\w+|is_numeric|is_int|is_string|filter_var|isNaN|isFinite|Number\.isInteger|validator\.\w+|strconv\.\w+|int\.TryParse|Guid\.TryParse|Uri\.TryCreate|url\.Parse|re\.(?:match|fullmatch|search))\s*\("
    r"|\b(?:in|not in)\b|\b(?:ALLOWED|ALLOW_?LIST|WHITELIST|allowed|allowlist|whitelist)\b)",
    _I,
)
_TRIVIAL_CHECK = re.compile(r"""\s*!?\s*\$?\w+(?:\s*(?:===?|!==?)\s*(?:null|None|nil|undefined|''|""))?\s*""")


def is_validation(text: str) -> bool:
    """Does this condition validate the input, rather than only test for null, empty or length?"""
    return bool(_VALIDATION_WORDS.search(text)) and not _TRIVIAL_CHECK.fullmatch(text)


_COMPILED_PATTERN_LINE = re.compile(r"^\s*(?:(?:var|const|let|final|static|private|public|protected|readonly)\s+)*(?:[\w.<>\[\],]+\s+)?\$?(\w+)\s*:?=\s*(?:regexp\.MustCompile|re\.compile|Pattern\.compile|new\s+Regex|new\s+RegExp)\s*\(\s*r?[`\"'@]+\^.*\$")
_COMPILED_PATTERN_WORDS = ("MustCompile", "re.compile", "Pattern.compile", "new Regex", "new RegExp")


def anchored_variables(file_text: str) -> set[str]:
    """Names bound to an anchored pattern anywhere in the file: `digits = regexp.MustCompile(`^[0-9]+$`)`.

    Computed once per file by the ledger: it only looks at the few lines that compile a pattern.
    """
    found = set()
    for line in file_text.split("\n"):
        if not any(w in line for w in _COMPILED_PATTERN_WORDS):
            continue
        m = _COMPILED_PATTERN_LINE.match(line)
        if m:
            found.add(m.group(1))
    return found


def read_signals(name: str, body_text: str, input_names: set[str], anchored: set[str] | None = None, returned: list[str] | None = None, derived: list[str] | None = None) -> Signals:
    """Every signal the body and the name show, before any weighting.

    `returned` holds the returned expressions and `derived` the names assigned from the input: a known
    call counts only when it sits on the way to the return (in a returned expression, or assigning a
    name that is returned), so a logging call to path.basename deep in a checker does not make it a
    path sanitizer. `anchored` holds the names the file binds to anchored patterns.
    """
    out = Signals()
    returned = returned or []
    on_the_way = list(returned)
    lines = body_text.split("\n")
    for d in derived or []:
        if any(mention(d).search(r) for r in returned):
            on_the_way.extend(line for line in lines if mention(d).search(line))
    for r in returned:
        if re.fullmatch(r"\$?\w+", r.strip()):
            name = r.strip().lstrip("$")
            on_the_way.extend(line for line in lines if mention(name).search(line) and _mentions(line, input_names) and "(" in line)
    searched = "\n".join(on_the_way) if on_the_way else body_text

    def hits_for(patterns) -> list[str]:
        found: list[str] = []
        for pattern in patterns:
            for m in pattern.finditer(searched):
                # The call must take the input (or a name derived from it); an entity table counts on its own.
                tail = searched[m.end() : m.end() + 160]
                args = tail.split(")")[0]
                if "&" in m.group(0) or _mentions(args, input_names | set(derived or [])):
                    found.append(m.group(0).strip())
                    break
        return found

    out.generic_calls = hits_for(KNOWN_GENERIC)
    for cls in CLASSES:
        hits = hits_for(KNOWN_CALLS.get(cls, []))
        if hits:
            out.known_calls[cls] = hits
    for label, pattern, classes in VALIDATION_SHAPES:
        if pattern.search(body_text):
            out.validation.append((label, classes))
    if anchored and not any(label == "anchored pattern" for label, _ in out.validation):
        if any((m.group(1) or m.group(2)) in anchored for m in _PATTERN_TEST.finditer(body_text)):
            out.validation.append(("anchored pattern", _GENERIC))
    words = _words(name)
    for cls, cls_words in CLASS_WORDS.items():
        hit = next((w for w in words if w in cls_words), None)
        if hit:
            out.naming[cls] = hit
    generic = next((w for w in words if w in GENERIC_WORDS), None)
    if generic:
        for cls in CLASSES:
            out.naming.setdefault(cls, f"{generic} (generic)")
    for cls, pattern in NEGATIVE.items():
        m = pattern.search(body_text)
        if m and _mentions(body_text[max(0, m.start() - 20) : m.end() + 80], input_names):
            out.negative[cls] = m.group(0)[:80]
    return out
