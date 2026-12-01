/**
 * The shape of a rule in our own pack (Phase 1, WP-1.2).
 *
 * Every rule carries the metadata a finding needs to be explainable and to be scored: the weakness
 * it belongs to, how confident the rule is, what an attacker gets, and what to do about it. A rule
 * without those fields fails the rule lint, because a finding nobody can act on is noise.
 */
import type { ScanLanguage } from '../tokenize';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'high' | 'medium' | 'low';
export type Likelihood = 'high' | 'medium' | 'low';
export type Impact = 'high' | 'medium' | 'low';

/** Where the dangerous value arrives. `rhs` is an assignment such as `el.innerHTML = value`. */
export interface SinkSpec {
  /** Matches the call or assignment that is dangerous. */
  re: RegExp;
  /**
   * Which argument is the dangerous one: an index, `rhs` for an assignment, `any` when every
   * argument counts (`new File(dir, name)`), or `call` for the call itself, for pattern rules about
   * calls that take no argument worth inspecting (`DocumentBuilderFactory.newInstance()`), or
   * `match` for the text the pattern matched, for sinks that are statements rather than calls
   * (`echo $x`, `include $page`, a PHP or Ruby backtick command).
   */
  focus: number | 'rhs' | 'any' | 'call' | 'match';
  /** The whole call must also match this, e.g. `shell=True`. */
  require?: RegExp;
  /** The call must not match this, e.g. a parameterised second argument. */
  unless?: RegExp;
  /**
   * The file must not contain this. For weaknesses fixed by configuring an object a few lines later:
   * an XML parser with external entities switched off is no longer an XXE finding.
   */
  unlessInFile?: RegExp;
  /**
   * The file must contain this. For sinks that are only dangerous in a particular setting: a
   * `FileName =` assignment is a command only in a file that starts processes.
   */
  requireInFile?: RegExp;
  /**
   * The sink is safe when a block around it is entered only under this condition: a file name
   * checked for slashes, `if (Url.IsLocalUrl(returnUrl))` before a redirect.
   */
  unlessGuardedBy?: RegExp;
  /**
   * The sink counts only inside a block whose header matches: Kotlin's `csrf { disable() }` is a
   * `disable()` call in a block opened by `csrf {`.
   */
  requireGuardedBy?: RegExp;
  /** Words for the trace step, e.g. "sink: cursor.execute". */
  label: string;
  /**
   * The weakness this sink reports, when it is narrower than the rule's: in the cookie rule,
   * `setSecure(false)` is CWE-614 and `setHttpOnly(false)` is CWE-1004.
   */
  cwe?: readonly number[];
  /**
   * The languages this sink is written for, in a rule shared by several: JavaScript's `path.join(`
   * would otherwise match Python's `os.path.join(`. Omitted when the pattern means the same everywhere.
   */
  languages?: readonly ScanLanguage[];
  /**
   * The value handed to the sink, followed back through the names it was assigned from, must match
   * this: `Cipher.getInstance(algorithm)` is only weak when `algorithm` holds DES, RC4 or ECB.
   */
  requireValue?: RegExp;
}

export interface ScanRule {
  /** aise.<language>.<class>.<name> */
  id: string;
  languages: readonly ScanLanguage[];
  /** `taint` needs untrusted data to reach the sink; `pattern` is dangerous on sight. */
  mode: 'taint' | 'pattern';
  cwe: readonly number[];
  owasp: readonly string[];
  severity: Severity;
  confidence: Confidence;
  likelihood: Likelihood;
  impact: Impact;
  frameworks: readonly string[];
  title: string;
  message: string;
  remediation: string;
  sinks: readonly SinkSpec[];
  /**
   * True when the value has to be built into something (concatenated, formatted, interpolated) for
   * the sink to be dangerous. SQL is like that: a bound parameter is safe. A shell command is not:
   * passing an untrusted variable alone is already the bug.
   */
  requiresConstruction?: boolean;
  /**
   * True when the value only matters while it can still be an object. Forcing it to a string is
   * enough for a database filter, where the danger is a smuggled operator, and not enough for SQL.
   */
  requiresRawValue?: boolean;
  /**
   * Pattern rules only: the value handed to the sink must not be a constant. A component that
   * renders a fixed string as HTML is not a finding; one that renders whatever it was given is.
   */
  requiresDynamicValue?: boolean;
  /**
   * Pattern rules only: the value must be fixed in the code, for keys and IVs that should never be.
   * A literal counts, and so does a literal passed through an encoder (`Buffer.from('k')`,
   * `Encoding.UTF8.GetBytes("k")`), a zero-filled buffer, an Angular `environment.x` (compiled into
   * the bundle every visitor downloads), and a variable or field assigned one of those in the file.
   */
  requiresHardcodedValue?: boolean;
  /**
   * Leave test code out: a test that signs with a fixed key, calls http://host.example or stores a
   * fake token is exercising the code, not shipping the weakness. For rules about values and settings.
   */
  skipTests?: boolean;
  /**
   * JavaScript and Python: match variables by token, so a name that only appears inside a string
   * literal (`"Hello {{ name }}"`) does not count, while `${name}` and f-string `{name}` do. Rules added
   * after Phase 1 use this; the Phase 1 rules keep the text matching they were measured with.
   */
  strictNames?: boolean;
  /**
   * Sanitisers (also listed in `sanitisers`) that only work when the value sits inside quotes in the
   * text being built: `mysqli_real_escape_string` protects `name = '$x'` and does nothing for
   * `id = $x`, where there is no quote to escape out of.
   */
  quotedSanitisers?: readonly RegExp[];
  /** Extra sanitisers on top of the shared ones. */
  sanitisers?: readonly RegExp[];
  /** Extra sources on top of the shared ones for that language. */
  sources?: readonly RegExp[];
  /** When true, trace taint exclusively from `sources` instead of mixing in HTTP request sources. */
  exclusiveSources?: boolean;
}

export interface RuleMetadataProblem {
  ruleId: string;
  problem: string;
}

const ID_PATTERN = /^aise\.(python|javascript|java|csharp|go|php|ruby|generic|sql|iac)\.[a-z0-9-]+\.[a-z0-9-]+$/;

/** The rule lint from T-P1-RUL-03: a rule missing any of this cannot ship. */
export function checkRuleMetadata(rules: readonly ScanRule[]): RuleMetadataProblem[] {
  const problems: RuleMetadataProblem[] = [];
  const seen = new Set<string>();

  for (const rule of rules) {
    const add = (problem: string) => problems.push({ ruleId: rule.id, problem });

    if (!ID_PATTERN.test(rule.id)) add('the id must read aise.<language>.<class>.<name>');
    if (seen.has(rule.id)) add('two rules share this id');
    seen.add(rule.id);

    if (!rule.languages.length) add('no language');
    if (!rule.cwe.length) add('no CWE');
    if (rule.cwe.some((c) => !Number.isInteger(c) || c <= 0)) add('a CWE is not a number');
    if (!rule.owasp.length) add('no OWASP category');
    if (!rule.sinks.length) add('no sink');
    if (!rule.title.trim()) add('no title');
    if (rule.message.trim().length < 20) add('the message does not explain the problem');
    if (rule.remediation.trim().length < 20) add('the remediation does not say what to do');
    if (!rule.frameworks.length) add('no framework listed');
    for (const sink of rule.sinks) {
      if (!sink.label.trim()) add('a sink has no label');
      if (sink.re.global) add('a sink pattern is global, which makes matching stateful');
    }
  }

  return problems;
}
