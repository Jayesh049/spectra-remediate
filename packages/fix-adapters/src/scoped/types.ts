/**
 * Scoped fix engine — shared contracts.
 *
 * Everything in `scoped/` is pure: no file system, no database, no network.
 * Callers hand in file text and get back proposed edits, which keeps the engine
 * testable and keeps the "originals are never written" guarantee in the caller.
 */

/** `config` is an XML configuration file such as web.config or app.config. */
export type Language = 'js' | 'jsx' | 'ts' | 'tsx' | 'cs' | 'html' | 'cshtml' | 'config' | 'other';

/** Half-open character range [start, end). */
export interface Span {
  start: number;
  end: number;
}

/** The only region a fix for one finding is allowed to edit. */
export interface CodeScope extends Span {
  /** 1-based, inclusive. */
  startLine: number;
  /** 1-based, inclusive. */
  endLine: number;
}

/** Vulnerability classes the strategies know how to close. */
export type VulnClass =
  | 'nosql-operator-injection'
  | 'nosql-where-injection'
  | 'sql-string-building'
  | 'ef-raw-sql'
  | 'react-html-sink'
  | 'dom-html-sink'
  | 'angular-trust-bypass'
  | 'razor-raw-html'
  // One setting each in an XML configuration file (web.config).
  | 'config-compilation-debug'
  | 'config-custom-errors'
  | 'config-cookie-httponly'
  | 'config-cookie-secure'
  | 'config-forms-protection'
  | 'config-machinekey-validation'
  | 'config-directory-browse'
  | 'config-trace'
  // A protection a classic ASP.NET application's configuration leaves out (5 Oct 2026).
  | 'config-custom-error-page'
  | 'config-version-header'
  | 'config-powered-by-header'
  | 'config-server-header'
  | 'config-security-headers'
  | 'config-trace-verbs'
  | 'config-cors-any-origin'
  // The same protections where they live in the application's own C# code.
  | 'code-mvc-version-header'
  | 'code-server-header'
  | 'code-cors-any-origin';

/** A single text replacement against the ORIGINAL file content. */
export interface Edit extends Span {
  text: string;
}

/**
 * A declaration a fix needs that cannot live inside the flagged scope
 * (a helper function, an import). It is added once per file after the
 * import block and never modifies an existing line.
 */
export interface HelperRequirement {
  /** Stable id used to dedupe across findings in one file. */
  id: string;
  /** Declared identifier; insertion is skipped if the file already declares it. */
  name: string;
  /** Full source text of the declaration, already in the file's language. */
  code: string;
}

/** How a strategy behaves, used to rank alternatives against user feedback. */
export interface StrategyTraits {
  addsHelper: boolean;
  /** Rejects (throws / 400s) malicious input instead of neutralising it. */
  rejectsInput: boolean;
  /** Keeps rendering HTML markup (sanitised) rather than switching to text. */
  keepsHtml: boolean;
  /** 1 = lightest touch, 3 = strictest. */
  strictness: 1 | 2 | 3;
}

export interface ProjectFacts {
  /** Package names from every package.json in the project (deps + devDeps). */
  npmDependencies: ReadonlySet<string>;
}

export interface FixContext {
  filePath: string;
  language: Language;
  /** Full original file content. */
  content: string;
  scope: CodeScope;
  vulnClass: VulnClass;
  /** Where the detector's pattern matched, inside `scope`. */
  match: Span;
  project: ProjectFacts;
  /**
   * Choices a person made for this fix, when it needs one: the origins CORS may allow, the
   * Content-Security-Policy to send. A strategy that needs a choice nobody made says so.
   */
  options?: Readonly<Record<string, string>>;
}

/** A file a fix adds beside the one it edits, such as the error page a custom-errors fix points at. */
export interface AddedFile {
  /** Relative to the folder of the edited file. Never an existing file: an existing one is reused. */
  path: string;
  content: string;
  why: string;
}

/**
 * How much a person must be involved before a proposal is applied.
 *   SAFE_TO_AUTOFIX    the change is mechanical and behaviour-preserving; may be applied by the engine
 *                      (never to originals, only to a delivery or verification tree)
 *   REVIEW_BEFORE_FIX  the change is right in principle but touches behaviour a person should confirm
 *   MANUAL_REMEDIATION no mechanical rewrite is safe; the strategy can only describe what to do
 */
export type RemediationClass = 'SAFE_TO_AUTOFIX' | 'REVIEW_BEFORE_FIX' | 'MANUAL_REMEDIATION';

/** How likely the change is to alter something another part of the system depends on. */
export type CompatRisk = 'LOW' | 'MEDIUM' | 'HIGH';

export type StrategyOutcome =
  | {
      kind: 'fix';
      edits: Edit[];
      helpers: HelperRequirement[];
      summary: string;
      whySafer: string;
      /** Absent means the engine's conservative default: REVIEW_BEFORE_FIX at MEDIUM risk. */
      remediationClass?: RemediationClass;
      compatRisk?: CompatRisk;
      /** The control the change introduces, named: "bound parameters", "output encoding". */
      controlIntroduced?: string;
      /** What a person or the verifier runs to confirm the feature still works after the change. */
      validation?: string[];
      /** Files the fix adds beside the edited one. */
      files?: AddedFile[];
    }
  | {
      kind: 'no_safe_fix';
      reason: string;
      /** What a person should do instead, when the strategy knows (an allow-list, a typed parameter). */
      guidance?: string;
    };

/** Open/Closed: add a class of fix by registering a new strategy. */
export interface FixStrategy {
  readonly id: string;
  readonly title: string;
  readonly vulnClasses: readonly VulnClass[];
  readonly traits: StrategyTraits;
  appliesTo(ctx: FixContext): boolean;
  propose(ctx: FixContext): StrategyOutcome;
}

export interface FixProposal {
  strategyId: string;
  strategyTitle: string;
  edits: Edit[];
  helpers: HelperRequirement[];
  summary: string;
  whySafer: string;
  remediationClass: RemediationClass;
  compatRisk: CompatRisk;
  controlIntroduced: string;
  validation: string[];
  /** Files the fix adds beside the edited one (absent for most fixes). */
  files?: AddedFile[];
}

/** The engine's defaults for a strategy that does not classify its own outcome. */
export const DEFAULT_REMEDIATION_CLASS: RemediationClass = 'REVIEW_BEFORE_FIX';
export const DEFAULT_COMPAT_RISK: CompatRisk = 'MEDIUM';

/** The rule the delivery and verification steps enforce: HIGH risk is never applied by the engine. */
export function isAutoApplicable(remediationClass: RemediationClass, compatRisk: CompatRisk): boolean {
  return remediationClass === 'SAFE_TO_AUTOFIX' && compatRisk !== 'HIGH';
}

export interface GuardVerdict {
  ok: boolean;
  guard: string;
  reason?: string;
}

export type EngineResult =
  | { kind: 'fix'; proposal: FixProposal; rejected: RejectedAttempt[] }
  | { kind: 'no_safe_fix'; reason: string; guidance: string | null; rejected: RejectedAttempt[] };

export interface RejectedAttempt {
  strategyId: string;
  reason: string;
  guidance?: string;
}

/** Soft preferences parsed from user feedback; higher weight = preferred. */
export interface StrategyPreference {
  avoidHelpers?: boolean;
  avoidRejectingInput?: boolean;
  keepHtml?: boolean;
  stricter?: boolean;
}
