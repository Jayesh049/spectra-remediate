/**
 * The security core's shared vocabulary (Phase 1 of the real-time engine).
 *
 * Everything the engine observes, decides and records is expressed in these shapes, so the traffic
 * engine, the analyzers, the remediation engine and the dashboard all speak the same language. Each
 * type is a plain object: it can be stored as JSON, sent over SSE, and asserted in a test.
 *
 * Two rules run through every type:
 *   - nothing here holds a secret. Header values, cookies, tokens and bodies are hashed, summarised
 *     or dropped before they reach a model (see traffic/redaction.ts).
 *   - nothing here is a claim. A finding carries the evidence that supports it and the state it has
 *     actually reached; "resolved" is a state the verification stage sets, not a word a rule says.
 */

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS' | 'HEAD' | 'TRACE' | 'CONNECT';

export type ParameterLocation = 'query' | 'path' | 'header' | 'cookie' | 'body' | 'form' | 'multipart' | 'file';

export type ParameterValueKind = 'string' | 'number' | 'boolean' | 'object' | 'array' | 'file' | 'null' | 'unknown';

/** Where a value arrives from, and what kind of thing it is. Never the value itself. */
export interface Parameter {
  name: string;
  location: ParameterLocation;
  valueKind: ParameterValueKind;
  /** How the framework binds it, when the source says: `[FromQuery]`, `[FromBody]`, a route token. */
  bindingSource?: string;
  /** Redacted shape of what was seen: length and character classes, never the text. */
  shape?: { length: number; digits: boolean; letters: boolean; symbols: boolean };
  /** Sinks the parameter is known to reach, by label, once source analysis has run. */
  reachesSinks?: string[];
  firstSeenAt?: string;
  lastSeenAt?: string;
}

export type AuthenticationScheme = 'none' | 'bearer' | 'cookie' | 'basic' | 'api-key' | 'negotiate' | 'unknown';

/** Who the request says it is, without the credential. */
export interface AuthenticationContext {
  scheme: AuthenticationScheme;
  authenticated: boolean | 'unknown';
  /** sha256 of the principal identifier, so two requests from one user can be joined. */
  principalHash?: string;
  /** Names of claims present. Values are never recorded. */
  claimNames?: string[];
  tokenType?: 'jwt' | 'opaque' | 'none';
  /** For a JWT: the header algorithm and whether it looked signed. Not the token. */
  jwt?: { alg?: string; signed: boolean; expiresAt?: string };
}

export interface SessionContext {
  /** sha256 of the session identifier. */
  sessionHash?: string;
  cookieNames: string[];
  isNew?: boolean;
}

export interface BodySummary {
  kind: 'none' | 'json' | 'xml' | 'form' | 'multipart' | 'text' | 'binary';
  bytes: number;
  /** Top-level field names for json/form/multipart. Values are never recorded. */
  fieldNames?: string[];
  files?: Array<{ fieldName: string; fileName: string | null; contentType: string | null; bytes: number }>;
  /** sha256 of the raw body, so a verification probe can prove which body it sent. */
  digest?: string;
}

/** One observed request, normalised and redacted. */
export interface HttpSecurityRequest {
  id: string;
  observedAt: string;
  /** Which observer produced it: our reverse proxy, the ASP.NET observer, or a verification probe. */
  source: 'proxy' | 'observer' | 'probe' | 'import';
  method: HttpMethod;
  scheme: 'http' | 'https';
  host: string;
  port: number;
  /** Path as requested, without the query string. */
  path: string;
  /** Route template when known: `/api/users/{id}`. Runtime observers and source analysis both fill this. */
  routeTemplate?: string;
  parameters: Parameter[];
  /** Header names, and values only for the allow-listed, non-sensitive ones (content-type, accept...). */
  headers: Record<string, string | null>;
  cookieNames: string[];
  contentType: string | null;
  body: BodySummary;
  authentication: AuthenticationContext;
  session: SessionContext;
  /** sha256 of the client address, so a burst from one address can be seen without keeping the address. */
  clientHash?: string;
  /** From the observer middleware, when present. */
  handler?: HandlerLocation;
  /**
   * SPECTRA sent this itself (the API client, or a person using the running copy through the proxy).
   * It fills the endpoint map like any request, but never counts as an outside hit for exposure or risk.
   */
  testTraffic?: boolean;
}

export interface HandlerLocation {
  file?: string;
  className?: string;
  methodName?: string;
  line?: number;
  /** Controller/action or minimal-API handler as the framework names it. */
  displayName?: string;
}

export interface HttpSecurityResponse {
  requestId: string;
  statusCode: number;
  headers: Record<string, string | null>;
  contentType: string | null;
  bytes: number;
  durationMs: number;
  redirectLocation?: string | null;
  /** sha256 of the body, for differential comparison during verification. */
  digest?: string;
  /** A short, redacted excerpt kept only for verification probes, never for ordinary traffic. */
  excerpt?: string;
}

export type EndpointDiscovery = 'runtime' | 'source' | 'both';

export type AuthorizationRequirement = {
  required: boolean | 'unknown';
  policies: string[];
  roles: string[];
  allowAnonymous?: boolean;
};

/** One route the application serves, as the union of what was observed and what the code declares. */
export interface Endpoint {
  id: string;
  applicationId: string;
  host: string;
  method: HttpMethod;
  routeTemplate: string;
  discoveredBy: EndpointDiscovery;
  handler?: HandlerLocation;
  authentication: 'required' | 'anonymous' | 'unknown';
  authorization: AuthorizationRequirement;
  parameters: Parameter[];
  /** Outside requests seen on the endpoint. SPECTRA's own test traffic is counted apart, in testHitCount. */
  hitCount: number;
  testHitCount?: number;
  firstSeenAt: string;
  lastSeenAt: string;
  /** Status codes seen, for the exposure map. */
  statusCodes?: Record<string, number>;
}

export type EvidenceKind =
  | 'static-analysis'
  | 'data-flow'
  | 'configuration'
  | 'dependency'
  | 'runtime-observation'
  | 'traffic-analysis'
  | 'evidence-correlation'
  | 'security-verification';

/** One fact that supports (or weakens) a finding, with where it came from. */
export interface Evidence {
  id: string;
  kind: EvidenceKind;
  /** One sentence a person can read. */
  summary: string;
  /** Structured detail: the trace, the config key, the probe pair, the package. */
  detail: Record<string, unknown>;
  location?: { path: string; line?: number; endLine?: number };
  requestId?: string;
  /** Whether this evidence supports the finding or argues against it. */
  direction: 'supports' | 'weakens';
  /** How much this piece moves confidence, 0 to 1. */
  weight: number;
  collectedAt: string;
  /** Can the same evidence be produced again from what was stored? Probes must be. */
  reproducible: boolean;
}

export type FindingOrigin = 'CODE' | 'CONFIGURATION' | 'DEPENDENCY' | 'RUNTIME' | 'ARCHITECTURE' | 'BUSINESS_LOGIC';

/**
 * The lifecycle a finding moves through. The order is the mandate's; the side states are the
 * decisions a person or the verifier can make at almost any point.
 */
export type LifecycleState =
  | 'observed'
  | 'potential'
  | 'analyzed'
  | 'evidence_collected'
  | 'safely_confirmed'
  | 'verified'
  | 'risk_assessed'
  | 'remediation_generated'
  | 'fixed'
  | 'rechecked'
  | 'resolved'
  | 'false_positive'
  | 'accepted_risk'
  | 'reopened'
  | 'manual_verification_required';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface Confidence {
  /** 0 to 1. */
  score: number;
  band: 'high' | 'medium' | 'low';
  /** Each contribution, so the number can be explained. */
  factors: Array<{ label: string; delta: number }>;
}

/** WHERE: every location the finding can be pinned to. Fields absent when unknown, never guessed. */
export interface WhereFacts {
  repository?: string;
  project?: string;
  file?: string;
  className?: string;
  methodName?: string;
  startLine?: number;
  endLine?: number;
  endpoint?: { method: HttpMethod; routeTemplate: string };
  parameter?: { name: string; location: ParameterLocation };
  configuration?: { file: string; key: string };
  dependency?: { name: string; version: string; ecosystem: string };
}

/** WHY: the chain from input to weakness. Each step is a fact with a location when there is one. */
export interface RootCauseStep {
  stage: 'input' | 'missing_control' | 'unsafe_processing' | 'sensitive_sink' | 'weakness' | 'potential_impact';
  text: string;
  location?: { path: string; line?: number };
}

export interface RootCause {
  summary: string;
  chain: RootCauseStep[];
  /** The same chain after the recommended fix: input -> control -> safe processing -> protected sink. */
  afterFix?: RootCauseStep[];
}

/** WHAT CAN HAPPEN, kept honest: confirmed by evidence, or possible given the weakness. */
export interface ImpactAssessment {
  technical: ImpactStatement[];
  application: ImpactStatement[];
  data: ImpactStatement[];
  business: ImpactStatement[];
}

export interface ImpactStatement {
  text: string;
  certainty: 'confirmed' | 'possible';
}

export interface RiskAssessment {
  score: number;
  band: 'critical' | 'high' | 'medium' | 'low';
  inputs: Record<string, number | string | boolean>;
  why: string;
  /** Whether the code is reachable from an observed endpoint. */
  exposed: boolean | 'unknown';
}

export type RemediationClass = 'SAFE_TO_AUTOFIX' | 'REVIEW_BEFORE_FIX' | 'MANUAL_REMEDIATION';
export type CompatibilityRisk = 'LOW' | 'MEDIUM' | 'HIGH';

/** WHAT CHANGES AFTER FIXING, section by section as the mandate asks. */
export interface ChangeExplanation {
  before: string;
  after: string;
  securityBehaviour: string;
  functionalBehaviour: string;
  userExperience: string;
  compatibility: Array<{ area: CompatibilityArea; effect: string; risk: CompatibilityRisk }>;
}

export type CompatibilityArea =
  | 'frontend'
  | 'api-consumers'
  | 'database'
  | 'authentication'
  | 'authorization'
  | 'file-uploads'
  | 'integrations'
  | 'third-party-clients'
  | 'configuration'
  | 'performance';

export interface Remediation {
  id: string;
  findingId: string;
  classification: RemediationClass;
  compatibilityRisk: CompatibilityRisk;
  strategyId: string;
  title: string;
  /** The finding as it was when the fix was proposed. */
  originalFinding: { ruleId: string; file: string; startLine: number; endLine: number };
  proposedChange: { file: string; before: string; after: string; unifiedDiff: string };
  reason: string;
  securityControlIntroduced: string;
  rollback: { originalSha256: string; reversePatch: string };
  validationProcedure: string[];
  explanation: ChangeExplanation;
  /** Whether the engine may apply it without a person: only SAFE_TO_AUTOFIX with LOW or MEDIUM risk. */
  autoApplicable: boolean;
  createdAt: string;
}

export type VerificationKind = 'safe-probe' | 'build' | 'functional-test' | 'security-recheck' | 'regression' | 'compare';

export type VerificationOutcome = 'confirmed' | 'not_confirmed' | 'inconclusive' | 'passed' | 'failed' | 'skipped';

export interface VerificationResult {
  id: string;
  findingId: string;
  kind: VerificationKind;
  outcome: VerificationOutcome;
  summary: string;
  detail: Record<string, unknown>;
  /** Where the check ran. Verification never runs outside an authorised scope. */
  scope: { host: string; authorizedBy: 'allowlist' | 'lab' | 'user' };
  nonDestructive: true;
  reproducible: boolean;
  startedAt: string;
  finishedAt: string;
  /** Evidence produced by this check, already attached to the finding. */
  evidenceIds: string[];
}

/** The whole post-fix run: fix -> build -> functional -> security re-check -> regression -> compare. */
export interface SecurityTestResult {
  findingId: string;
  remediationId: string;
  steps: VerificationResult[];
  /** The state the finding may move to. Only `resolved` when every required step passed. */
  finalState: 'resolved' | 'manual_verification_required' | 'fixed' | 'reopened';
  summary: string;
  finishedAt: string;
}

export interface SecurityFinding {
  id: string;
  tenantId: string;
  projectId: string;
  /** Stable identity across observations: the same weakness seen twice is one finding. */
  fingerprint: string;
  /** Weakness class in our own vocabulary: `sql-injection`, `xss`, `missing-authorization`... */
  weakness: string;
  ruleId: string;
  title: string;
  cwe: number[];
  severity: Severity;
  confidence: Confidence;
  state: LifecycleState;
  origin: FindingOrigin;
  where: WhereFacts;
  rootCause?: RootCause;
  impact?: ImpactAssessment;
  detectionSources: EvidenceKind[];
  evidence: Evidence[];
  risk?: RiskAssessment;
  remediation?: Remediation;
  verification: VerificationResult[];
  createdAt: string;
  updatedAt: string;
}
