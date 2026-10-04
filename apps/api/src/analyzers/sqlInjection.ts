/**
 * SQL injection analyzer (Phase 4; mandate sections 8-10, priority 10).
 *
 * It reuses the taint rule `aise.*.sqli.tainted-sql-string` for candidates and the .NET semantics
 * for the construction proof, then explains the finding (root cause chain, impact split) and — only
 * when asked, and only inside an authorised scope — confirms it with benign, non-destructive probes:
 * a boolean pair (`' OR '1'='1` vs `' OR '1'='2`) and a lone quote. Nothing it sends writes, deletes
 * or alters data; every probe is recorded so the result can be reproduced.
 */
import { createHash } from 'node:crypto';
import { nanoid } from 'nanoid';
import { makeEvidence } from '../security-core';
import type { Evidence, ImpactAssessment, Remediation, RootCause, SecurityFinding, VerificationResult } from '../security-core';
import { proposeRemediation } from '../services/remediation/proposal';
import { assertAuthorizedUrl, authorizationSource, UnauthorizedTargetError } from '../traffic/authorizedScope';
import { BaseAnalyzer } from './base';
import type { AnalysisTarget, Candidate, VerificationScope } from './types';

/** The subset of `fetch` the prober needs, so a test can supply a local server or a stub. */
export type FetchLike = (url: string, init: { method: string; signal: AbortSignal; headers?: Record<string, string> }) => Promise<{ status: number; text(): Promise<string> }>;

export interface SqlProbe {
  label: 'baseline' | 'tautology' | 'contradiction' | 'quote';
  method: string;
  /** The path and query actually sent. The payloads are our own benign strings, never a secret. */
  target: string;
  status: number | null;
  bytes: number;
  /** sha256 of the body, truncated: enough to tell two responses apart, never the body itself. */
  bodyHash: string;
  durationMs: number;
  error?: string;
}

const SQLI_RULES = ['aise.csharp.sqli.tainted-sql-string', 'aise.javascript.sqli.tainted-sql-string', 'aise.python.sqli.tainted-sql-string', 'aise.java.sqli.tainted-sql-string', 'aise.php.sqli.tainted-sql-string', 'aise.go.sqli.tainted-sql-string', 'aise.ruby.sqli.tainted-sql-string'];

const BASE_VALUE = 'spectra';
const PAYLOADS: Record<SqlProbe['label'], string> = {
  baseline: BASE_VALUE,
  tautology: `${BASE_VALUE}' OR '1'='1`,
  contradiction: `${BASE_VALUE}' OR '1'='2`,
  quote: `${BASE_VALUE}'`,
};

export class SqlInjectionAnalyzer extends BaseAnalyzer {
  readonly id = 'sql-injection';
  readonly name = 'SQL injection';
  readonly cwe = [89] as const;
  readonly priority = 10;
  protected readonly ruleIds = SQLI_RULES;

  /** Base evidence (rule hit, taint trace) plus a one-line construction proof from the snippet. */
  override async collectEvidence(candidate: Candidate, target: AnalysisTarget): Promise<Evidence[]> {
    const evidence = await super.collectEvidence(candidate, target);
    const snippet = candidate.raw?.snippet ?? '';
    const construction = constructionOf(snippet);
    if (construction) {
      evidence.push(
        makeEvidence({
          kind: 'static-analysis',
          summary: `The SQL is built by ${construction} rather than passed as parameters`,
          detail: { construction, sink: candidate.raw?.extra?.sink ?? 'the SQL sink' },
          location: candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined,
          weight: 0.8,
        }),
      );
    }
    return evidence;
  }

  /** WHY: input -> missing control -> unsafe construction -> DB sink -> weakness, and the same chain once fixed. */
  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const endpoint = candidate.where.endpoint;
    const parameter = candidate.where.parameter;
    const where = candidate.where.className && candidate.where.methodName ? `${candidate.where.className}.${candidate.where.methodName}` : (candidate.where.file ?? 'the handler');
    const sink = String(candidate.raw?.extra?.sink ?? 'a database call').replace(/^sink:\s*/, '');
    const inputText = parameter
      ? `Untrusted input arrives in parameter ${parameter.name} (${parameter.location})${endpoint ? ` of ${endpoint.method} ${endpoint.routeTemplate}` : ''}`
      : endpoint
        ? `Untrusted input arrives on ${endpoint.method} ${endpoint.routeTemplate}`
        : 'Untrusted input reaches this code';
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    return {
      summary: `A caller-controlled value reaches ${sink} as part of the SQL text in ${where}.`,
      chain: [
        { stage: 'input', text: inputText, location: loc },
        { stage: 'missing_control', text: 'The value is neither bound as a parameter nor restricted to a safe set before it is used in SQL.', location: loc },
        { stage: 'unsafe_processing', text: `It is ${constructionOf(candidate.raw?.snippet ?? '') ?? 'concatenated'} into the SQL string.`, location: loc },
        { stage: 'sensitive_sink', text: `${sink} runs the resulting string against the database.`, location: loc },
        { stage: 'weakness', text: 'An attacker controls part of the executed SQL: SQL injection (CWE-89).', location: loc },
      ],
      afterFix: [
        { stage: 'input', text: inputText, location: loc },
        { stage: 'missing_control', text: 'The value is bound as a parameter (or, for an identifier such as a sort column, checked against an allow-list).' },
        { stage: 'unsafe_processing', text: 'The SQL text is now constant; the value travels separately as a typed parameter.' },
        { stage: 'sensitive_sink', text: `${sink} runs a fixed statement; the value can no longer change its shape.` },
        { stage: 'weakness', text: 'The input can no longer alter the query, so the injection is closed.' },
      ],
    };
  }

  /** WHAT CAN HAPPEN. Possible until a probe confirms it; the verifier upgrades what it proves. */
  protected override impact(candidate: Candidate): ImpactAssessment | undefined {
    const reads = 'read';
    return {
      technical: [{ text: "Arbitrary SQL runs with the application's database account, limited only by that account's permissions.", certainty: 'possible' }],
      application: [{ text: 'Access checks written as SQL predicates (WHERE user_id = ...) can be bypassed by widening the query.', certainty: 'possible' }],
      data: [{ text: `Any data the query's connection can reach may be ${reads}, and where the statement writes, altered.`, certainty: 'possible' }],
      business: [{ text: 'Exposure or tampering of the affected records, with the breach-notification and trust costs that follow.', certainty: 'possible' }],
    };
  }

  /**
   * A bounded, non-destructive confirmation against an authorised target only. GET endpoints only;
   * a boolean differential and an error differential; every probe recorded. Confirms or steps back.
   */
  override async confirmSafely(finding: SecurityFinding, scope: VerificationScope, target?: AnalysisTarget): Promise<VerificationResult[]> {
    const started = new Date().toISOString();
    const endpoint = finding.where.endpoint;
    const parameter = finding.where.parameter;

    let base: URL;
    try {
      base = assertAuthorizedUrl(scope.baseUrl);
    } catch (error) {
      if (error instanceof UnauthorizedTargetError) return [this.skip(finding, scope, started, `target ${error.host} is not in the authorised scope; no probe was sent`)];
      throw error;
    }
    if (!endpoint) return [this.skip(finding, scope, started, 'the finding is not tied to an endpoint yet; correlate it with traffic before probing')];
    if (endpoint.method !== 'GET') return [this.skip(finding, scope, started, `only GET endpoints are probed non-destructively; ${endpoint.method} is left for a person`)];
    if (!parameter || parameter.name.startsWith('Request.')) return [this.skip(finding, scope, started, 'no single request parameter is known to carry the injection; probing would be guesswork')];

    const fetchImpl = (target?.facts?.fetch as FetchLike | undefined) ?? defaultFetch;
    const budget = Math.max(4, Math.min(scope.maxRequests ?? 8, 8));
    const probes: SqlProbe[] = [];
    let sent = 0;
    for (const label of ['baseline', 'tautology', 'contradiction', 'quote'] as const) {
      if (sent >= budget) break;
      sent += 1;
      probes.push(await sendProbe(fetchImpl, endpoint.method, base, endpoint.routeTemplate, parameter, label, scope));
    }

    const finished = new Date().toISOString();
    const by = (label: SqlProbe['label']) => probes.find((p) => p.label === label);
    const baseline = by('baseline');
    const tautology = by('tautology');
    const contradiction = by('contradiction');
    const quote = by('quote');

    const transportFailed = probes.some((p) => p.status === null);
    const errorDifferential = !!quote && !!baseline && quote.status !== null && baseline.status !== null && quote.status >= 500 && baseline.status < 500;
    const booleanDifferential =
      !!tautology &&
      !!contradiction &&
      tautology.status !== null &&
      contradiction.status !== null &&
      tautology.status < 400 &&
      contradiction.status < 400 &&
      (tautology.bytes !== contradiction.bytes || tautology.bodyHash !== contradiction.bodyHash) &&
      tautology.bytes >= (baseline?.bytes ?? 0);

    const confirmed = errorDifferential || booleanDifferential;
    const reasons: string[] = [];
    if (booleanDifferential) reasons.push("the tautology (' OR '1'='1) returned a different, larger result than the contradiction (' OR '1'='2), so the boolean changed the query");
    if (errorDifferential) reasons.push("a single quote broke the statement (server error) while the benign value did not, so the quote reached the SQL parser");

    const scopeRecord = { host: base.hostname, authorizedBy: (scope.authorizedBy ?? authorizationSource(base.hostname)) as VerificationResult['scope']['authorizedBy'] };
    const evidenceIds: string[] = [];
    const result: VerificationResult = {
      id: nanoid(),
      findingId: finding.id,
      kind: 'safe-probe',
      outcome: confirmed ? 'confirmed' : transportFailed ? 'inconclusive' : 'not_confirmed',
      summary: confirmed
        ? `SQL injection confirmed on ${endpoint.method} ${endpoint.routeTemplate} (${parameter.name}): ${reasons.join('; ')}.`
        : transportFailed
          ? `Could not reach ${endpoint.method} ${endpoint.routeTemplate} to confirm; ${probes.find((p) => p.error)?.error ?? 'no response'}.`
          : `No differential on ${endpoint.method} ${endpoint.routeTemplate} (${parameter.name}): the benign and malicious probes behaved the same, so the weakness is not confirmed here.`,
      detail: { endpoint: `${endpoint.method} ${endpoint.routeTemplate}`, parameter: `${parameter.location}:${parameter.name}`, differentials: { boolean: booleanDifferential, error: errorDifferential }, probes },
      scope: scopeRecord,
      nonDestructive: true,
      reproducible: true,
      startedAt: started,
      finishedAt: finished,
      evidenceIds,
    };
    return [result];
  }

  /**
   * A classified proposal from the scoped fix engine: parameterise for the API the code uses, or a
   * MANUAL_REMEDIATION with guidance when the value is an identifier, keyword or clause. Never applied here.
   */
  override async generateRemediation(finding: SecurityFinding, target: AnalysisTarget): Promise<Remediation | null> {
    if (!target.files) return null;
    const raw = target.rawFindings?.find((r) => r.fingerprint === finding.fingerprint);
    return proposeRemediation({
      finding,
      files: target.files,
      source: raw
        ? {
            ruleId: raw.ruleId,
            file: raw.location.path,
            startLine: raw.location.startLine,
            endLine: raw.location.endLine,
            startCol: raw.location.startCol,
            endCol: raw.location.endCol,
            trace: raw.trace,
            sink: String(raw.extra?.sink ?? ''),
          }
        : undefined,
    });
  }

  /** Evidence a caller can attach when a probe confirms the finding. */
  static confirmationEvidence(result: VerificationResult): Evidence | null {
    if (result.outcome !== 'confirmed') return null;
    return makeEvidence({
      kind: 'security-verification',
      summary: result.summary,
      detail: { ...result.detail, scope: result.scope },
      direction: 'supports',
      weight: 1,
      reproducible: true,
    });
  }

  private skip(finding: SecurityFinding, scope: VerificationScope, started: string, why: string): VerificationResult {
    const host = safeHost(scope.baseUrl);
    return {
      id: nanoid(),
      findingId: finding.id,
      kind: 'safe-probe',
      outcome: 'skipped',
      summary: `Safe confirmation skipped: ${why}.`,
      detail: { reason: why },
      scope: { host, authorizedBy: (scope.authorizedBy ?? 'lab') as VerificationResult['scope']['authorizedBy'] },
      nonDestructive: true,
      reproducible: false,
      startedAt: started,
      finishedAt: new Date().toISOString(),
      evidenceIds: [],
    };
  }
}

// ------------------------------------------------------------------------------------------------

function constructionOf(snippet: string): string | null {
  if (/\$@?"|@\$"/.test(snippet) && /\{[^}]+\}/.test(snippet)) return 'string interpolation';
  if (/"\s*\+|\+\s*"|\+\s*[A-Za-z_]/.test(snippet)) return 'string concatenation';
  if (/\b(?:string\.Format|String\.Format|format!)\s*\(/.test(snippet)) return 'a format string';
  if (/`[^`]*\$\{/.test(snippet)) return 'a template literal';
  return null;
}

/** Put the payload where the parameter binds, leave every other path token a benign filler. */
export function buildProbeUrl(base: URL, routeTemplate: string, parameter: { name: string; location: string }, value: string): string {
  const url = new URL(base.toString());
  const path = routeTemplate
    .split('/')
    .map((segment) => {
      const token = /^\{\*{0,2}(\w+)(?::[^}]*)?\??\}$/.exec(segment);
      if (!token) return segment;
      if (parameter.location === 'path' && token[1].toLowerCase() === parameter.name.toLowerCase()) return encodeURIComponent(value);
      return '1';
    })
    .join('/');
  url.pathname = path.startsWith('/') ? path : `/${path}`;
  if (parameter.location === 'query' || parameter.location === 'form') url.searchParams.set(parameter.name, value);
  else if (parameter.location === 'header' || parameter.location === 'cookie') {
    /* sent as a header by the caller below */
  }
  return url.toString();
}

async function sendProbe(fetchImpl: FetchLike, method: string, base: URL, routeTemplate: string, parameter: { name: string; location: string }, label: SqlProbe['label'], scope: VerificationScope): Promise<SqlProbe> {
  const value = PAYLOADS[label];
  const target = buildProbeUrl(base, routeTemplate, parameter, value);
  const headers: Record<string, string> = { ...(scope.headers ?? {}) };
  if (parameter.location === 'header') headers[parameter.name] = value;
  if (parameter.location === 'cookie') headers.cookie = [headers.cookie, `${parameter.name}=${encodeURIComponent(value)}`].filter(Boolean).join('; ');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1000, Math.min(scope.timeoutMs ?? 5000, 15000)));
  const startedAt = Date.now();
  try {
    const response = await fetchImpl(target, { method, signal: controller.signal, headers });
    const body = await response.text();
    return { label, method, target: relativeOf(base, target), status: response.status, bytes: Buffer.byteLength(body), bodyHash: hash(body), durationMs: Date.now() - startedAt };
  } catch (error) {
    return { label, method, target: relativeOf(base, target), status: null, bytes: 0, bodyHash: '', durationMs: Date.now() - startedAt, error: error instanceof Error ? error.message : String(error) };
  } finally {
    clearTimeout(timer);
  }
}

const defaultFetch: FetchLike = async (url, init) => {
  const response = await fetch(url, init);
  return { status: response.status, text: () => response.text() };
};

function relativeOf(base: URL, target: string): string {
  return target.startsWith(base.origin) ? target.slice(base.origin.length) : target;
}

function hash(body: string): string {
  return createHash('sha256').update(body).digest('hex').slice(0, 16);
}

function safeHost(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}
