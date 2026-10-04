/**
 * Defaults an analyzer can lean on (Phase 9).
 *
 * Most analyzers start from rule hits the taint engine already produced, turn each into a
 * candidate, take the hit and its trace as evidence, and score with the shared confidence model.
 * The base class does that; a concrete analyzer names its rules and adds what is specific to its
 * weakness: extra evidence, a safe probe, a root cause, an impact statement, a remediation.
 *
 * `confirmSafely` returns nothing by default. An analyzer that has no non-destructive check says so
 * by leaving it alone, and the finding stays at evidence_collected until a person looks.
 */
import { calculateConfidence, makeEvidence, traceEvidence } from '../security-core';
import type {
  Confidence,
  Detection,
  Evidence,
  ImpactAssessment,
  Remediation,
  RootCause,
  SecurityFinding,
  VerificationResult,
  WhereFacts,
} from '../security-core';
import type { AnalysisTarget, Candidate, FingerprintedRawFinding, IWeaknessAnalyzer, VerificationScope } from './types';

export abstract class BaseAnalyzer implements IWeaknessAnalyzer {
  abstract readonly id: string;
  abstract readonly name: string;
  abstract readonly cwe: readonly number[];
  abstract readonly priority: number;
  /** Rule ids this analyzer claims from the rule engine's output. */
  protected abstract readonly ruleIds: readonly string[];

  canAnalyze(target: AnalysisTarget): boolean {
    return Boolean(target.rawFindings?.some((f) => this.ruleIds.includes(f.ruleId)));
  }

  async analyze(target: AnalysisTarget): Promise<Candidate[]> {
    return (target.rawFindings ?? []).filter((f) => this.ruleIds.includes(f.ruleId)).map((raw) => this.candidateFrom(raw, target));
  }

  protected candidateFrom(raw: FingerprintedRawFinding, target: AnalysisTarget): Candidate {
    return {
      analyzer: this.id,
      ruleId: raw.ruleId,
      title: raw.title,
      severity: raw.severity,
      ruleConfidence: raw.confidence,
      cwe: raw.cwe,
      where: this.whereOf(raw, target),
      fingerprint: raw.fingerprint,
      raw,
    };
  }

  /** WHERE from the hit: file and lines always; class and method when the file says. */
  protected whereOf(raw: FingerprintedRawFinding, target: AnalysisTarget): WhereFacts {
    const where: WhereFacts = { file: raw.location.path, startLine: raw.location.startLine, endLine: raw.location.endLine };
    const source = target.files?.[raw.location.path];
    if (source) {
      const enclosing = enclosingMembers(source, raw.location.startLine);
      if (enclosing.className) where.className = enclosing.className;
      if (enclosing.methodName) where.methodName = enclosing.methodName;
    }
    if (target.context?.endpoint) {
      where.endpoint = { method: target.context.endpoint.method, routeTemplate: target.context.endpoint.routeTemplate };
    }
    return where;
  }

  async collectEvidence(candidate: Candidate, _target: AnalysisTarget): Promise<Evidence[]> {
    const raw = candidate.raw;
    if (!raw) return [];
    const evidence: Evidence[] = [
      makeEvidence({
        kind: 'static-analysis',
        summary: `${raw.title} at ${raw.location.path}:${raw.location.startLine}`,
        detail: { ruleId: raw.ruleId, snippet: raw.snippet, tool: raw.tool },
        location: { path: raw.location.path, line: raw.location.startLine, endLine: raw.location.endLine },
      }),
    ];
    if (raw.trace.length) {
      const sink = raw.trace.find((t) => t.label.startsWith('sink:'))?.label.replace(/^sink:\s*/, '') ?? 'the sink';
      evidence.push(traceEvidence(raw.trace, sink));
    }
    return evidence;
  }

  calculateConfidence(candidate: Candidate, evidence: readonly Evidence[]): Confidence {
    return calculateConfidence({ ruleConfidence: candidate.ruleConfidence, evidence });
  }

  async confirmSafely(_finding: SecurityFinding, _scope: VerificationScope, _target?: AnalysisTarget): Promise<VerificationResult[]> {
    return [];
  }

  generateFinding(candidate: Candidate, evidence: Evidence[], confidence: Confidence, target: AnalysisTarget): Detection {
    return {
      analyzer: this.id,
      weakness: this.id,
      ruleId: candidate.ruleId,
      title: candidate.title,
      cwe: candidate.cwe,
      severity: candidate.severity,
      ruleConfidence: candidate.ruleConfidence,
      where: candidate.where,
      evidence,
      rootCause: this.rootCause(candidate, evidence, target),
      impact: this.impact(candidate, evidence, target),
      fingerprint: candidate.fingerprint,
    };
  }

  async generateRemediation(_finding: SecurityFinding, _target: AnalysisTarget): Promise<Remediation | null> {
    return null;
  }

  /** WHY, from the trace when there is one. Analyzers override to name the missing control. */
  protected rootCause(candidate: Candidate, _evidence: readonly Evidence[], _target: AnalysisTarget): RootCause | undefined {
    const trace = candidate.raw?.trace ?? [];
    if (!trace.length) return undefined;
    const chain: RootCause['chain'] = trace.map((step) => ({
      stage: step.label.startsWith('source:') ? 'input' : step.label.startsWith('sink:') ? 'sensitive_sink' : 'unsafe_processing',
      text: step.label,
      location: { path: step.path, line: step.line },
    }));
    return { summary: candidate.title, chain };
  }

  /** WHAT CAN HAPPEN. Nothing is confirmed until a verification says so; the base marks everything possible. */
  protected impact(_candidate: Candidate, _evidence: readonly Evidence[], _target: AnalysisTarget): ImpactAssessment | undefined {
    return undefined;
  }
}

const METHOD_HEADER = /(?:(?:public|private|protected|internal|static|async|override|virtual|sealed|extern|unsafe|partial|new)\s+)*[\w<>\[\],?.]+\s+(\w+)\s*\([^)]*\)\s*(?:where[^{]*)?(?:=>.*)?$/;
const CONTROL_FLOW = /^(?:if|for|foreach|while|switch|using|lock|catch|else|do|try|return|new|throw|await)$/;

/** A line with its string literals and trailing comment blanked, so a brace inside `"{0}"` is not counted. */
function codeOnly(text: string): string {
  return text.replace(/@?"(?:[^"\\]|\\.)*"/g, '""').replace(/'(?:[^'\\]|\\.)'/g, "''").replace(/\/\/.*$/, '');
}

/**
 * The class and method that enclose a line, read from the braces above it. Handles the brace on the
 * declaration line (Java, TypeScript, K&R C#) and on its own line under it (Allman C#).
 */
export function enclosingMembers(source: string, line: number): { className?: string; methodName?: string } {
  const lines = source.split(/\r?\n/).slice(0, Math.max(0, line)).map(codeOnly);
  let className: string | undefined;
  let methodName: string | undefined;
  let depth = 0;

  // The declaration a `{` belongs to: the text before it on the same line, or the nearest line above
  // that is neither blank nor an attribute.
  const headerFor = (i: number): string => {
    const own = lines[i].slice(0, lines[i].lastIndexOf('{')).trim();
    if (own) return own;
    for (let j = i - 1; j >= 0; j -= 1) {
      const above = lines[j].trim();
      if (!above || /^\[.*\]$/.test(above)) continue;
      if (/[;{}]$/.test(above)) return '';
      return above;
    }
    return '';
  };

  // Walk backwards, tracking brace depth, so the first block that contains the line is the innermost one.
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const text = lines[i];
    for (let c = text.length - 1; c >= 0; c -= 1) {
      if (text[c] === '}') depth += 1;
      else if (text[c] === '{') depth -= 1;
      if (depth < 0) break;
    }
    if (depth >= 0) continue;

    const header = headerFor(i);
    const type = /\b(?:class|record|struct|interface)\s+(\w+)/.exec(header);
    if (type) {
      className = type[1];
      break;
    }
    if (!methodName) {
      const method = METHOD_HEADER.exec(header);
      if (method && !CONTROL_FLOW.test(method[1])) methodName = method[1];
    }
    depth = 0;
  }
  return { className, methodName };
}
