/**
 * Shared construction for the weakness analyzers. Each analyzer stays its own file; this file only
 * holds the fingerprint, the root-cause chain shape, the impact split, and the cached semantics
 * document so every analyzer does not re-parse the same tree.
 */
import { hashFingerprint } from '../services/scan/fingerprint';
import type { ImpactAssessment, RootCause, RootCauseStep, WhereFacts } from '../security-core';
import { fallbackSemantics, type SemanticsDocument } from './dotnet/semantics';
import type { AnalysisTarget, Candidate } from './types';

export function analyzerFingerprint(ruleId: string, file: string, line: number, extra = ''): string {
  return hashFingerprint(['analyzer', ruleId, file.replace(/\\/g, '/'), String(line), extra]);
}

export function chain(steps: RootCauseStep[], summary: string, afterFix?: RootCauseStep[]): RootCause {
  return { summary, chain: steps, afterFix };
}

export function possibleImpact(parts: { technical: string; application: string; data: string; business: string }): ImpactAssessment {
  return {
    technical: [{ text: parts.technical, certainty: 'possible' }],
    application: [{ text: parts.application, certainty: 'possible' }],
    data: [{ text: parts.data, certainty: 'possible' }],
    business: [{ text: parts.business, certainty: 'possible' }],
  };
}

export function candidateOf(
  analyzer: string,
  ruleId: string,
  title: string,
  severity: Candidate['severity'],
  cwe: number[],
  where: WhereFacts,
  extra?: { data?: Record<string, unknown>; ruleConfidence?: Candidate['ruleConfidence'] },
): Candidate {
  return {
    analyzer,
    ruleId,
    title,
    severity,
    ruleConfidence: extra?.ruleConfidence ?? 'medium',
    cwe,
    where,
    fingerprint: analyzerFingerprint(ruleId, where.file ?? where.configuration?.file ?? where.endpoint?.routeTemplate ?? analyzer, where.startLine ?? 0, where.methodName ?? where.parameter?.name ?? ''),
    data: extra?.data,
  };
}

const SEMANTICS = new WeakMap<object, SemanticsDocument>();

/** TypeScript-fallback semantics for this target, computed once and reused by every analyzer. */
export function semanticsOf(target: AnalysisTarget): SemanticsDocument | null {
  if (!target.files) return null;
  const cached = target.facts?.semantics as SemanticsDocument | undefined;
  if (cached) return cached;
  const existing = SEMANTICS.get(target);
  if (existing) return existing;
  const doc = fallbackSemantics(target.files as Record<string, string>);
  SEMANTICS.set(target, doc);
  if (target.facts) target.facts.semantics = doc;
  return doc;
}

export function csharpFiles(target: AnalysisTarget): boolean {
  return Boolean(target.files && Object.keys(target.files).some((f) => /\.cs$/i.test(f)));
}

export function fileText(target: AnalysisTarget, path: string): string {
  return target.files?.[path] ?? '';
}

/** Method body around a line: enough to see whether an ownership or encoding check is present. */
export function methodBodyAround(source: string, line: number): string {
  const lines = source.split(/\r?\n/);
  // `line` is 1-indexed (Roslyn / fallback semantics). Skip attribute lines so `{id}` in a
  // route template is not treated as the method body.
  const start = Math.max(0, line > 0 ? line - 1 : 0);
  let depth = 0;
  let begun = false;
  const out: string[] = [];
  for (let i = Math.max(0, start - 1); i < lines.length; i += 1) {
    const text = lines[i];
    if (!begun && /^\s*\[/.test(text)) continue;
    if (!begun && braceDelta(text) <= 0 && !text.includes('{')) continue;
    if (!begun && text.includes('{')) begun = true;
    if (begun) {
      out.push(text);
      depth += braceDelta(text);
      if (depth <= 0) break;
    }
  }
  return out.join('\n');
}

/** Brace nesting outside string literals, so `[HttpGet("{id}")]` does not open a body. */
function braceDelta(text: string): number {
  let depth = 0;
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '{') depth += 1;
    else if (ch === '}') depth -= 1;
  }
  return depth;
}

export function hasOwnershipCheck(body: string): boolean {
  return (
    /\bUser\s*\.\s*(?:FindFirst|FindFirstValue|Identities|Claims)\b/.test(body) ||
    /\bGetUserId\s*\(/.test(body) ||
    /\b(?:OwnerId|UserId|CreatedBy|AccountId)\s*==/.test(body) ||
    /\.Where\s*\(\s*\w+\s*=>\s*\w+\.(?:Owner|User|Account)/.test(body)
  );
}
