/**
 * Building evidence (Phase 1).
 *
 * Helpers that make an Evidence record the same way everywhere, and a guard that refuses to store
 * anything that looks like a credential, so no analyzer can leak a token into a finding by accident.
 */
import { nanoid } from 'nanoid';
import type { Evidence, EvidenceKind } from './models';

const SECRET_SHAPES = [
  /\bBearer\s+[A-Za-z0-9\-_.=]{16,}/i,
  /\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b/, // a JWT
  /\b(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[=:]\s*['"]?[^\s'";,]{6,}/i,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b/,
];

export class EvidenceRedactionError extends Error {
  constructor(where: string) {
    super(`Evidence ${where} looks like it contains a credential; redact it before recording.`);
    this.name = 'EvidenceRedactionError';
  }
}

export function looksLikeSecret(text: string): boolean {
  return SECRET_SHAPES.some((re) => re.test(text));
}

function assertRedacted(evidence: Pick<Evidence, 'summary' | 'detail'>): void {
  if (looksLikeSecret(evidence.summary)) throw new EvidenceRedactionError('summary');
  const json = JSON.stringify(evidence.detail);
  if (looksLikeSecret(json)) throw new EvidenceRedactionError('detail');
}

export interface EvidenceInput {
  kind: EvidenceKind;
  summary: string;
  detail?: Record<string, unknown>;
  location?: Evidence['location'];
  requestId?: string;
  direction?: Evidence['direction'];
  /** 0 to 1; defaults to 1 for a fact the analyzer is sure of. */
  weight?: number;
  reproducible?: boolean;
}

export function makeEvidence(input: EvidenceInput): Evidence {
  const evidence: Evidence = {
    id: nanoid(),
    kind: input.kind,
    summary: input.summary,
    detail: input.detail ?? {},
    location: input.location,
    requestId: input.requestId,
    direction: input.direction ?? 'supports',
    weight: input.weight ?? 1,
    collectedAt: new Date().toISOString(),
    reproducible: input.reproducible ?? input.kind !== 'runtime-observation',
  };
  assertRedacted(evidence);
  return evidence;
}

/** The taint trace a rule produced, as one piece of data-flow evidence. */
export function traceEvidence(trace: ReadonlyArray<{ path: string; line: number; label: string }>, sinkLabel: string): Evidence {
  const source = trace.find((t) => t.label.startsWith('source:'));
  return makeEvidence({
    kind: 'data-flow',
    summary: source
      ? `Untrusted data from ${source.label.replace(/^source:\s*/, '')} (line ${source.line}) reaches ${sinkLabel}`
      : `A value reaches ${sinkLabel} without a sanitiser on the way`,
    detail: { trace: [...trace], sink: sinkLabel },
    location: trace.length ? { path: trace[trace.length - 1].path, line: trace[trace.length - 1].line } : undefined,
    weight: source ? 1 : 0.6,
  });
}
