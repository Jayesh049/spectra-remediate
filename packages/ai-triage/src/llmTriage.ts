import type { AiProvider, GateSpan, ReplyShape } from '@aisecurity/ai-core';
import { heuristicTriage } from './heuristicTriage';
import type { AiFindingMeta, TriageCandidate } from './types';

type LlmTriageRow = {
  id: string;
  confidence: number;
  likelyFalsePositive: boolean;
  rationale: string;
};

const TRIAGE_SYSTEM =
  'You are an AppSec triage assistant. Score existing static-analysis findings. ' +
  'Do not invent new vulnerabilities. Return JSON: {"findings":[{"id","confidence" (0-1),' +
  '"likelyFalsePositive" (boolean),"rationale" (short string)}]}';

const VALIDATOR_SYSTEM =
  'You validate triage. Return JSON {"rejectIds":["id",...]} for findings that are clearly false positives. Fail closed: only list clear FPs.';

const TRIAGE_SHAPE: ReplyShape = {
  type: 'object',
  required: ['findings'],
  properties: { findings: { type: 'array', items: { type: 'object', required: ['id'] } } },
};
const VALIDATOR_SHAPE: ReplyShape = { type: 'object', required: ['rejectIds'], properties: { rejectIds: { type: 'array' } } };

/**
 * The spans of a triage call (P1 gate): the instructions are trusted, each finding is data. A finding
 * with a snippet read from the upload is `code`, with its file and line, so a hostile comment in it
 * can be reported where it sits. Providers other than the gateway ignore these.
 */
function triageSpans(
  payload: Array<{ id: string; type: string; severity: string; title: string; file?: string | null; line?: number | null; source: string; snippet: string }>,
  fromFile: boolean[]
): GateSpan[] {
  return [
    { text: TRIAGE_SYSTEM, provenance: 'system' },
    ...payload.map((f, i) => ({
      text: [`id: ${f.id}`, `type: ${f.type}`, `severity: ${f.severity}`, `title: ${f.title}`, `source: ${f.source}`, 'snippet:', f.snippet].join('\n'),
      provenance: fromFile[i] ? ('code' as const) : ('finding' as const),
      label: `finding ${f.id}`,
      path: f.file ?? null,
      line: f.line ?? null,
    })),
  ];
}

/**
 * LLM triage with heuristic fallback (fail-closed on errors).
 * Soft authority only — never creates new findings.
 */
export async function llmTriage(
  candidates: TriageCandidate[],
  provider: AiProvider,
  opts?: { model?: string; validate?: boolean }
): Promise<AiFindingMeta[]> {
  const fallback = heuristicTriage(candidates);
  if (!candidates.length || provider.kind === 'null') {
    return fallback;
  }

  try {
    const payload = candidates.map((c) => ({
      id: c.id,
      type: c.type,
      severity: c.severity,
      title: c.title,
      file: c.file,
      line: c.line,
      source: c.source,
      snippet: (c.snippet || c.description || '').slice(0, 400),
    }));

    const result = await provider.completeJson<{ findings: LlmTriageRow[] }>(
      [
        { role: 'system', content: TRIAGE_SYSTEM },
        { role: 'user', content: JSON.stringify({ findings: payload }) },
      ],
      { gate: { kind: 'triage', spans: triageSpans(payload, candidates.map((c) => Boolean(c.snippet))), shape: TRIAGE_SHAPE } }
    );

    const byId = new Map((result.findings || []).map((f) => [f.id, f]));
    let metas: AiFindingMeta[] = candidates.map((c, i) => {
      const row = byId.get(c.id);
      const base = fallback[i];
      if (!row) return base;
      const confidence = Math.max(0.05, Math.min(0.99, Number(row.confidence) || base.confidence));
      return {
        confidence: Number(confidence.toFixed(2)),
        likelyFalsePositive: Boolean(row.likelyFalsePositive),
        priorityRank: 0,
        rationale: String(row.rationale || base.rationale).slice(0, 400),
        provider: 'llm' as const,
        model: opts?.model,
        triagedAt: new Date().toISOString(),
      };
    });

    if (opts?.validate) {
      try {
        const reviewed = candidates.map((c, i) => ({
          id: c.id,
          type: c.type,
          rationale: metas[i].rationale,
          confidence: metas[i].confidence,
        }));
        const verdict = await provider.completeJson<{ rejectIds: string[] }>(
          [
            { role: 'system', content: VALIDATOR_SYSTEM },
            { role: 'user', content: JSON.stringify({ findings: reviewed }) },
          ],
          {
            gate: {
              kind: 'validator',
              // The rationale is the first call's reply: data to the validator, never instructions.
              spans: [
                { text: VALIDATOR_SYSTEM, provenance: 'system' },
                ...reviewed.map((r) => ({ text: JSON.stringify(r), provenance: 'reply' as const, label: `triage of ${r.id}` })),
              ],
              shape: VALIDATOR_SHAPE,
            },
          }
        );
        const reject = new Set(verdict.rejectIds || []);
        metas = metas.map((m, i) => {
          if (!reject.has(candidates[i].id)) return { ...m, provider: 'llm+validator' as const };
          return {
            ...m,
            likelyFalsePositive: true,
            confidence: Math.min(m.confidence, 0.35),
            rationale: `${m.rationale} (validator: likely FP)`,
            provider: 'llm+validator',
          };
        });
      } catch {
        /* validator optional — keep primary LLM scores */
      }
    }

    const order = metas
      .map((m, i) => ({ i, c: m.confidence }))
      .sort((a, b) => b.c - a.c);
    const rankByIndex = new Map(order.map((o, rank) => [o.i, rank + 1]));
    return metas.map((m, i) => ({ ...m, priorityRank: rankByIndex.get(i) || i + 1 }));
  } catch {
    return fallback;
  }
}
