import type { GateCallRecord } from '@aisecurity/ai-core';
import type { AiFindingMeta, TriageCandidate } from './types';

type PythonScoreRow = {
  id: string;
  confidence: number;
  likelyFalsePositive: boolean;
  priorityRank: number;
  rationale: string;
  provider?: string;
  model?: string;
  algorithm?: string;
  triagedAt?: string;
};

export type PythonTriageOptions = {
  baseUrl: string;
  timeoutMs?: number;
  /** The sidecar's shared token (AI_PYTHON_TOKEN), sent when set. */
  token?: string;
  /** With the gate on: the sidecar redacts before scoring and says so, or the scores are not used. */
  redact?: boolean;
  /** With the gate on: a record of the call, as the scorer saw it. */
  onCall?: (call: GateCallRecord) => Promise<void>;
};

/**
 * Call Python algorithm sidecar (sklearn RF+LR). Fail-closed: returns null on error.
 */
export async function pythonMlTriage(candidates: TriageCandidate[], opts: PythonTriageOptions): Promise<AiFindingMeta[] | null> {
  if (!candidates.length) return [];
  const base = opts.baseUrl.replace(/\/$/, '');
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 8000);
  const started = Date.now();
  const record = async (outcome: GateCallRecord['outcome'], reason: string | null, extra: Partial<GateCallRecord> = {}) => {
    if (!opts.onCall) return;
    await opts.onCall({
      id: globalThis.crypto.randomUUID(),
      kind: 'score',
      provider: 'python-ml',
      model: 'sidecar',
      promptVersion: 'score',
      prompt: null,
      reply: null,
      tokensIn: null,
      tokensOut: null,
      latencyMs: Date.now() - started,
      outcome,
      reason,
      spansFlagged: 0,
      ...extra,
    });
  };
  try {
    const res = await fetch(`${base}/v1/score`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(opts.token ? { Authorization: `Bearer ${opts.token}` } : {}) },
      body: JSON.stringify({
        ...(opts.redact ? { redact: true } : {}),
        findings: candidates.map((c) => ({
          id: c.id,
          type: c.type,
          severity: c.severity,
          title: c.title,
          description: c.description,
          file: c.file,
          line: c.line,
          source: c.source,
          snippet: c.snippet,
        })),
      }),
      signal: ctrl.signal,
    });
    if (!res.ok) {
      await record(res.status === 401 ? 'bad_token' : 'gate_unavailable', `the sidecar answered ${res.status} on /v1/score`);
      return null;
    }
    const data = (await res.json()) as { scores?: PythonScoreRow[]; algorithm?: string; redacted?: number; inputs?: unknown };
    if (opts.redact) {
      // A sidecar that does not say it redacted is an older one that scored the raw text: its scores are not used.
      if (typeof data.redacted !== 'number') {
        await record('gate_unavailable', 'the sidecar did not confirm redaction');
        return null;
      }
      await record('ok', null, { model: data.algorithm ?? 'sidecar', prompt: { findings: data.inputs ?? [] }, reply: JSON.stringify(data.scores ?? []) });
    }
    const byId = new Map((data.scores || []).map((s) => [s.id, s]));
    return candidates.map((c, i) => {
      const s = byId.get(c.id);
      if (!s) {
        return {
          confidence: 0.5,
          likelyFalsePositive: false,
          priorityRank: i + 1,
          rationale: 'Python ML returned no row; soft default',
          provider: 'python-ml' as const,
          triagedAt: new Date().toISOString(),
        };
      }
      return {
        confidence: Number(s.confidence),
        likelyFalsePositive: Boolean(s.likelyFalsePositive),
        priorityRank: Number(s.priorityRank) || i + 1,
        rationale: String(s.rationale || 'Python ML advisory score'),
        provider: 'python-ml' as const,
        model: s.model || s.algorithm,
        triagedAt: s.triagedAt || new Date().toISOString(),
      };
    });
  } catch {
    try {
      await record('gate_unavailable', ctrl.signal.aborted ? `the sidecar did not answer within ${opts.timeoutMs ?? 8000} ms` : 'the sidecar could not be reached');
    } catch {
      /* the call is already a failure; the heuristic path continues */
    }
    return null;
  } finally {
    clearTimeout(timer);
  }
}
