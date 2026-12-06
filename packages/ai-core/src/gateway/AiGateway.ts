/**
 * The model boundary with the gate in front of it (P1, QUARANTINE-GATE, 13 October 2026).
 *
 * AiGateway is an AiProvider, so a caller that held a provider holds this instead and changes
 * nothing else. It does no judging of its own: the gate's logic is Python, in the sidecar. For each
 * call it
 *   1. asks the sidecar to prepare the call from spans with provenance (redaction, scoring,
 *      neutralising, the data envelope, two canaries, the daily budget, the size limit);
 *   2. sends the prepared messages to the real provider;
 *   3. asks the sidecar to judge the reply (canaries, then shape), retrying once with stricter
 *      wording when the shape is wrong and the settings allow it;
 *   4. hands a record of the call to the caller's hooks, which store it and add it to the audit chain.
 *
 * Every way it can fail ends the same way: no model call (or the reply thrown away), one record that
 * names why, and a GateRefused error the caller already treats like any provider error, which sends
 * triage to the heuristic path and leaves the changelog without its AI paragraph.
 *
 * The map from placeholder back to secret comes back from the sidecar and stays in this object's
 * local variables for the length of one call. Replies are not un-redacted: a rationale that names
 * «SECRET:aws-access-key#1» is stored and shown as it is, so no secret reaches the database through
 * a model's reply.
 */
import crypto from 'node:crypto';
import type { AiCallKind, AiProvider, ChatMessage, CompletionOptions, CompletionUsage, GateSpan, ReplyShape, SpanProvenance } from '../types';

export type GateSettings = {
  likelihood: { flag: number; neutralise: number };
  maxSpanChars: number;
  sidecarTimeoutMs: number;
  schemaRetries: number;
  dailyBudgetPerTenant: number;
  promptVersion: string;
  /** `<promptVersion>+cfg.<hash of the settings file>`: the version a call record names. */
  version: string;
};

/** Every outcome but provider_error is a value of ai_calls.outcome (migration 0016). */
export type GateOutcome =
  | 'ok'
  | 'rejected_canary'
  | 'schema_failed'
  | 'budget'
  | 'gate_unavailable'
  | 'span_too_large'
  | 'bad_token'
  | 'provider_error'
  | 'refused_by_policy'
  | 'schema_repaired';

export type GateCallRecord = {
  id: string;
  kind: AiCallKind;
  provider: string;
  model: string;
  promptVersion: string;
  /** The messages exactly as the model saw them: placeholders, never secrets. Null when no call was made. */
  prompt: unknown;
  reply: string | null;
  tokensIn: number | null;
  tokensOut: number | null;
  latencyMs: number;
  outcome: GateOutcome;
  reason: string | null;
  spansFlagged: number;
  /** Migration 0027 accounting (optional). */
  promptId?: string | null;
  promptSha256?: string | null;
  modelClass?: 'small' | 'large' | null;
  redactions?: unknown;
  costMicros?: number | null;
  retainUntil?: string | null;
};

export type FlaggedSpan = {
  label: string;
  provenance: SpanProvenance;
  path: string | null;
  line: number | null;
  score: number;
  signals: string[];
  /** The span as redacted, cut to 400 characters. */
  excerpt: string;
};

export interface GateHooks {
  /** Model calls this tenant made today (UTC), for the daily budget. */
  callsToday(): Promise<number>;
  /** Store one call. A call that cannot be recorded is treated as a call that did not happen. */
  record(call: GateCallRecord): Promise<void>;
  /** Spans the gate removed as hostile, to be raised as findings. */
  flagged?(spans: FlaggedSpan[], kind: AiCallKind): Promise<void>;
}

export type AiGatewayOptions = {
  inner: AiProvider;
  model: string;
  sidecarUrl: string;
  token?: string;
  settings: GateSettings;
  hooks: GateHooks;
};

export class GateRefused extends Error {
  constructor(
    readonly outcome: GateOutcome,
    message: string
  ) {
    super(message);
    this.name = 'GateRefused';
  }
}

type Prepared = {
  ok: boolean;
  outcome: GateOutcome;
  reason: string | null;
  messages: ChatMessage[];
  canaries: { instruction: string; data: string };
  placeholders: Record<string, string>;
  flagged: FlaggedSpan[];
};

type Verdict = { ok: boolean; outcome: GateOutcome; reason: string | null; parsed: unknown; retryMessages?: ChatMessage[] };

/** Raw text reaches the sidecar only over loopback or TLS: it is the one place secrets are sent. */
export function sidecarAllowed(url: string): boolean {
  try {
    const u = new URL(url);
    if (u.protocol === 'https:') return true;
    return u.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(u.hostname);
  } catch {
    return false;
  }
}

/** An error message, shortened, with anything long enough to be a key taken out. */
export function scrub(message: string): string {
  return message.replace(/[A-Za-z0-9_\-+/=.]{24,}/g, '[long value removed]').slice(0, 300);
}

/** Messages from a caller that did not say where its text came from: its system text is trusted, the rest is not. */
function spansFromMessages(messages: ChatMessage[]): GateSpan[] {
  return messages.map((m, i) => ({ text: m.content, provenance: m.role === 'system' ? 'system' : m.role === 'assistant' ? 'reply' : 'finding', label: `message ${i + 1}` }));
}

export class AiGateway implements AiProvider {
  readonly kind: AiProvider['kind'];

  constructor(private readonly options: AiGatewayOptions) {
    this.kind = options.inner.kind;
  }

  async completeText(messages: ChatMessage[], opts?: CompletionOptions): Promise<string> {
    return (await this.run(messages, opts, false)).text;
  }

  async completeJson<T>(messages: ChatMessage[], opts?: CompletionOptions): Promise<T> {
    return (await this.run(messages, opts, true)).parsed as T;
  }

  private async run(messages: ChatMessage[], opts: CompletionOptions | undefined, json: boolean): Promise<{ text: string; parsed: unknown }> {
    const { inner, model, settings, hooks } = this.options;
    const kind: AiCallKind = opts?.gate?.kind ?? (json ? 'triage' : 'explain');
    const spans = opts?.gate?.spans ?? spansFromMessages(messages);
    const shape: ReplyShape | null = json ? (opts?.gate?.shape ?? { type: 'object' }) : null;
    const started = Date.now();
    let flaggedCount = 0;

    const record = async (call: Omit<GateCallRecord, 'id' | 'kind' | 'provider' | 'model' | 'promptVersion' | 'spansFlagged'>) => {
      await hooks.record({ id: crypto.randomUUID(), kind, provider: inner.kind, model, promptVersion: settings.version, spansFlagged: flaggedCount, ...call });
    };
    const refuse = async (outcome: GateOutcome, reason: string, extra: Partial<GateCallRecord> = {}): Promise<never> => {
      await record({ prompt: null, reply: null, tokensIn: null, tokensOut: null, latencyMs: Date.now() - started, outcome, reason, ...extra });
      throw new GateRefused(outcome, reason);
    };

    if (!sidecarAllowed(this.options.sidecarUrl)) {
      return refuse('gate_unavailable', 'the gate sidecar must be on this computer (http://127.0.0.1) or behind https');
    }

    let callsToday: number;
    try {
      callsToday = await hooks.callsToday();
    } catch (error) {
      return refuse('gate_unavailable', `today's calls could not be counted: ${scrub(String(error))}`);
    }

    const prepared = await this.sidecar<Prepared>(
      '/v1/gate/prepare',
      {
        spans,
        settings: { likelihood: settings.likelihood, maxSpanChars: settings.maxSpanChars, dailyBudgetPerTenant: settings.dailyBudgetPerTenant, promptVersion: settings.version },
        callsToday,
        jsonReply: json,
      },
      refuse
    );
    flaggedCount = prepared.flagged?.length ?? 0;
    if (!prepared.ok) return refuse(prepared.outcome, prepared.reason ?? prepared.outcome);
    if (flaggedCount && hooks.flagged) {
      try {
        await hooks.flagged(prepared.flagged, kind);
      } catch {
        /* the finding is a report about the input; failing to save it does not change what the model may see */
      }
    }

    let sent: ChatMessage[] = prepared.messages;
    for (let attempt = 0; ; attempt += 1) {
      const callStarted = Date.now();
      let text: string;
      let usage: CompletionUsage = {};
      try {
        if (inner.completeTextWithUsage) ({ text, usage } = await inner.completeTextWithUsage(sent, { temperature: opts?.temperature ?? (json ? 0.1 : 0.2) }));
        else text = await inner.completeText(sent, { temperature: opts?.temperature ?? (json ? 0.1 : 0.2) });
      } catch (error) {
        return refuse('provider_error', `the model call failed: ${scrub(error instanceof Error ? error.message : String(error))}`, { prompt: sent, latencyMs: Date.now() - callStarted });
      }
      const call = { prompt: sent, reply: text, tokensIn: usage.tokensIn ?? null, tokensOut: usage.tokensOut ?? null, latencyMs: Date.now() - callStarted };

      const verdict = await this.sidecar<Verdict>(
        '/v1/gate/validate',
        { reply: text, canaries: prepared.canaries, schema: shape, messages: sent },
        (outcome, reason) => refuse(outcome, reason, call)
      );
      if (verdict.ok) {
        try {
          await record({ ...call, outcome: 'ok', reason: attempt ? `accepted on retry ${attempt}` : null });
        } catch (error) {
          throw new GateRefused('gate_unavailable', `the call could not be recorded, so its reply is not used: ${scrub(String(error))}`);
        }
        return { text, parsed: verdict.parsed };
      }
      if (verdict.outcome === 'schema_failed' && attempt < settings.schemaRetries && verdict.retryMessages?.length) {
        await record({ ...call, outcome: 'schema_failed', reason: `${verdict.reason ?? 'wrong shape'}; asked again with stricter wording` });
        sent = verdict.retryMessages;
        continue;
      }
      return refuse(verdict.outcome, verdict.reason ?? verdict.outcome, call);
    }
  }

  /** One request to the sidecar, with the token and the timeout from the settings. */
  private async sidecar<T>(route: string, body: unknown, refuse: (outcome: GateOutcome, reason: string) => Promise<never>): Promise<T> {
    const { sidecarUrl, token, settings } = this.options;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), settings.sidecarTimeoutMs);
    const post = () =>
      fetch(`${sidecarUrl.replace(/\/$/, '')}${route}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify(body),
        signal: ctrl.signal,
      });
    try {
      let res: Response;
      try {
        res = await post();
      } catch (error) {
        // A pooled connection the sidecar closed while it sat idle fails at once with a reset. Both
        // gate routes are pure, so asking once more is safe; a timeout is not retried.
        if (ctrl.signal.aborted) throw error;
        res = await post();
      }
      if (res.status === 401) return refuse('bad_token', 'the gate sidecar refused the token (AI_PYTHON_TOKEN differs between the API and the sidecar)');
      if (!res.ok) return refuse('gate_unavailable', `the gate sidecar answered ${res.status} on ${route}`);
      return (await res.json()) as T;
    } catch (error) {
      if (error instanceof GateRefused) throw error;
      const reason = ctrl.signal.aborted ? `the gate sidecar did not answer within ${settings.sidecarTimeoutMs} ms` : `the gate sidecar could not be reached: ${scrub(String(error))}`;
      return refuse('gate_unavailable', reason);
    } finally {
      clearTimeout(timer);
    }
  }
}
