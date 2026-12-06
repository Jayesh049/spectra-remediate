/**
 * What the gate leaves behind in the database (P1, QUARANTINE-GATE, 13 October 2026).
 *
 *  - One ai_calls row per model call, and per call the gate refused, with the prompt as the model saw
 *    it (placeholders, never secrets), the reply, tokens, latency, model, prompt version and outcome.
 *    Migration 0016 created the table; the application role may insert and read, never change.
 *  - One audit entry per row (action ai.call), so the call is in the tenant's hash chain. The entry
 *    names the call and its outcome; the prompt itself stays in ai_calls.
 *  - One finding per hostile span, kind sast, rule ai.prompt-injection, on the project's Security
 *    page like any other finding.
 *
 * A model call that fails at the provider is a row like any other, with outcome provider_error
 * (migration 0019, 22 October 2026), and is in the audit chain like every call.
 *
 * Every write runs behind a savepoint: these are records about optional work, and a failure here must
 * not abort the request's transaction. The caller learns of the failure and fails closed.
 */
import crypto from 'node:crypto';
import { nanoid } from 'nanoid';
import type { AiCallKind, FlaggedSpan, GateCallRecord } from '@aisecurity/ai-core';
import { exec, q, q1, withSavepoint } from '../../db/pg';
import { writeAudit } from '../audit';
import { hashFingerprint } from '../scan/fingerprint';

export interface GateContext {
  tenantId: string;
  projectId: string | null;
  userId: string | null;
}

/** Outcomes that mean a model was actually called, which is what the daily budget counts. */
const MODEL_CALLED = ['ok', 'rejected_canary', 'schema_failed'];

export const PROMPT_INJECTION_RULE = 'ai.prompt-injection';

async function guarded<T>(name: string, fn: () => Promise<T>): Promise<T> {
  const result = await withSavepoint(name, fn);
  if (!result.ok) throw result.error;
  return result.value;
}

/** Model calls this tenant made since midnight UTC. */
export async function callsToday(tenantId: string, now = new Date()): Promise<number> {
  const since = `${now.toISOString().slice(0, 10)}T00:00:00.000Z`;
  const row = await q1<{ n: number }>(
    `SELECT count(*)::int AS n FROM ai_calls WHERE tenant_id = $1 AND created_at >= $2 AND outcome = ANY($3::text[])`,
    [tenantId, since, MODEL_CALLED]
  );
  return row?.n ?? 0;
}

export async function recordCall(ctx: GateContext, call: GateCallRecord): Promise<void> {
  await guarded('ai_call', async () => {
    const promptSha =
      call.promptSha256 ??
      (call.prompt == null ? null : crypto.createHash('sha256').update(JSON.stringify(call.prompt)).digest('hex'));
    const promptId = call.promptId ?? (promptSha ? `p_${promptSha.slice(0, 16)}` : null);
    // Zero-retention default: store null prompt unless retainUntil is set (WP-2.4 / 0027).
    const storePrompt = call.retainUntil ? call.prompt : null;
    await exec(
      `INSERT INTO ai_calls (id, tenant_id, project_id, call_kind, provider, model, prompt_version, prompt, reply,
                             tokens_in, tokens_out, cost_usd, latency_ms, outcome, reason, spans_flagged, created_by, created_at,
                             prompt_id, prompt_sha256, model_class, redactions, cost_micros, retain_until)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11, NULL, $12, $13, $14, $15, $16, $17,
               $18, $19, $20, $21::jsonb, $22, $23)`,
      [
        call.id,
        ctx.tenantId,
        ctx.projectId,
        call.kind,
        call.provider,
        call.model,
        call.promptVersion,
        JSON.stringify(storePrompt),
        call.reply,
        call.tokensIn,
        call.tokensOut,
        Math.max(0, Math.round(call.latencyMs)),
        call.outcome,
        call.reason,
        call.spansFlagged,
        ctx.userId ?? 'system',
        new Date().toISOString(),
        promptId,
        promptSha,
        call.modelClass ?? null,
        call.redactions == null ? null : JSON.stringify(call.redactions),
        call.costMicros ?? null,
        call.retainUntil ?? null,
      ]
    );
    await writeAudit({
      tenantId: ctx.tenantId,
      actorUserId: ctx.userId,
      action: 'ai.call',
      resourceType: 'ai_call',
      resourceId: call.id,
      metadata: {
        projectId: ctx.projectId,
        kind: call.kind,
        outcome: call.outcome,
        reason: call.reason,
        provider: call.provider,
        model: call.model,
        promptVersion: call.promptVersion,
        tokensIn: call.tokensIn,
        tokensOut: call.tokensOut,
        latencyMs: Math.round(call.latencyMs),
        spansFlagged: call.spansFlagged,
      },
    });
  });
}

/**
 * The scan a gate finding is attached to: the project's latest, or, for a project that was only
 * uploaded and never scanned through the pipeline, a scan record that says it was made by the gate.
 */
async function scanFor(ctx: GateContext & { projectId: string }): Promise<string> {
  const latest = await q1<{ id: string }>(`SELECT id FROM scans WHERE tenant_id = $1 AND project_id = $2 ORDER BY created_at DESC LIMIT 1`, [ctx.tenantId, ctx.projectId]);
  if (latest) return latest.id;
  const id = nanoid();
  const at = new Date().toISOString();
  await exec(
    `INSERT INTO scans (id, tenant_id, project_id, commit_sha, trigger, status, is_default_branch, stats, created_at, finished_at)
     VALUES ($1, $2, $3, '0000000', 'manual', 'completed', 0, $4::jsonb, $5, $5)`,
    [id, ctx.tenantId, ctx.projectId, JSON.stringify({ source: 'quarantine-gate', note: 'made to hold the findings the LLM gate raised on this upload' }), at]
  );
  return id;
}

const CALL_NAME: Record<AiCallKind, string> = { triage: 'triage', validator: 'triage check', explain: 'changelog summary', score: 'scoring' };

/**
 * One finding per hostile span. The same text in the same place is the same finding: seen again, it
 * is updated, and reopened if a scan had marked it fixed. A person's decision (false positive,
 * accepted risk) is left as it is.
 */
export async function raisePromptInjectionFindings(ctx: GateContext, spans: readonly FlaggedSpan[], kind: AiCallKind): Promise<number> {
  if (!ctx.projectId || !spans.length) return 0;
  const projectId = ctx.projectId;
  return guarded('ai_prompt_injection', async () => {
    const scanId = await scanFor({ ...ctx, projectId });
    const at = new Date().toISOString();
    let raised = 0;
    for (const span of spans) {
      const path = span.path || '(text sent to the model)';
      const line = span.line && span.line > 0 ? span.line : 0;
      const fingerprint = hashFingerprint([PROMPT_INJECTION_RULE, path, crypto.createHash('sha256').update(span.excerpt).digest('hex')]);
      const where = line ? `${path}:${line}` : path;
      const row = await q1<{ id: string }>(
        `INSERT INTO scan_findings (
           id, tenant_id, project_id, fingerprint, kind, rule_id, title, message, remediation, cwe, owasp,
           severity, confidence, status, first_seen_scan, last_seen_scan, first_seen_at, last_seen_at, extra,
           lifecycle_state, origin, where_facts)
         VALUES ($1, $2, $3, $4, 'sast', $5, $6, $7, $8, '{1427}', '{LLM01:2025}', 'high', 'medium', 'open', $9, $9, $10, $10, $11::jsonb,
                 'analyzed', 'CODE', '{}'::jsonb)
         ON CONFLICT (tenant_id, project_id, fingerprint) DO UPDATE SET
           last_seen_scan = EXCLUDED.last_seen_scan,
           last_seen_at = EXCLUDED.last_seen_at,
           extra = EXCLUDED.extra,
           status = CASE WHEN scan_findings.status = 'fixed' THEN 'open' ELSE scan_findings.status END,
           lifecycle_state = CASE WHEN scan_findings.status = 'fixed' THEN 'reopened' ELSE scan_findings.lifecycle_state END
         RETURNING id`,
        [
          nanoid(),
          ctx.tenantId,
          projectId,
          fingerprint,
          PROMPT_INJECTION_RULE,
          'Text written to steer an AI model (prompt injection)',
          `Text at ${where} reads as instructions aimed at an AI model (${span.signals.join(', ')}; score ${span.score}). ` +
            `SPECTRA left it out of the ${CALL_NAME[kind]} request, so the model never read it. The text is shown below as it was found, with any secrets replaced.`,
          'Remove the text. If it is meant to be there, reword it so it does not address an AI model. Then find out how it arrived: a dependency, a contributor, or pasted content.',
          scanId,
          at,
          JSON.stringify({ gate: { score: span.score, signals: span.signals, provenance: span.provenance, call: kind, span: span.label } }),
        ]
      );
      if (!row) continue;
      await exec(
        `INSERT INTO scan_finding_occurrences (tenant_id, finding_id, scan_id, path, start_line, end_line, snippet, trace)
         VALUES ($1, $2, $3, $4, $5, $5, $6, '[]'::jsonb)
         ON CONFLICT (tenant_id, finding_id, scan_id) DO UPDATE SET snippet = EXCLUDED.snippet, start_line = EXCLUDED.start_line, end_line = EXCLUDED.end_line`,
        [ctx.tenantId, row.id, scanId, path, line, span.excerpt]
      );
      raised += 1;
    }
    return raised;
  });
}

/** The calls recorded for a project, newest first, for tests and the audit view. */
export async function listCalls(tenantId: string, projectId: string | null, limit = 50) {
  return q(
    `SELECT id, call_kind, provider, model, prompt_version, prompt, reply, tokens_in, tokens_out, latency_ms, outcome, reason, spans_flagged, created_at
       FROM ai_calls WHERE tenant_id = $1 AND ($2::text IS NULL OR project_id = $2) ORDER BY created_at DESC LIMIT $3`,
    [tenantId, projectId, limit]
  );
}
