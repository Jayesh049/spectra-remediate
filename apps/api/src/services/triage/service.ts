/**
 * Triage assistant (Phase 2 Slice D, WP-2.5).
 *
 * Advice only: writes `triage_suggestion` rows and never changes finding lifecycle status.
 * Live path: gatedAi → triageFindings → store suggestion. When policy/provider refuses,
 * returns a deterministic `needs_human` stub so the UI and routes stay exercisable.
 */
import { randomUUID } from 'node:crypto';
import { triageFindings, type AiFindingMeta } from '@aisecurity/ai-triage';
import { q, q1, exec } from '../../db/client';
import { gatedAi } from '../ai/gateway';
import type { StoredFinding } from '../scan/store';

export type TriageVerdict = 'likely_true_positive' | 'likely_false_positive' | 'needs_human';

export interface TriageSuggestion {
  id: string;
  findingId: string;
  scanId: string | null;
  verdict: TriageVerdict;
  confidence: number;
  rationale: string;
  evidenceLines: Array<{ path?: string; line?: number; quote?: string }>;
  humanFeedback: 'agree' | 'disagree' | null;
  createdAt: string;
  updatedAt: string;
}

function rowOf(r: Record<string, unknown>): TriageSuggestion {
  return {
    id: String(r.id),
    findingId: String(r.finding_id),
    scanId: r.scan_id == null ? null : String(r.scan_id),
    verdict: r.verdict as TriageVerdict,
    confidence: Number(r.confidence),
    rationale: String(r.rationale),
    evidenceLines: Array.isArray(r.evidence_lines) ? (r.evidence_lines as TriageSuggestion['evidenceLines']) : [],
    humanFeedback: (r.human_feedback as TriageSuggestion['humanFeedback']) ?? null,
    createdAt: String(r.created_at),
    updatedAt: String(r.updated_at),
  };
}

export async function latestTriage(findingId: string): Promise<TriageSuggestion | null> {
  const row = await q1<Record<string, unknown>>(
    `SELECT * FROM triage_suggestion WHERE finding_id = $1 ORDER BY created_at DESC LIMIT 1`,
    [findingId],
  );
  return row ? rowOf(row) : null;
}

async function insertSuggestion(input: {
  tenantId: string;
  findingId: string;
  scanId?: string | null;
  verdict: TriageVerdict;
  confidence: number;
  rationale: string;
  evidenceLines?: TriageSuggestion['evidenceLines'];
  aiCallId?: string | null;
}): Promise<TriageSuggestion> {
  const now = new Date().toISOString();
  const id = randomUUID();
  await exec(
    `INSERT INTO triage_suggestion
       (id, tenant_id, finding_id, scan_id, verdict, confidence, rationale, evidence_lines, ai_call_id, human_feedback, created_at, updated_at)
     VALUES
       ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, NULL, $10, $10)`,
    [
      id,
      input.tenantId,
      input.findingId,
      input.scanId ?? null,
      input.verdict,
      input.confidence,
      input.rationale,
      JSON.stringify(input.evidenceLines ?? []),
      input.aiCallId ?? null,
      now,
    ],
  );
  const saved = await latestTriage(input.findingId);
  if (!saved) throw new Error('triage_suggestion insert did not round-trip');
  return saved;
}

/** Store a stub suggestion when no live model is available (NullAiProvider / policy refuse). */
export async function storeStubTriage(input: {
  tenantId: string;
  findingId: string;
  scanId?: string | null;
  rationale?: string;
}): Promise<TriageSuggestion> {
  return insertSuggestion({
    tenantId: input.tenantId,
    findingId: input.findingId,
    scanId: input.scanId,
    verdict: 'needs_human',
    confidence: 0,
    rationale:
      input.rationale ??
      'No model was available for this tenant, so SPECTRA left the finding for a human to triage.',
  });
}

function verdictFromMeta(meta: AiFindingMeta): TriageVerdict {
  if (meta.likelyFalsePositive && meta.confidence >= 0.55) return 'likely_false_positive';
  if (!meta.likelyFalsePositive && meta.confidence >= 0.55) return 'likely_true_positive';
  return 'needs_human';
}

/**
 * Advice-only triage for one finding (WP-2.5). Never UPDATEs scan_findings.status.
 * Always goes through gatedAi; falls back to stub when the gate/policy disables models.
 */
export async function runAdviceTriage(input: {
  tenantId: string;
  projectId: string;
  userId?: string | null;
  finding: StoredFinding;
}): Promise<TriageSuggestion> {
  const finding = input.finding;
  const opts = await gatedAi({
    tenantId: input.tenantId,
    projectId: input.projectId,
    userId: input.userId ?? null,
  });

  try {
    const metas = await triageFindings(
      [
        {
          id: finding.id,
          type: finding.kind || finding.ruleId,
          severity: finding.severity,
          title: finding.title,
          description: finding.message,
          file: finding.occurrence?.path ?? null,
          line: finding.occurrence?.startLine ?? null,
          source: 'scan',
          snippet: finding.occurrence?.snippet ?? undefined,
        },
      ],
      opts,
    );
    const meta = metas[0];
    if (!meta) {
      return storeStubTriage({
        tenantId: input.tenantId,
        findingId: finding.id,
        rationale: 'Triage returned no suggestion; left for a human.',
      });
    }

    // Heuristic / null-provider path is honest advice, not a silent stub, when we got a meta.
    const evidence: TriageSuggestion['evidenceLines'] = [];
    if (finding.occurrence?.path) {
      evidence.push({
        path: finding.occurrence.path,
        line: finding.occurrence.startLine,
        quote: finding.occurrence.snippet?.slice(0, 200) ?? undefined,
      });
    }

    return insertSuggestion({
      tenantId: input.tenantId,
      findingId: finding.id,
      verdict: verdictFromMeta(meta),
      confidence: meta.confidence,
      rationale: meta.rationale || 'Heuristic triage suggestion.',
      evidenceLines: evidence,
    });
  } catch (error) {
    return storeStubTriage({
      tenantId: input.tenantId,
      findingId: finding.id,
      rationale: `Triage could not complete (${error instanceof Error ? error.message : String(error)}); left for a human.`,
    });
  }
}

export async function recordTriageFeedback(
  suggestionId: string,
  feedback: 'agree' | 'disagree',
): Promise<TriageSuggestion | null> {
  const now = new Date().toISOString();
  await exec(
    `UPDATE triage_suggestion SET human_feedback = $2, updated_at = $3 WHERE id = $1`,
    [suggestionId, feedback, now],
  );
  const row = await q1<Record<string, unknown>>(`SELECT * FROM triage_suggestion WHERE id = $1`, [suggestionId]);
  return row ? rowOf(row) : null;
}

/** Brier score helpers for WP-2.10 calibration (0 = perfect, 1 = worst). */
export function brierScore(predictions: Array<{ confidence: number; realized: 0 | 1 }>): number | null {
  if (!predictions.length) return null;
  const sum = predictions.reduce((acc, p) => acc + (p.confidence - p.realized) ** 2, 0);
  return sum / predictions.length;
}

export async function listFeedbackForCalibration(tenantLimit = 500): Promise<Array<{ confidence: number; realized: 0 | 1 }>> {
  const rows = await q<{ confidence: number; human_feedback: string }>(
    `SELECT confidence, human_feedback FROM triage_suggestion
      WHERE human_feedback IS NOT NULL
      ORDER BY updated_at DESC
      LIMIT $1`,
    [tenantLimit],
  );
  return rows.map((r) => ({
    confidence: Number(r.confidence),
    realized: r.human_feedback === 'agree' ? 1 : 0,
  }));
}
