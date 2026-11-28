/**
 * What the Python model learns from (04 VERDICT-MEMORY, WP-A2.7, 22 October 2026).
 *
 * Every decision, every applied suggestion and every disagreement becomes one label row, write-once,
 * for the tenant it belongs to. The features are structural: the rule, the severity, the path and
 * the folded lines of the signature, in which literals are already STR and NUM and variables V, so
 * no value from the code is in the row. The same features go to the sidecar's /v1/train with the
 * tenant id, which redacts the text once more before it learns; a sidecar that is off or away
 * changes nothing here, the row is the record.
 */
import { nanoid } from 'nanoid';
import { exec } from '../../../db/pg';

export interface LabelFeatures {
  id: string;
  type: string;
  severity: string;
  title: string;
  description: string;
  file: string | null;
  line: number | null;
  source: 'sast';
  snippet: string | null;
}

export interface LabelInput {
  tenantId: string;
  projectId: string;
  findingId: string;
  /** 1: a real weakness (confirmed); 0: not one to act on (false positive, accepted). */
  label: 0 | 1;
  source: 'decision' | 'applied' | 'disagreed';
  features: LabelFeatures;
}

export interface LabelOutcome {
  id: string;
  sent: boolean;
  reason?: string;
}

function sidecar(): { url: string; token: string | null } | null {
  if ((process.env.AI_PYTHON_ENABLED ?? 'false') !== 'true') return null;
  const url = (process.env.AI_PYTHON_URL ?? '').replace(/\/+$/, '');
  return url ? { url, token: process.env.AI_PYTHON_TOKEN ?? null } : null;
}

export async function recordLabel(input: LabelInput): Promise<LabelOutcome> {
  const id = nanoid();
  await exec(
    `INSERT INTO verdict_labels (id, tenant_id, project_id, finding_id, label, source, features, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8)`,
    [id, input.tenantId, input.projectId, input.findingId, input.label, input.source, JSON.stringify(input.features), new Date().toISOString()]
  );

  const target = sidecar();
  if (!target) return { id, sent: false, reason: 'the sidecar is off' };
  try {
    const res = await fetch(`${target.url}/v1/train`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(target.token ? { authorization: `Bearer ${target.token}` } : {}) },
      body: JSON.stringify({ tenant_id: input.tenantId, findings: [input.features], labels: [input.label], redact: true }),
      signal: AbortSignal.timeout(Number(process.env.AI_PYTHON_TRAIN_TIMEOUT_MS ?? 3000)),
    });
    if (!res.ok) return { id, sent: false, reason: `the sidecar answered ${res.status}` };
    return { id, sent: true };
  } catch (error) {
    return { id, sent: false, reason: error instanceof Error ? error.message : String(error) };
  }
}
