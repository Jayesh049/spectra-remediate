/**
 * The pipeline's findings, stored where every other finding lives (Phase 2).
 *
 * One table, `scan_findings`, backs the Security page, the finding detail page and the live feed,
 * so a weakness the traffic engine sees and one a scan reported are the same row when they share a
 * fingerprint. The sink reads and writes the lifecycle columns from migration 0006 and keeps the
 * older `status` in step, the same way the store does.
 */
import { exec, q1 } from '../db/client';
import type { FindingSink } from '../security-core/pipeline';
import type { SecurityFinding } from '../security-core/models';
import { statusFor } from '../security-core/stateMachine';

const NOW = () => new Date().toISOString();

export class DbFindingSink implements FindingSink {
  async find(tenantId: string, projectId: string, fingerprint: string): Promise<SecurityFinding | null> {
    const row = await q1<any>(`SELECT * FROM scan_findings WHERE tenant_id = $1 AND project_id = $2 AND fingerprint = $3`, [tenantId, projectId, fingerprint]);
    return row ? rowToFinding(row) : null;
  }

  async save(finding: SecurityFinding): Promise<SecurityFinding> {
    const fingerprint = finding.fingerprint || finding.id;
    const existing = await q1<{ id: string }>(`SELECT id FROM scan_findings WHERE tenant_id = $1 AND project_id = $2 AND fingerprint = $3`, [
      finding.tenantId,
      finding.projectId,
      fingerprint,
    ]);
    const status = statusFor(finding.state);
    const now = NOW();
    const confidenceBand = finding.confidence.band;
    let endpointId: string | null = null;
    for (const ev of finding.evidence) {
      const candidate = ev.detail?.endpointId;
      if (typeof candidate === 'string' && candidate) {
        endpointId = candidate;
        break;
      }
    }
    if (!endpointId && finding.where?.endpoint) {
      const matched = await q1<{ id: string }>(
        `SELECT id FROM endpoints
          WHERE tenant_id = $1 AND project_id = $2 AND method = $3 AND route_template = $4
          ORDER BY last_seen_at DESC LIMIT 1`,
        [finding.tenantId, finding.projectId, finding.where.endpoint.method, finding.where.endpoint.routeTemplate]
      );
      endpointId = matched?.id ?? null;
    }
    const extra = JSON.stringify({
      weakness: finding.weakness,
      ...(finding.where?.endpoint ? { endpoint: finding.where.endpoint } : {}),
      ...(finding.where?.parameter ? { parameter: finding.where.parameter } : {}),
    });

    if (!existing) {
      await exec(
        `INSERT INTO scan_findings (
           id, tenant_id, project_id, fingerprint, kind, rule_id, title, message, remediation, cwe, owasp, severity, confidence,
           status, first_seen_scan, last_seen_scan, first_seen_at, last_seen_at, risk, extra,
           lifecycle_state, origin, where_facts, root_cause, impact, detection_sources, evidence, confidence_detail, verification,
           remediation_class, compat_risk, remediation_proposal, endpoint_id)
         VALUES ($1,$2,$3,$4,'runtime',$5,$6,$7,'',$8,'{}',$9,$10,
                 $11,'runtime','runtime',$12,$12,$13::jsonb,$14::jsonb,
                 $15,$16,$17::jsonb,$18::jsonb,$19::jsonb,$20::text[],$21::jsonb,$22::jsonb,$23::jsonb,
                 $24,$25,$26::jsonb,$27)`,
        [
          finding.id,
          finding.tenantId,
          finding.projectId,
          fingerprint,
          finding.ruleId,
          finding.title,
          finding.rootCause?.summary ?? finding.title,
          finding.cwe,
          finding.severity,
          confidenceBand,
          status,
          finding.createdAt || now,
          JSON.stringify(finding.risk ?? {}),
          extra,
          finding.state,
          finding.origin,
          JSON.stringify(finding.where),
          JSON.stringify(finding.rootCause ?? {}),
          JSON.stringify(finding.impact ?? {}),
          finding.detectionSources,
          JSON.stringify(finding.evidence),
          JSON.stringify(finding.confidence),
          JSON.stringify(finding.verification),
          finding.remediation?.classification ?? null,
          finding.remediation?.compatibilityRisk ?? null,
          JSON.stringify(finding.remediation ?? {}),
          endpointId,
        ]
      );
      return { ...finding, fingerprint };
    }

    await exec(
      `UPDATE scan_findings
          SET title = $1, severity = $2, confidence = $3, status = $4, last_seen_at = $5, risk = $6::jsonb,
              extra = CASE WHEN extra = '{}'::jsonb THEN $7::jsonb ELSE extra END,
              lifecycle_state = $8, origin = $9, where_facts = $10::jsonb, root_cause = $11::jsonb, impact = $12::jsonb,
              detection_sources = $13::text[], evidence = $14::jsonb, confidence_detail = $15::jsonb, verification = $16::jsonb,
              remediation_class = $17, compat_risk = $18, remediation_proposal = $19::jsonb,
              endpoint_id = COALESCE($20, endpoint_id)
        WHERE id = $21 AND tenant_id = $22`,
      [
        finding.title,
        finding.severity,
        confidenceBand,
        status,
        now,
        JSON.stringify(finding.risk ?? {}),
        extra,
        finding.state,
        finding.origin,
        JSON.stringify(finding.where),
        JSON.stringify(finding.rootCause ?? {}),
        JSON.stringify(finding.impact ?? {}),
        finding.detectionSources,
        JSON.stringify(finding.evidence),
        JSON.stringify(finding.confidence),
        JSON.stringify(finding.verification),
        finding.remediation?.classification ?? null,
        finding.remediation?.compatibilityRisk ?? null,
        JSON.stringify(finding.remediation ?? {}),
        endpointId,
        existing.id,
        finding.tenantId,
      ]
    );
    return { ...finding, id: existing.id, fingerprint };
  }
}

/** A stored row as the pipeline's finding. Older rows without lifecycle intelligence get sensible empties. */
export function rowToFinding(row: any): SecurityFinding {
  const confidence = row.confidence_detail && Object.keys(row.confidence_detail).length ? row.confidence_detail : { score: row.confidence === 'high' ? 0.8 : row.confidence === 'medium' ? 0.55 : 0.3, band: row.confidence, factors: [{ label: `rule confidence ${row.confidence}`, delta: 0 }] };
  const remediation = row.remediation_proposal && Object.keys(row.remediation_proposal).length ? row.remediation_proposal : undefined;
  return {
    id: row.id,
    tenantId: row.tenant_id,
    projectId: row.project_id,
    fingerprint: row.fingerprint,
    weakness: weaknessOf(row.rule_id),
    ruleId: row.rule_id,
    title: row.title,
    cwe: row.cwe ?? [],
    severity: row.severity,
    confidence,
    state: row.lifecycle_state ?? 'analyzed',
    origin: row.origin ?? 'CODE',
    where: row.where_facts ?? {},
    rootCause: row.root_cause && Object.keys(row.root_cause).length ? row.root_cause : undefined,
    impact: row.impact && Object.keys(row.impact).length ? row.impact : undefined,
    detectionSources: row.detection_sources ?? [],
    evidence: row.evidence ?? [],
    risk: row.risk && Object.keys(row.risk).length ? row.risk : undefined,
    remediation,
    verification: row.verification ?? [],
    createdAt: row.first_seen_at,
    updatedAt: row.last_seen_at,
  };
}

/** `aise.csharp.sqli.tainted-sql-string` -> `sqli`; the third segment of our rule ids names the weakness. */
export function weaknessOf(ruleId: string): string {
  const parts = ruleId.split('.');
  return parts.length >= 3 ? parts[2] : ruleId;
}
