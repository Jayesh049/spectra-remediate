import { nanoid } from 'nanoid';
import type { CompatRisk, Edit, HelperRequirement, Language, RemediationClass, VulnClass } from '@aisecurity/fix-adapters';
import type { FindingType, Severity, StackProfile } from '@aisecurity/finding-schema';
import { currentTenantId, exec, q, q1 } from '../../db/client';
import { toFindingRow } from '../scanner';
import type { DetectedFinding } from './detector';

export type Stage = 'analyzed' | 'approved' | 'proposed' | 'delivered';

export interface ProjectRecord {
  id: string;
  tenantId: string;
  name: string;
  source: string;
  deliveryMode: 'git_pr' | 'folder_bundle';
  stack: StackProfile;
  originalArtifactKey: string | null;
  createdAt: string;
}

export interface SessionRecord {
  id: string;
  tenantId: string;
  projectId: string;
  stage: Stage;
  approvedBy: string | null;
  approvedAt: string | null;
  currentDeliveryId: string | null;
  createdBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface FindingRecord {
  findingId: string;
  sessionId: string;
  position: number;
  file: string;
  language: Language;
  lineStart: number;
  lineEnd: number;
  scopeStart: number;
  scopeEnd: number;
  matchStart: number;
  matchEnd: number;
  vulnClass: VulnClass;
  ruleIds: string[];
  name: string;
  attackType: string;
  explanation: string;
  sinkLine: number | null;
  sourceSha256: string;
  severity: Severity;
  cweId: string;
  findingType: FindingType;
  status: string;
}

export interface FixRecord {
  id: string;
  sessionId: string;
  findingId: string;
  attempt: number;
  outcome: 'fix' | 'no_safe_fix';
  strategyId: string | null;
  strategyTitle: string | null;
  edits: Edit[];
  helpers: HelperRequirement[];
  /** Every strategy id tried for this finding up to and including this attempt. */
  tried: string[];
  summary: string;
  whySafer: string;
  /** Null on fixes made before Phase 11 and on `no_safe_fix`; readers treat null as REVIEW_BEFORE_FIX / MEDIUM. */
  remediationClass: RemediationClass | null;
  compatRisk: CompatRisk | null;
  controlIntroduced: string;
  validation: string[];
  feedback: string | null;
  createdAt: string;
}

export type NewFix = Omit<FixRecord, 'id' | 'sessionId' | 'createdAt'>;

export interface DeliveredFile {
  path: string;
  findingIds: string[];
  summary: string;
  unifiedDiff: string;
  downloadKey: string;
}

export interface BundleRecord {
  id: string;
  tenantId: string;
  projectId: string;
  originalArtifactKey: string;
  fixedArtifactKey: string;
  changelogKey: string;
  filesChanged: DeliveredFile[];
  expiresAt: string;
  createdAt: string;
}

function parseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw === 'object' && raw !== null) return raw as T;
  if (typeof raw !== 'string' || !raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

const now = () => new Date().toISOString();

/** The tenant of the transaction this call runs in. Rows are written with it, never with an id from a request. */
function tenantOfScope(): string {
  const tenantId = currentTenantId();
  if (!tenantId) throw new Error('remediation work needs a tenant scope');
  return tenantId;
}

/**
 * All SQL for the remediation workflow lives here, so services never touch the database directly.
 *
 * Every method runs inside the caller's transaction, which already has the tenant set, so writes
 * that group together are atomic without a transaction helper of their own.
 */
export class RemediationRepository {
  async getProject(tenantId: string, projectId: string): Promise<ProjectRecord | null> {
    const row = await q1(`SELECT * FROM projects WHERE id = $1 AND tenant_id = $2`, [projectId, tenantId]);
    return row ? mapProject(row) : null;
  }

  async listUploadedProjects(tenantId: string): Promise<ProjectRecord[]> {
    const rows = await q(
      `SELECT * FROM projects WHERE tenant_id = $1 AND source IN ('upload', 'github') ORDER BY created_at DESC`,
      [tenantId]
    );
    return rows.map(mapProject);
  }

  async userEmail(userId: string | null): Promise<string | null> {
    if (!userId) return null;
    const row = (await q1(`SELECT email FROM users WHERE id = $1`, [userId])) as { email?: string } | undefined;
    return row?.email ?? null;
  }

  async createSession(input: { tenantId: string; projectId: string; createdBy: string }): Promise<SessionRecord> {
    const id = nanoid();
    const ts = now();
    await exec(
      `INSERT INTO remediation_sessions (id, tenant_id, project_id, stage, created_by, created_at, updated_at)
       VALUES ($1, $2, $3, 'analyzed', $4, $5, $6)`,
      [id, input.tenantId, input.projectId, input.createdBy, ts, ts]
    );
    return (await this.getSession(input.tenantId, id))!;
  }

  async getSession(tenantId: string, sessionId: string): Promise<SessionRecord | null> {
    const row = (await q1(`SELECT * FROM remediation_sessions WHERE id = $1 AND tenant_id = $2`, [
      sessionId,
      tenantId,
    ])) as any;
    if (!row) return null;
    return {
      id: row.id,
      tenantId: row.tenant_id,
      projectId: row.project_id,
      stage: row.stage,
      approvedBy: row.approved_by,
      approvedAt: row.approved_at,
      currentDeliveryId: row.current_delivery_id,
      createdBy: row.created_by,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  async setStage(sessionId: string, stage: Stage): Promise<void> {
    await exec(`UPDATE remediation_sessions SET stage = $1, updated_at = $2 WHERE id = $3`, [stage, now(), sessionId]);
  }

  async approve(sessionId: string, userId: string): Promise<void> {
    const ts = now();
    await exec(
      `UPDATE remediation_sessions SET stage = 'approved', approved_by = $1, approved_at = $2, updated_at = $3 WHERE id = $4`,
      [userId, ts, ts, sessionId]
    );
  }

  async setDelivered(sessionId: string, deliveryId: string): Promise<void> {
    await exec(
      `UPDATE remediation_sessions SET stage = 'delivered', current_delivery_id = $1, updated_at = $2 WHERE id = $3`,
      [deliveryId, now(), sessionId]
    );
  }

  /**
   * Stores detected findings twice over: a regular `findings` row, so Posture and
   * Findings pages stay consistent, plus the remediation detail (scope, match, hash).
   */
  async insertFindings(
    session: SessionRecord,
    project: ProjectRecord,
    detected: readonly DetectedFinding[],
    fileHashes: Readonly<Record<string, string>>
  ): Promise<void> {
    let position = 0;
    for (const d of detected) {
      const row = toFindingRow(
        {
          type: d.findingType,
          severity: d.severity,
          title: d.name,
          description: d.explanation,
          file: d.file,
          line: d.scope.startLine,
          source: 'sast',
          needsExtraReview: /auth|password|payment|checkout/i.test(d.file),
        },
        { tenantId: session.tenantId, projectId: project.id, deliveryMode: project.deliveryMode, stack: project.stack }
      );

      await exec(
        `INSERT INTO findings (
          id, tenant_id, project_id, delivery_mode, type, severity, cwe_id, title, description,
          file, line, endpoint, payload_used, stack_backend, stack_frontend, source, status,
          pr_url, bundle_id, evidence_urls, needs_extra_review, ai_meta_json, created_at, updated_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24)`,
        [
          row.id, row.tenant_id, row.project_id, row.delivery_mode, row.type, row.severity, row.cwe_id,
          row.title, row.description, row.file, row.line, row.endpoint, row.payload_used, row.stack_backend,
          row.stack_frontend, row.source, row.status, row.pr_url, row.bundle_id, row.evidence_urls,
          row.needs_extra_review, row.ai_meta_json, row.created_at, row.updated_at,
        ]
      );

      await exec(
        `INSERT INTO remediation_findings (
          tenant_id, session_id, finding_id, position, file, language, line_start, line_end, scope_start, scope_end,
          match_start, match_end, vuln_class, rule_ids_json, name, attack_type, explanation, sink_line, source_sha256
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)`,
        [
          session.tenantId, session.id, row.id, position, d.file, d.language, d.scope.startLine, d.scope.endLine,
          d.scope.start, d.scope.end, d.match.start, d.match.end, d.vulnClass, JSON.stringify(d.ruleIds), d.name,
          d.attackType, d.explanation, d.sinkLine, fileHashes[d.file],
        ]
      );
      position += 1;
    }
  }

  async listFindings(sessionId: string): Promise<FindingRecord[]> {
    const rows = (await q(
      `SELECT rf.*, f.severity, f.cwe_id, f.type, f.status
         FROM remediation_findings rf JOIN findings f ON f.id = rf.finding_id
         WHERE rf.session_id = $1 ORDER BY rf.position`,
      [sessionId]
    )) as any[];
    return rows.map((r) => ({
      findingId: r.finding_id,
      sessionId: r.session_id,
      position: r.position,
      file: r.file,
      language: r.language,
      lineStart: r.line_start,
      lineEnd: r.line_end,
      scopeStart: r.scope_start,
      scopeEnd: r.scope_end,
      matchStart: r.match_start,
      matchEnd: r.match_end,
      vulnClass: r.vuln_class,
      ruleIds: parseJson<string[]>(r.rule_ids_json, []),
      name: r.name,
      attackType: r.attack_type,
      explanation: r.explanation,
      sinkLine: r.sink_line ?? null,
      sourceSha256: r.source_sha256,
      severity: r.severity,
      cweId: r.cwe_id,
      findingType: r.type,
      status: r.status,
    }));
  }

  async currentFixes(sessionId: string): Promise<Map<string, FixRecord>> {
    const rows = await q(`SELECT * FROM remediation_fixes WHERE session_id = $1 AND is_current = 1`, [sessionId]);
    return new Map(
      rows.map((r) => {
        const fix = mapFix(r);
        return [fix.findingId, fix] as const;
      })
    );
  }

  /** Every attempt for one finding, oldest first. */
  async fixHistory(sessionId: string, findingId: string): Promise<FixRecord[]> {
    const rows = await q(
      `SELECT * FROM remediation_fixes WHERE session_id = $1 AND finding_id = $2 ORDER BY attempt`,
      [sessionId, findingId]
    );
    return rows.map(mapFix);
  }

  /** Saves new attempts; each becomes the current fix for its finding. */
  async saveFixes(sessionId: string, fixes: readonly NewFix[]): Promise<FixRecord[]> {
    const tenantId = tenantOfScope();
    const saved: FixRecord[] = [];

    for (const f of fixes) {
      const record: FixRecord = { ...f, id: nanoid(), sessionId, createdAt: now() };
      await exec(`UPDATE remediation_fixes SET is_current = 0 WHERE session_id = $1 AND finding_id = $2`, [
        sessionId,
        f.findingId,
      ]);
      await exec(
        `INSERT INTO remediation_fixes (
          id, tenant_id, session_id, finding_id, attempt, outcome, strategy_id, strategy_title, is_current,
          edits_json, helpers_json, tried_json, summary, why_safer, feedback, created_at,
          remediation_class, compat_risk, control_introduced, validation_json
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)`,
        [
          record.id, tenantId, sessionId, f.findingId, f.attempt, f.outcome, f.strategyId, f.strategyTitle,
          JSON.stringify(f.edits), JSON.stringify(f.helpers), JSON.stringify(f.tried), f.summary, f.whySafer,
          f.feedback, record.createdAt,
          f.remediationClass, f.compatRisk, f.controlIntroduced ?? '', JSON.stringify(f.validation ?? []),
        ]
      );
      saved.push(record);
    }

    return saved;
  }

  async insertBundle(bundle: BundleRecord): Promise<void> {
    await exec(
      `INSERT INTO fix_bundles (id, tenant_id, project_id, original_artifact_key, fixed_artifact_key, changelog_key, files_changed_json, expires_at, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        bundle.id,
        bundle.tenantId,
        bundle.projectId,
        bundle.originalArtifactKey,
        bundle.fixedArtifactKey,
        bundle.changelogKey,
        JSON.stringify(bundle.filesChanged),
        bundle.expiresAt,
        bundle.createdAt,
      ]
    );
  }

  async getBundle(tenantId: string, bundleId: string): Promise<BundleRecord | null> {
    const row = (await q1(`SELECT * FROM fix_bundles WHERE id = $1 AND tenant_id = $2`, [bundleId, tenantId])) as any;
    if (!row) return null;
    return {
      id: row.id,
      tenantId: row.tenant_id,
      projectId: row.project_id,
      originalArtifactKey: row.original_artifact_key,
      fixedArtifactKey: row.fixed_artifact_key,
      changelogKey: row.changelog_key,
      filesChanged: parseJson<DeliveredFile[]>(row.files_changed_json, []),
      expiresAt: row.expires_at,
      createdAt: row.created_at,
    };
  }

  async markDelivered(tenantId: string, findingIds: readonly string[], bundleId: string): Promise<void> {
    const ts = now();
    for (const id of findingIds) {
      await exec(`UPDATE findings SET status = 'bundle_ready', bundle_id = $1, updated_at = $2 WHERE id = $3 AND tenant_id = $4`, [
        bundleId,
        ts,
        id,
        tenantId,
      ]);
    }
  }
}

function mapProject(row: any): ProjectRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    name: row.name,
    source: row.source,
    deliveryMode: row.delivery_mode,
    stack: { backend: row.stack_backend, frontend: row.stack_frontend },
    originalArtifactKey: row.original_artifact_key ?? null,
    createdAt: row.created_at,
  };
}

function mapFix(row: any): FixRecord {
  return {
    id: row.id,
    sessionId: row.session_id,
    findingId: row.finding_id,
    attempt: row.attempt,
    outcome: row.outcome,
    strategyId: row.strategy_id ?? null,
    strategyTitle: row.strategy_title ?? null,
    edits: parseJson<Edit[]>(row.edits_json, []),
    helpers: parseJson<HelperRequirement[]>(row.helpers_json, []),
    tried: parseJson<string[]>(row.tried_json, []),
    summary: row.summary,
    whySafer: row.why_safer ?? '',
    remediationClass: row.remediation_class ?? null,
    compatRisk: row.compat_risk ?? null,
    controlIntroduced: row.control_introduced ?? '',
    validation: parseJson<string[]>(row.validation_json, []),
    feedback: row.feedback ?? null,
    createdAt: row.created_at,
  };
}
